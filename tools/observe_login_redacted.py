#!/usr/bin/env python3
"""Bounded, read-only monitoring of a user-driven login; never persist credential values."""
import argparse
import json
import socket
import subprocess
import threading
from datetime import datetime
from pathlib import Path

import frida


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', required=True)
    parser.add_argument('--package', default='com.taobao.taobao')
    parser.add_argument('--seconds', type=int, default=600)
    parser.add_argument('--smali-root', type=Path, help='Optional decompiled app/src/main for source mapping')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    folder = root / 'target/login-observation' / datetime.now().strftime('%Y%m%d-%H%M%S')
    folder.mkdir(parents=True, exist_ok=True)
    ended = threading.Event()
    ready = threading.Event()
    write_lock = threading.Lock()
    mapped_classes = set()

    def map_class(class_name):
        if not args.smali_root or class_name in mapped_classes:
            return
        mapped_classes.add(class_name)
        relative = class_name.replace('.', '/') + '.smali'
        for path in args.smali_root.glob('smali*/' + relative):
            methods = []
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                if line.startswith('.method '):
                    methods.append({'line': number, 'declaration': line})
            with (folder / 'source-map.jsonl').open('a', encoding='utf-8') as output:
                output.write(json.dumps({'className': class_name, 'path': str(path),
                                         'methods': methods}, ensure_ascii=False) + '\n')

    def record(kind, data, timestamp=None):
        event = {'time': timestamp or int(datetime.now().timestamp() * 1000),
                 'kind': kind, 'data': data}
        with write_lock:
            with (folder / 'events-redacted.jsonl').open('a', encoding='utf-8') as output:
                output.write(json.dumps(event, ensure_ascii=False) + '\n')
            if kind == 'call_enter':
                console = {'kind': kind, 'id': data.get('id'), 'signature': data.get('signature')}
            elif kind in ('trace_installed', 'call_exit'):
                return
            else:
                console = event
            print(json.dumps(console, ensure_ascii=False), flush=True)

    lock = socket.socket()
    lock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    session = None
    try:
        # Share the older observer's exclusion port to prevent duplicate response hooks.
        lock.bind(('127.0.0.1', 19197))
        device = frida.get_device(args.device, timeout=5)
        pid = int(subprocess.check_output(
            ['adb', '-s', args.device, 'shell', 'pidof', args.package], timeout=5).split()[0])
        session = device.attach(pid)

        def detached(reason, crash):
            record('detached', {'reason': str(reason), 'crashed': crash is not None})
            ended.set()

        session.on('detached', detached)
        bridge = (root / 'tools/frida/java_bridge.js').read_text(encoding='utf-8')
        if bridge.count('  require_agent();') != 1:
            raise RuntimeError('Unexpected Java bridge entry marker')
        bridge = bridge.replace('  require_agent();', '', 1)
        source = (root / 'tools/frida/observe_login_redacted.js').read_text(encoding='utf-8')
        script = session.create_script(bridge + '\n' + source)

        def on_message(message, _data):
            if message.get('type') != 'send':
                # Frida errors may include arguments: record no raw error/stack.
                record('observer_error', {'type': message.get('type')})
                return
            payload = message.get('payload', {})
            record(payload.get('kind'), payload.get('data'), payload.get('time'))
            detail = payload.get('data') or {}
            try:
                if detail.get('className'):
                    map_class(detail['className'])
                for frame in detail.get('stack', []):
                    map_class(frame['className'])
            except (OSError, ValueError):
                record('source_map_error', {'available': False})
            if payload.get('kind') == 'ready':
                ready.set()

        script.on('message', on_message)
        script.load()
        if not ready.wait(15):
            raise RuntimeError('Observer did not become ready')
        print('READY output=' + str(folder), flush=True)
        deadline = datetime.now().timestamp() + max(1, min(args.seconds, 1800))
        previous = None
        while not ended.is_set() and datetime.now().timestamp() < deadline:
            status = script.exports_sync.status()
            if status != previous:
                record('session_state', status)
                (folder / 'session-status.json').write_text(json.dumps(status), encoding='utf-8')
                previous = status
            ended.wait(2)
        record('observation_finished', {'durationLimitSeconds': args.seconds})
    finally:
        if session is not None:
            try:
                session.detach()
            except frida.InvalidOperationError:
                pass
        lock.close()


if __name__ == '__main__':
    main()

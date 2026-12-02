#!/usr/bin/env python3
"""Capture authorized normal SMS registration UI actions to ignored local files."""
import argparse
import json
import re
import socket
import subprocess
import threading
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

import frida


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--device', default='192.168.13.1:43252')
    parser.add_argument('--seconds', type=int, default=180)
    parser.add_argument('--tap-register', action='store_true', help='Click normal register UI after verifying --expected-phone')
    parser.add_argument('--expected-phone')
    parser.add_argument('--expected-phone-code', help='Expected UI calling code, for example 86')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    folder = root / 'target' / 'overseas-login' / ('sms-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
    folder.mkdir(parents=True, exist_ok=True)
    lock = socket.socket()
    lock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    lock.bind(('127.0.0.1', 19197))
    ended = threading.Event()
    ready = threading.Event()
    session = None
    records = []
    try:
        device = frida.get_device(args.device, timeout=5)
        pid = int(subprocess.check_output(['adb', '-s', args.device, 'shell', 'pidof', 'com.taobao.taobao']).split()[0])
        session = device.attach(pid)
        session.on('detached', lambda reason, crash: ended.set())
        bridge = (root / 'tools/frida/java_bridge.js').read_text(encoding='utf-8').replace('  require_agent();', '', 1)
        script = session.create_script(bridge + '\n' + (root / 'tools/frida/observe_sms_login.js').read_text(encoding='utf-8'))

        def on_message(message, data):
            records.append(message)
            with (folder / 'events-private.jsonl').open('a', encoding='utf-8') as output:
                output.write(json.dumps(message, ensure_ascii=False) + '\n')
            payload = message.get('payload', {})
            if payload.get('kind') == 'ready':
                ready.set()
            result = payload.get('data', {})
            if isinstance(result, dict):
                print(json.dumps({'kind': payload.get('kind'), 'api': result.get('api'), 'ret': result.get('ret'),
                                  'businessCode': (result.get('data') or {}).get('code')}, ensure_ascii=False), flush=True)

        script.on('message', on_message)
        script.load()
        print('Observing UI, output=' + str(folder), flush=True)
        if args.tap_register:
            if not ready.wait(10):
                raise RuntimeError('Observer did not become ready')
            adb = ['adb', '-s', args.device]
            subprocess.run(adb + ['shell', 'uiautomator', 'dump', '/sdcard/sms-verified-ui.xml'], check=True, stdout=subprocess.DEVNULL)
            raw = subprocess.check_output(adb + ['shell', 'cat', '/sdcard/sms-verified-ui.xml'])
            (folder / 'before-private.xml').write_bytes(raw)
            nodes = list(ET.fromstring(raw).iter('node'))
            phone = next(n for n in nodes if n.get('resource-id', '').endswith('/aliuser_register_mobile_et'))
            actual_phone = re.sub(r'\s+', '', phone.get('text', ''))
            if not args.expected_phone or actual_phone != args.expected_phone:
                raise RuntimeError('UI number does not match expected phone; no click sent')
            if args.expected_phone_code:
                region = next(n for n in nodes if n.get('resource-id', '').endswith('/aliuser_region_tv'))
                if region.get('text', '').strip().lstrip('+') != args.expected_phone_code:
                    raise RuntimeError('UI calling code does not match; no click sent')
            agreement = next(n for n in nodes if n.get('resource-id', '').endswith('/aliuser_reg_checkbox'))
            if agreement.get('checked') != 'true':
                raise RuntimeError('Registration agreement is not checked; no click sent')
            button = next(n for n in nodes if n.get('resource-id', '').endswith('/aliuser_register_reg_btn'))
            if button.get('enabled') != 'true' or button.get('clickable') != 'true':
                raise RuntimeError('Register button is not enabled; no click sent')
            left, top, right, bottom = map(int, re.findall(r'\d+', button.get('bounds', '')))
            subprocess.run(adb + ['shell', 'input', 'tap', str((left + right) // 2), str((top + bottom) // 2)], check=True)
        ended.wait(max(1, min(args.seconds, 600)))
        if not ended.is_set():
            (folder / 'session-status.json').write_text(json.dumps(script.exports_sync.status()), encoding='utf-8')
    finally:
        if session is not None:
            try:
                session.detach()
            except frida.InvalidOperationError:
                pass
        lock.close()
        (folder / 'events-private.json').write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()

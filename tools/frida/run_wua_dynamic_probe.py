#!/usr/bin/env python3
"""在真机上 spawn 淘宝，加载 WUA 动态调试 bundle，抓 20102 现场值。

用法：
  C:/Users/pc/.pyenv/pyenv-win/versions/3.11.9/python.exe \
    tools/frida/run_wua_dynamic_probe.py
"""
import json
import os
import re
import sys
import time
from datetime import datetime

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(HERE, 'wua_dynamic_probe_bundle.js')
OUT_DIR = os.path.join(PROJECT, 'target', 'wua_dynamic')

DEVICE_ID = os.environ.get('FRIDA_DEVICE', '192.168.13.1:42868')
PACKAGE = os.environ.get('FRIDA_PACKAGE', 'com.taobao.taobao')
RUN_SECONDS = int(os.environ.get('WUA_RUN_SECONDS', '55'))


def message_text(msg):
    if not isinstance(msg, dict):
        return str(msg)
    payload = msg.get('payload')
    if isinstance(payload, str):
        return payload
    return json.dumps(msg, ensure_ascii=False, default=str)


def parse_wua(lines):
    captures = []
    for line in lines:
        if 'cmd=20102' not in line:
            continue
        rec = {'raw': line}
        m_args = re.search(r'args=(\[.*?\])\s+ret=', line)
        m_ret = re.search(r'\bret=(.*)$', line)
        if m_args:
            try:
                rec['args'] = json.loads(m_args.group(1))
            except Exception:
                rec['args_raw'] = m_args.group(1)
        if m_ret:
            ret_raw = m_ret.group(1).strip()
            try:
                rec['ret'] = json.loads(ret_raw)
            except Exception:
                rec['ret_raw'] = ret_raw
        captures.append(rec)
    return captures


def main():
    if not os.path.exists(SCRIPT):
        raise SystemExit('缺少 bundle: %s（先运行 build_rpc_bundle.py）' % SCRIPT)

    os.makedirs(OUT_DIR, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    log_path = os.path.join(OUT_DIR, 'wua_capture_%s.log' % stamp)
    json_path = os.path.join(OUT_DIR, 'wua_capture_%s.json' % stamp)

    lines = []

    def on_message(msg, _data):
        text = message_text(msg)
        line = text.rstrip('\n')
        lines.append(line)
        print(line, flush=True)

    dm = frida.get_device_manager()
    dev = dm.get_device(DEVICE_ID)
    print('[RUN] device=%s package=%s' % (dev.id, PACKAGE), flush=True)
    pid = dev.spawn([PACKAGE])
    print('[RUN] spawned pid=%d' % pid, flush=True)

    session = dev.attach(pid)
    try:
        with open(SCRIPT, encoding='utf-8') as f:
            source = f.read()
        script = session.create_script(source)
        script.on('message', on_message)
        script.load()
        dev.resume(pid)
        print('[RUN] script loaded, resumed pid=%d, waiting %ds' % (pid, RUN_SECONDS), flush=True)
        time.sleep(RUN_SECONDS)
    finally:
        try:
            session.detach()
        except Exception:
            pass

    with open(log_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
        f.write('\n')

    captures = parse_wua(lines)
    result = {
        'device': dev.id,
        'package': PACKAGE,
        'captured_at': datetime.now().isoformat(timespec='seconds'),
        'script': os.path.relpath(SCRIPT, PROJECT).replace('\\', '/'),
        'capture_count': len(captures),
        'captures': captures,
    }
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print('[RUN] log=%s' % log_path, flush=True)
    print('[RUN] json=%s' % json_path, flush=True)
    print('[RUN] WUA_20102_COUNT=%d' % len(captures), flush=True)
    for i, c in enumerate(captures):
        ret = c.get('ret') or c.get('ret_raw') or ''
        print('[RUN] WUA[%d]=%s' % (i, ret), flush=True)
    return 0 if captures else 2


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""用真机 frida 抓取 x-umt / UMID token。

使用 pyenv 3.11.9 的 frida 17.16.4（与设备 frida-server 17.16.4 匹配）。
用法: C:/Users/pc/.pyenv/pyenv-win/versions/3.11.9/python.exe tools/capture_umt.py
"""
import sys, time, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE = os.path.join(HERE, 'frida', 'capture_umt_bundle.js')
PKG = os.environ.get('TAOBAO_PKG', 'com.taobao.taobao')

import frida
print('[umt] frida', frida.__version__)

def main():
    dev = frida.get_usb_device(timeout=10000)
    print('[umt] device:', dev)

    # 找主进程（com.taobao.taobao），排除 :channel 等子进程
    pid = None
    for p in dev.enumerate_processes():
        if p.name == PKG:
            pid = p.pid
            break
    if pid is None:
        print('[umt] 主进程未运行，尝试 spawn...')
        pid = dev.spawn([PKG])
        dev.resume(pid)
        time.sleep(6)
    print('[umt] attach pid=', pid)

    session = dev.attach(pid)
    with open(BUNDLE, encoding='utf-8') as f:
        source = f.read()
    script = session.create_script(source)

    messages = []
    def on_message(msg, data):
        messages.append(msg)
        if msg.get('type') == 'error':
            print('[umt][script error]', json.dumps(msg.get('description', ''), ensure_ascii=False))
    script.on('message', on_message)
    script.load()
    print('[umt] script loaded')

    # 等 Java bridge 就绪
    time.sleep(2)
    try:
        ping = script.exports_sync.ping()
        print('[umt] ping =', ping)
    except Exception as e:
        print('[umt] ping failed:', e)

    # 触发一次 app 页面活动（冷启动时让 buildParams hook 有机会命中真实请求）
    # 主动抓 UMID token
    cap_raw = script.exports_sync.capture()
    cap = json.loads(cap_raw)
    print('\n========== UMT CAPTURE RESULT ==========')
    print(json.dumps(cap, ensure_ascii=False, indent=2))

    umid = cap.get('umidToken') or cap.get('cachedToken') or ''
    bp = cap.get('buildParams') or {}
    hdr = cap.get('headers') or {}
    xumt = bp.get('x-umt') or bp.get('umt') or hdr.get('x-umt') or hdr.get('umt') or ''
    print('\n========== EXTRACTED ==========')
    print('UMID getSecurityToken :', umid)
    print('x-umt (buildParams)   :', bp.get('x-umt') or bp.get('umt') or '-')
    print('x-umt (network header):', hdr.get('x-umt') or hdr.get('umt') or '-')
    if umid or xumt:
        print('CAPTURE_OK')
    else:
        print('CAPTURE_EMPTY —— 尝试在淘宝里触发一次搜索后再抓')
        # 等待用户操作窗口：轮询 capture 30 秒
        print('[umt] 轮询 30s，请在真机上打开淘宝搜索页触发请求...')
        deadline = time.time() + 30
        while time.time() < deadline:
            time.sleep(3)
            cap = json.loads(script.exports_sync.capture())
            bp = cap.get('buildParams') or {}
            hdr = cap.get('headers') or {}
            xumt = bp.get('x-umt') or bp.get('umt') or hdr.get('x-umt') or hdr.get('umt') or ''
            umid = cap.get('umidToken') or cap.get('cachedToken') or ''
            if umid or xumt:
                print('CAPTURE_OK after wait')
                print(json.dumps(cap, ensure_ascii=False, indent=2))
                print('UMID:', umid, '| x-umt:', xumt)
                break
        else:
            print('CAPTURE_TIMEOUT')

    session.detach()

if __name__ == '__main__':
    main()

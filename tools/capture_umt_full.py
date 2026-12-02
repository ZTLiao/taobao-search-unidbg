#!/usr/bin/env python3
"""用真机 frida 抓真实请求头里的 x-umt（ground truth）。

加载项目现成的 rpc_sign_bundle.js（hook 了 buildParams + anetwork/OkHttp 网络层），
加载后触发一次淘宝搜索，再读 netHeaders/deviceInfo/realHeads。

用法: C:/Users/pc/.pyenv/pyenv-win/versions/3.11.9/python.exe tools/capture_umt_full.py
"""
import os, time, json, sys
import frida

HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE = os.path.join(HERE, 'frida', 'rpc_sign_bundle.js')
PKG = 'com.taobao.taobao'

print('[umt] frida', frida.__version__)
dev = frida.get_usb_device(timeout=10000)

pid = None
for p in dev.enumerate_processes():
    if p.name == PKG:
        pid = p.pid; break
if pid is None:
    print('[umt] 主进程未运行，spawn...')
    pid = dev.spawn([PKG]); dev.resume(pid); time.sleep(6)
print('[umt] attach pid=', pid)

session = dev.attach(pid)
with open(BUNDLE, encoding='utf-8') as f:
    src = f.read()
script = session.create_script(src)

errs = []
def on_msg(m, d):
    if m.get('type') == 'error':
        errs.append(m.get('description', ''))
        print('[script error]', str(m.get('description', ''))[:300])
script.on('message', on_msg)
script.load()
print('[umt] bundle loaded')
time.sleep(2)

def safe_call(name):
    try:
        v = getattr(script.exports_sync, name)()
        return json.loads(v) if isinstance(v, str) else v
    except Exception as e:
        return {'error': str(e)}

# 轮询等待真实请求头（触发搜索在脚本外部用 adb am start）
print('[umt] 等待真实请求头（若有搜索请求正在发生）...')
best = None
for i in range(8):
    nh = safe_call('netHeaders')
    di = safe_call('deviceInfo')
    rh = safe_call('realHeads')
    xumt = None
    if isinstance(nh, dict): xumt = nh.get('x-umt') or nh.get('umt')
    if not xumt and isinstance(rh, dict): xumt = rh.get('x-umt') or rh.get('umt')
    if not xumt and isinstance(di, dict): xumt = di.get('umt') or di.get('x-umt')
    if xumt:
        best = (nh, di, rh, xumt)
        break
    time.sleep(2)

print('\n========== REAL x-umt CAPTURE ==========')
if best:
    nh, di, rh, xumt = best
    print('netHeaders   =', json.dumps(nh, ensure_ascii=False)[:800])
    print('deviceInfo   =', json.dumps(di, ensure_ascii=False)[:500])
    print('realHeads    =', json.dumps(rh, ensure_ascii=False)[:800])
    print('\n>>> x-umt =', xumt)
    print('CAPTURE_OK')
else:
    nh = safe_call('netHeaders'); di = safe_call('deviceInfo')
    st = safe_call('status')
    print('netHeaders   =', json.dumps(nh, ensure_ascii=False)[:600])
    print('deviceInfo   =', json.dumps(di, ensure_ascii=False)[:600])
    print('status       =', json.dumps(st, ensure_ascii=False)[:600])
    print('CAPTURE_EMPTY —— 需在脚本加载后触发搜索请求')
    print('提示：另开终端执行 adb shell am start -a android.intent.action.VIEW -d "taobao://s.taobao.com/search?q=iphone18"')

session.detach()

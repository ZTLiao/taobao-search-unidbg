#!/usr/bin/env python3
"""一次性 Android 模拟器 SG 探针：spawn 淘宝一次，加载 RPC bundle，调用 70102。

用途：x86_64 模拟器通过 libndk_translation 跑 arm64 SG SO，淘宝原生启动后
约 5s 会在 libpie_dynamic/libsgmainso 翻译栈崩溃。因此不能用会反复重连的
HTTP 桥接；这里只 spawn 一次，在进程早期挂上 hook，然后尽快调用签名并落盘。

AVD 系统镜像仍是 Android 35 / x86_64（NDK translation 所需），但加载
emulator_device_profile.js 把 App 可见的 Build/SystemProperties 覆盖为
Google Pixel 2（walleye）/ Android 8.1.0 / OPM1.171019.011，避免
sdk_gphone / Android 35 关键字进入采集链路。该覆盖只改静态设备字段，
不伪造 native 四头，也不能补齐 UVM 真机运行态。
"""

import json
import os
import time

import frida

DEVICE = 'emulator-5554'
PACKAGE = 'com.taobao.taobao'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUNDLE = os.path.join(ROOT, 'tools', 'frida', 'rpc_sign_bundle.js')
PROFILE = os.path.join(ROOT, 'tools', 'frida', 'emulator_device_profile.js')
LOG = os.path.join(ROOT, 'target', 'frida-emulator-probe.log')

INPUT = (
    'awJISchpPiMDADAJ3weNXszG&&&21646297&f8f124264d8437ae645551f73b3e5047'
    '&1795313584&mtop.taobao.wireless.home.newface.awesome.get&1.0'
    '&&231200@taobao_android_10.69.10'
    '&Aiw8S8YGCUMNCOMAFfPJIdq-Pyb4740VtErxvLS58KdE'
    '&37.42195&-122.084013&openappkey=DEFAULT_AUTH&27&&&&&&&'
)
API = 'mtop.taobao.wireless.home.newface.awesome.get'


def main():
    dev = frida.get_device(DEVICE)
    pid = dev.spawn([PACKAGE])
    print('[probe] spawned pid=%d' % pid, flush=True)

    session = dev.attach(pid)
    with open(BUNDLE, encoding='utf-8') as f:
        source = f.read()
    with open(PROFILE, encoding='utf-8') as f:
        profile = f.read()
    # 拼进同一个脚本，复用 bundle 已初始化的 Frida Java bridge。
    source = source + '\n// ===== AVD 设备画像覆盖 =====\n' + profile

    script = session.create_script(source)

    messages = []

    def on_message(msg, data):
        text = json.dumps(msg, ensure_ascii=False, default=str)
        messages.append(text)
        if any(k in text for k in ('70102', 'NATIVE', 'rpc-sign', 'error', 'sgext')):
            print('[frida] %s' % text[:1200], flush=True)

    script.on('message', on_message)
    try:
        script.load()
        print('[probe] script loaded', flush=True)
    except Exception as e:
        # Frida 17 偶发 load 超时但脚本其实已经注入；继续尝试 RPC。
        print('[probe] script.load warning: %s' % e, flush=True)

    dev.resume(pid)
    print('[probe] resumed', flush=True)

    time.sleep(4)

    result = None
    try:
        exp = script.exports_sync
        status = exp.status()
        print('[probe] status-before=%s' % str(status)[:600], flush=True)

        # 真机桥接验证过的顺序：先 signRequest 触发组件初始化，再调 native 70102。
        sign_req = exp.signRequest(json.dumps({
            'input': INPUT,
            'appKey': '21646297',
            'api': API,
        }, ensure_ascii=False))
        print('[probe] SIGNREQUEST=%s' % str(sign_req)[:1500], flush=True)

        status = exp.status()
        print('[probe] status-after=%s' % str(status)[:600], flush=True)

        result = exp.sign70102(json.dumps({
            'input': INPUT,
            'appKey': '21646297',
            'api': API,
            'requestId': 'r_emulator_probe',
        }, ensure_ascii=False))
        print('[probe] SIGN70102=%s' % str(result)[:4000], flush=True)
    except Exception as e:
        print('[probe] rpc failed: %s' % e, flush=True)
        result = {'error': str(e)}

    with open(LOG, 'w', encoding='utf-8') as f:
        f.write('\n'.join(messages))
    print('[probe] messages saved to %s' % LOG, flush=True)

    try:
        session.detach()
    except Exception:
        pass

    return result


if __name__ == '__main__':
    main()

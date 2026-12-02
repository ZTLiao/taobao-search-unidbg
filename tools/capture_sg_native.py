#!/usr/bin/env python3
"""Hook 真机 SecurityGuard 插件 dex 的 doCommandNative，抓 70102/20102 ground truth。

用 pyenv 3.11.9 的 frida 17.16.4。attach 前台淘宝，加载 java_bridge +
hook_sg_native（同一 script 上下文），可选触发一次 sendSms 让 70102/20102 被调用。

用法：
  python.exe tools/capture_sg_native.py                # 只观察自然流量 20s
  python.exe tools/capture_sg_native.py --send --phone 15900000000 --wait 30
"""
import argparse
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BRIDGE = os.path.join(HERE, "frida", "java_bridge.js")
HOOK = os.path.join(HERE, "frida", "hook_sg_native.js")
OUT = os.path.join(ROOT, "target", "real-device", "sg_native.log")
PKG = "com.taobao.taobao"

SEND_JS = r"""
setTimeout(function () {
  try {
    Java.perform(function () {
      var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
      var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
      BP.loginId = '__PHONE__';
      BP.countryCode = '86';
      BP.phoneCode = '86';
      BP.sdkTraceId = 'sms_sg_' + Date.now();
      BP.site = 0;
      BP.hid = 0;
      BP.ext = Java.use('java.util.HashMap').$new();
      BP.source = 'taobao';
      BP.scene = 'login';
      BP.tokenType = 'Login';
      console.log('[SG_TRIGGER] sendSmsByLogin');
      LC.getInstance().sendSmsByLogin(BP, null);
    });
  } catch (e) { console.log('[SG_TRIGGER] err=' + String(e)); }
}, 1500);
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--phone", default="15900000000")
    ap.add_argument("--wait", type=int, default=20)
    args = ap.parse_args()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    print("[sg] frida", frida.__version__)
    dev = frida.get_usb_device(timeout=10000)
    pid = None
    for p in dev.enumerate_processes():
        if p.name == PKG:
            pid = p.pid
            break
    if pid is None:
        print("[sg] taobao not running, spawn")
        pid = dev.spawn([PKG])
        dev.resume(pid)
        time.sleep(6)
    print("[sg] attach pid=", pid)

    session = dev.attach(pid)
    with open(BRIDGE, encoding="utf-8") as f:
        bridge_src = f.read()
    with open(HOOK, encoding="utf-8") as f:
        hook_src = f.read()
    src = bridge_src + "\n" + hook_src
    if args.send:
        src += "\n" + SEND_JS.replace("__PHONE__", args.phone)
    script = session.create_script(src)

    lines = []
    def on_message(msg, data):
        txt = ""
        if msg.get("type") == "send":
            txt = str(msg.get("payload", ""))
        elif msg.get("type") == "error":
            txt = "[SCRIPT_ERROR] " + str(msg.get("description", ""))
        else:
            return
        print("[js]", txt[:1000])
        lines.append(txt)

    script.on("message", on_message)
    script.load()
    deadline = time.time() + args.wait
    while time.time() < deadline:
        time.sleep(1)

    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("[sg] saved", OUT, "lines=", len(lines))
    session.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""触发真机 App 自身 sendSmsByLogin，hook MTOPWrapper.processMtopResponse 观察网关返回。

判断真机 App 发码是否被 TMD/Baxia / USER_VALIDATE 拦截。不破解验证码。
"""
import os
import sys
import time
import frida

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BRIDGE = os.path.join(HERE, "frida", "java_bridge.js")
HOOK = os.path.join(HERE, "frida", "hook_mtop_listener.js")
OUT = os.path.join(ROOT, "target", "real-device", "login_response.log")
PKG = "com.taobao.taobao"
PHONE = "15900000000"

TRIGGER = r"""
setTimeout(function () {
  try {
    Java.perform(function () {
      var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
      var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
      BP.loginId = '%s';
      BP.countryCode = '86';
      BP.phoneCode = '86';
      BP.sdkTraceId = 'sms_resp_' + Date.now();
      BP.site = 0;
      BP.hid = 0;
      BP.ext = Java.use('java.util.HashMap').$new();
      BP.source = 'taobao';
      BP.scene = 'login';
      BP.tokenType = 'Login';
      console.log('[TRIGGER] sendSmsByLogin real');
      LC.getInstance().sendSmsByLogin(BP, null);
    });
  } catch (e) { console.log('[TRIGGER] err=' + String(e)); }
}, 15000);
""" % PHONE


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    dev = frida.get_usb_device(timeout=10000)
    pid = None
    for p in dev.enumerate_processes():
        if p.name == PKG:
            pid = p.pid
            break
    if pid is None:
        print("[resp] spawn", PKG)
        pid = dev.spawn([PKG])
        dev.resume(pid)
        time.sleep(2)
    print("[resp] attach pid=", pid)
    session = None
    import frida as _frida
    for attempt in range(6):
        try:
            session = dev.attach(pid)
            break
        except Exception as e:
            print("[resp] attach retry", attempt, str(e)[:80])
            time.sleep(3)
            # 重新找主进程
            for p in dev.enumerate_processes():
                if p.name == PKG:
                    pid = p.pid
                    break
    if session is None:
        print("[resp] attach failed")
        return 1
    with open(BRIDGE, encoding="utf-8") as f:
        bridge = f.read()
    with open(HOOK, encoding="utf-8") as f:
        hook = f.read()
    script = session.create_script(bridge + "\n" + hook + "\n" + TRIGGER)
    lines = []
    def on_msg(msg, data):
        txt = ""
        if msg.get("type") == "send":
            txt = str(msg.get("payload", ""))
        elif msg.get("type") == "error":
            txt = "[ERR] " + str(msg.get("description", ""))
        else:
            return
        print("[js]", txt[:600])
        lines.append(txt)
    script.on("message", on_msg)
    script.load()
    t = time.time() + 42
    while time.time() < t:
        time.sleep(1)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("[resp] saved", OUT)
    session.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())

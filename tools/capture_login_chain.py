#!/usr/bin/env python3
"""真机抓淘宝登录完整链路并落盘。

用法（frida 客户端：pyenv 3.11.9）：
  python.exe tools/capture_login_chain.py --baseline
  python.exe tools/capture_login_chain.py --send --phone 15900000000
  python.exe tools/capture_login_chain.py --login 123456 --phone 15900000000 --sid <sid>

只调用 App 自身的登录 SDK，不破解验证码。短信发送仅在用户确认本人号码后执行。
"""
import argparse
import json
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BRIDGE = os.path.join(HERE, "frida", "java_bridge.js")
SCRIPT = os.path.join(HERE, "frida", "capture_login_chain.js")
OUT = os.path.join(ROOT, "target", "real-device")
PKG = "com.taobao.taobao"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--login", metavar="CODE")
    ap.add_argument("--phone", default="")
    ap.add_argument("--sid", default="")
    ap.add_argument("--wait", type=int, default=20)
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    print("[chain] frida", frida.__version__)
    dev = frida.get_usb_device(timeout=10000)
    pid = None
    for p in dev.enumerate_processes():
        if p.name == PKG:
            pid = p.pid
            break
    if pid is None:
        print("[chain] 主进程未运行，spawn...")
        pid = dev.spawn([PKG])
        dev.resume(pid)
        time.sleep(6)
    print("[chain] attach pid=", pid)

    session = dev.attach(pid)
    # Frida 17 不再内置 Java bridge；必须与业务 hook 合并到同一个脚本上下文。
    with open(BRIDGE, encoding="utf-8") as f:
        bridge_src = f.read()
    with open(SCRIPT, encoding="utf-8") as f:
        chain_src = f.read()
    src = bridge_src + "\n" + chain_src
    script = session.create_script(src)

    errors = []
    def on_message(msg, data):
        if msg.get("type") == "error":
            errors.append(msg.get("description", ""))
            print("[script error]", str(msg.get("description", "")))
            if msg.get("stack"):
                print("[script stack]", str(msg.get("stack"))[:1200])
        elif msg.get("type") == "send":
            print("[js]", str(msg.get("payload", ""))[:300])
    script.on("message", on_message)
    script.load()
    time.sleep(2)

    def dump():
        try:
            v = script.exports_sync.dump()
            return json.loads(v) if isinstance(v, str) else v
        except Exception as e:
            return {"error": str(e)}

    base = dump()
    with open(os.path.join(OUT, "login_baseline.json"), "w", encoding="utf-8") as f:
        json.dump(base, f, ensure_ascii=False, indent=2)
    print("[chain] hooks=", base.get("hookStatus"))
    print("[chain] baseline params keys=", list((base.get("params") or {}).keys())[:20])

    if args.probe:
        print("[chain] probe=", str(script.exports_sync.probe())[:4000])

    if args.send:
        if not args.phone:
            print("[chain] --send 需要 --phone")
            return 2
        print("[chain] 调用 App 自身 sendSmsByLogin，手机号=", args.phone)
        print("[chain] return=", script.exports_sync.sendSms(args.phone))

    if args.login:
        if not args.phone:
            print("[chain] --login 需要 --phone")
            return 2
        print("[chain] 调用 App 自身 smsLogin")
        print("[chain] return=", script.exports_sync.smsLogin(args.phone, args.login, args.sid))

    if args.send or args.login:
        deadline = time.time() + args.wait
        last = None
        while time.time() < deadline:
            time.sleep(2)
            last = dump()
            evs = last.get("events") or []
            if any(e.get("kind") in ("onSuccess", "onError") for e in evs):
                break
        name = "login_send_capture.json" if args.send else "login_confirm_capture.json"
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            json.dump(last or {}, f, ensure_ascii=False, indent=2)
        print("[chain] 已写入", os.path.join(OUT, name))
        evs = (last or {}).get("events") or []
        for e in evs[-12:]:
            print("  EVENT", e.get("kind"), str(e.get("code", ""))[:80], str(e.get("msg", ""))[:160])

    session.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())

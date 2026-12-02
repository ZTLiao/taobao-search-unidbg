#!/usr/bin/env python3
"""通用 frida 探针：加载 java_bridge + 指定 hook 脚本，attach/spawn 淘宝，收集日志。"""
import os
import sys
import time
import frida

HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.join(HERE, "frida", "java_bridge.js")
PKG = "com.taobao.taobao"

script_name = sys.argv[1] if len(sys.argv) > 1 else "probe_callback.js"
wait = int(sys.argv[2]) if len(sys.argv) > 2 else 12
HOOK = os.path.join(HERE, "frida", script_name)

dev = frida.get_usb_device(timeout=10000)
pid = None
for p in dev.enumerate_processes():
    if p.name == PKG:
        pid = p.pid
        break
spawned = False
if pid is None:
    print("[probe] spawn")
    pid = dev.spawn([PKG])
    spawned = True
    dev.resume(pid)
    time.sleep(2)
print("[probe] pid=", pid)
session = None
for a in range(8):
    try:
        session = dev.attach(pid)
        break
    except Exception as e:
        print("retry", a, str(e)[:70])
        time.sleep(3)
        for p in dev.enumerate_processes():
            if p.name == PKG:
                pid = p.pid
                break
if session is None:
    print("ATTACH_FAILED")
    sys.exit(1)

with open(BRIDGE, encoding="utf-8") as f:
    bridge = f.read()
with open(HOOK, encoding="utf-8") as f:
    hook = f.read()
script = session.create_script(bridge + "\n" + hook)

def on_msg(msg, data):
    if msg.get("type") == "send":
        print(str(msg.get("payload", ""))[:1500])
    elif msg.get("type") == "error":
        print("[ERR]", str(msg.get("description", ""))[:500])
script.on("message", on_msg)
script.load()
time.sleep(wait)
session.detach()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端短信验证码提交（mtop.alibaba.havana.login.smslogin）。

复用 smssend 时的模拟设备画像与 data 结构，注入 smsCode / smsSid，
经 70102 现场同源四头 + 38 头 H3 提交，并从响应头提取会话 Cookie。

用法：
  python tools/pure_server_smslogin_confirm.py 18819343569 1234 sm2_xxx C_confirm_43569
  MTOP_BIND_IP=192.168.40.246 python tools/pure_server_smslogin_confirm.py ...
"""
import io
import json
import os
import subprocess
import sys
import time

ROOT = os.getcwd()
CP = "target/classes;target/test-classes;" + io.open("target/cp.txt", encoding="utf-8").read().strip().replace(":", ";")


def run(cmd, **kw):
    print("[RUN]", " ".join(cmd[:3]), flush=True)
    return subprocess.run(cmd, cwd=ROOT, **kw)


def main():
    phone = sys.argv[1] if len(sys.argv) > 1 else ""
    code = sys.argv[2] if len(sys.argv) > 2 else ""
    sid = sys.argv[3] if len(sys.argv) > 3 else ""
    tag = sys.argv[4] if len(sys.argv) > 4 else "C_smslogin_confirm"
    if not (phone.isdigit() and code.isdigit() and 4 <= len(code) <= 8 and sid):
        print("[CONFIRM] 参数错误：need phone code(4-8位) smsSid [tag]", flush=True)
        return 2

    t = int(time.time())
    t_ms = t * 1000
    data_path = "target/pure-server-data-sim.json"
    profile = "config/pure-server-device.json"
    src = json.load(io.open(data_path, encoding="utf-8"))
    outer = json.loads(src["data"])
    li = json.loads(outer["loginInfo"])
    li["loginId"] = phone
    li["smsCode"] = code
    li["smsSid"] = sid
    li["t"] = t_ms
    outer["loginInfo"] = json.dumps(li, separators=(",", ":"), ensure_ascii=False)
    rc = json.loads(outer.get("riskControlInfo", "{}"))
    if rc:
        rc["t"] = str(t_ms)
        outer["riskControlInfo"] = json.dumps(rc, separators=(",", ":"), ensure_ascii=False)
    data_str = json.dumps(outer, separators=(",", ":"), ensure_ascii=False)
    confirm_data = "target/pure-server-smslogin-data.json"
    io.open(confirm_data, "w", encoding="utf-8").write(json.dumps({"data": data_str}, ensure_ascii=False))

    sign_out = "target/pure-server-smslogin-sign.json"
    api = "mtop.alibaba.havana.login.smslogin"
    java_cmd = ["java", "-cp", CP,
                "-Dexport.profile=" + profile,
                "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                "-Dexport.data=" + confirm_data,
                "-Dexport.t=" + str(t),
                "-Dexport.out=" + sign_out,
                "-Dexport.api=" + api,
                "com.taobao.search.sign.PureServerSignExport"]
    r = run(java_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
    out = r.stdout.decode("utf-8", "replace")
    four = [l for l in out.splitlines() if "FOUR " in l]
    print("\n".join(four) or out[-500:], flush=True)
    if r.returncode != 0 or not four:
        return 3

    r = run([sys.executable, "tools/pure_server_full_headers.py", sign_out, profile, tag],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    print(r.stdout.decode("utf-8", "replace"), flush=True)
    if r.returncode != 0:
        return 1

    log = io.open("target/h3-verify-%s.log" % tag, encoding="utf-8", errors="replace").read()
    cookies = []
    for ln in log.splitlines():
        if "[receive report] set-cookie" in ln.lower():
            cookies.append(ln.split("=", 1)[-1].strip().split(";", 1)[0])
    ck = "; ".join(cookies)
    io.open("target/smslogin-cookies.txt", "w", encoding="utf-8").write(ck)
    v = json.load(io.open("target/h3-verify-%s.json" % tag, encoding="utf-8"))
    print("[CONFIRM] ret=%s sret=%s status=%s cookieCount=%d" % (v.get("ret"), v.get("sret"), v.get("status"), len(cookies)), flush=True)
    print("[CONFIRM] body=", v.get("body", "")[:600], flush=True)
    return 0 if (v.get("ret") == "SUCCESS" and ck) else 1


if __name__ == "__main__":
    sys.exit(main())

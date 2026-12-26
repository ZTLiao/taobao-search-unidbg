#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端短信验证码提交（mtop.alibaba.havana.login.smslogin）。

复用 smssend 时的模拟设备画像与 data 结构，注入 smsCode / smsSid，
经 70102 现场同源四头 + 38 头 H3 提交，并从响应头提取会话 Cookie。

用法：
  python tools/pure_server_smslogin_confirm.py <PHONE> <CODE> <SMS_SID> <TAG>
  MTOP_BIND_IP=192.168.40.246 python tools/pure_server_smslogin_confirm.py ...
"""
import gzip
import io
import json
import os
import subprocess
import sys
import time


def extract_cookies(tag):
    """从 smslogin 响应体（可能是 gzip）的 returnValue.data.cookies 提取有效 Cookie 串。"""
    path = "target/h3-verify-%s-body.json" % tag
    if not os.path.isfile(path):
        return ""
    raw = io.open(path, "rb").read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    v = json.loads(raw.decode("utf-8", "replace"))
    inner = v.get("data", {}).get("returnValue", {}).get("data")
    if isinstance(inner, str):
        try:
            inner = json.loads(inner)
        except Exception:
            return ""
    if not isinstance(inner, dict):
        return ""
    pairs = {}
    for c in inner.get("cookies", []):
        parts = [x.strip() for x in c.split(";")]
        if len(parts) < 2 or "1970" in parts[1]:  # 过期清理项
            continue
        if "Domain=.taobao.com" not in parts[1] and "Domain=.m.taobao.com" not in parts[1]:
            continue
        kv = parts[0]
        if "=" not in kv:
            continue
        k, val = kv.split("=", 1)
        if val == "":
            continue
        pairs[k] = kv
    return "; ".join(pairs.values())

ROOT = os.getcwd()
CP = "target/classes;target/test-classes;" + io.open("target/cp.txt", encoding="utf-8").read().strip().replace(":", ";")


def run(cmd, **kw):
    print("[RUN]", " ".join(cmd[:3]), flush=True)
    return subprocess.run(cmd, cwd=ROOT, **kw)


def main():
    # 复用已有响应提取 Cookie，不重复提交一次性验证码：
    #   python tools/pure_server_smslogin_confirm.py --from-response <tag>
    if len(sys.argv) > 2 and sys.argv[1] == "--from-response":
        tag = sys.argv[2]
        ck = extract_cookies(tag)
        io.open("target/smslogin-cookies.txt", "w", encoding="utf-8").write(ck)
        print("[CONFIRM] reuse %s cookieCount=%d cookieLen=%d" % (tag, len(ck.split("; ")) if ck else 0, len(ck)), flush=True)
        return 0 if ck else 1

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
    long_state = os.environ.get("PURE_LONG_WUA_STATE", "")
    if long_state:
        java_cmd.insert(3, "-Dexport.long-wua-state=" + long_state)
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

    ck = extract_cookies(tag)
    io.open("target/smslogin-cookies.txt", "w", encoding="utf-8").write(ck)
    v = json.load(io.open("target/h3-verify-%s.json" % tag, encoding="utf-8"))
    cookies = ck.split("; ") if ck else []
    print("[CONFIRM] ret=%s sret=%s status=%s cookieCount=%d" % (v.get("ret"), v.get("sret"), v.get("status"), len(cookies)), flush=True)
    return 0 if (v.get("ret") == "SUCCESS" and ck) else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""H3 单变量 A/B 探针：复用已验签的 209B 四头链路，逐项定位 419 触发条件。

用法示例：
  python tools/h3_ab_probe.py --tag T_search_main --api mtop.relationrecommend.MtopRecommend.recommend \
      --data-file target/ab-search-main.json \
      --page-url taobao://s.taobao.com/search --page-name com.taobao.search.uniform.SearchActivity
"""
import argparse
import io
import json
import os
import subprocess
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import h3_image_search as h3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--api", default=h3.API)
    ap.add_argument("--data-file", default="target/h3-image-search-data.json")
    ap.add_argument("--page-url", default="http://m.taobao.com/index.htm")
    ap.add_argument("--page-name", default="com.taobao.tao.welcome.Welcome")
    ap.add_argument("--no-cookie", action="store_true")
    ap.add_argument("--no-sid-uid", action="store_true")
    ap.add_argument("--extra-header", action="append", default=[])
    a = ap.parse_args()

    profile = "config/pure-server-device.json"
    p = json.load(io.open(profile, encoding="utf-8"))
    ck_path = "config/login-auth/cookies.txt"
    ck = io.open(ck_path, encoding="utf-8").read().strip() if os.path.isfile(ck_path) else ""
    sid = uid = ""
    for part in ck.split("; "):
        if part.startswith("cookie2="): sid = part.split("=", 1)[1]
        if part.startswith("unb="): uid = part.split("=", 1)[1]
    ck = "; ".join(part for part in ck.split("; ")
                   if part.split("=", 1)[0] not in ("x5secdata", "x5step", "bxuuid"))
    if a.no_cookie:
        ck = ""
    if a.no_sid_uid:
        sid = uid = ""

    data = json.load(io.open(a.data_file, encoding="utf-8"))["data"]
    t = int(time.time())
    data_file = "target/h3-ab-data.json"
    io.open(data_file, "w", encoding="utf-8").write(json.dumps({"data": data}, ensure_ascii=False))
    sign_out = "target/h3-ab-sign.json"
    java_cmd = ["java", "-cp", h3.CP,
                "-Dexport.profile=" + profile,
                "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                "-Dsg.rootfs=true",
                "-Dsg.rootfs.dir=target/rootfs/default",
                "-Dexport.data=" + data_file,
                "-Dexport.t=" + str(t),
                "-Dexport.out=" + sign_out,
                "-Dexport.api=" + a.api,
                "-Dexport.sid=" + sid,
                "-Dexport.uid=" + uid,
                "-Dexport.utdid=" + p["utdid"],
                "-Dexport.devid=" + p["deviceId"],
                "-Dexport.umt=" + p["umt"],
                "-Dexport.page-id=" + a.page_url,
                "-Dexport.page-name=" + a.page_name,
                "com.taobao.search.sign.PureServerSignExport"]
    r = subprocess.run(java_cmd, cwd=h3.ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
    out = r.stdout.decode("utf-8", "replace")
    four = [l for l in out.splitlines() if "FOUR " in l]
    print("\n".join(four) or out[-800:], flush=True)
    if not four:
        return 2
    s = json.load(io.open(sign_out, encoding="utf-8"))
    if len(s.get("x-mini-wua", "")) < 200:
        print("[AB] 拒绝发包：短 wua", flush=True)
        return 4
    ua = p["appUa"].replace("10.69.10", "10.69.0")
    regid = p.get("regid") or ("reg0" + __import__("base64").urlsafe_b64encode(
        __import__("hashlib").sha256((s["utdid"] + "|" + s["deviceId"]).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")[:28])
    orange_dq = os.environ.get("MTOP_ORANGE_DQ", (
        "appKey=21646297&appVersion=10.69.0"
        "&clientAppIndexVersionDp=1120261225011203094"
        "&clientAppIndexVersionSwitch=2026121414354080132"))
    heads = {
        "Accept-Encoding": "zstd, gzip",
        "x-nw-fm": "ap=1",
        "x-gst": h3.h3enc(s["x-gst"]),
        "x-user-unit": "unsh",
        "x-umt": h3.h3enc(s["x-umt"]),
        "x-c-traceid": h3.h3enc(s["x-c-traceid"]),
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "content-type": "application/x-www-form-urlencoded;charset=UTF-8",
        "x-system-lang": "zh-CN",
        "x-pv": "6.3",
        "cro-privacy-recommend-switch": "noUid",
        "x-ttid": h3.h3enc(s["ttid"]),
        "x-falco-id": h3.h3enc(s["x-c-traceid"]),
        "c-launch-info": "0,0,%d,%d,1" % (t * 1000, t * 1000 - 240000),
        "x-appkey": "21646297",
        "x-app-ver": "10.69.0",
        "x-tb-user-font-setting": "standard",
        "x-bx-version": "6.8.260901",
        "x-devid": h3.h3enc(s["deviceId"]),
        "x-tb-user-interface-style": "light",
        "x-mini-wua": h3.h3enc(s["x-mini-wua"]),
        "x-regid": h3.h3enc(regid),
        "x-extdata": h3.h3enc("openappkey=DEFAULT_AUTH"),
        "user-agent": urllib.parse.quote_plus(ua),
        "x-features": "27",
        "x-nq": "WIFI",
        "x-sgext": h3.h3enc(s["x-sgext"]),
        "x-page-url": h3.h3enc(a.page_url),
        "x-page-name": h3.h3enc(a.page_name),
        "x-utdid": h3.h3enc(s["utdid"]),
        "x-app-conf-v": "0",
        "f-refer": "mtop",
        "x-sign": h3.h3enc(s["x-sign"]),
        "a-orange-dq": orange_dq,
        "x-nettype": "WIFI",
        "x-social-attr": "3",
        "x-t": str(t),
        "x-region-channel": "CN",
    }
    if ck:
        heads["cookie"] = ck
    if sid:
        heads["x-sid"] = h3.h3enc(sid)
    if uid:
        heads["x-uid"] = h3.h3enc(uid)
    for hdr in a.extra_header:
        k, v = hdr.split(":", 1)
        heads[k.strip()] = v.strip()
    body = "data=" + urllib.parse.quote(data, safe="")
    os.makedirs(h3.OUTDIR, exist_ok=True)
    body_path = os.path.abspath(os.path.join(h3.OUTDIR, "body.txt")).replace("\\", "/")
    io.open(body_path, "w", encoding="utf-8").write(body)
    dump = os.path.abspath("target/h3-verify-%s-body.json" % a.tag)
    conf = ["# h3 ab probe",
            "PATH /gw/" + a.api + "/1.0/",
            "HOST " + h3.HOST,
            "BODY_FILE " + body_path]
    conf += ["%s: %s" % (k, v) for k, v in heads.items()]
    conf_path = os.path.join(h3.OUTDIR, "mtop-request.conf")
    io.open(conf_path, "w", encoding="utf-8").write("\n".join(conf) + "\n")
    env = os.environ.copy()
    env["MTOP_NO_TP"] = "1"
    env["MTOP_RECV_BODY_DUMP"] = dump
    pr = subprocess.run([h3.EXE, "--conf", "mtop-request.conf"], cwd=os.path.join(h3.OUTDIR),
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    out = pr.stdout.decode("utf-8", "replace")
    io.open("target/h3-verify-%s.log" % a.tag, "w", encoding="utf-8").write(out)
    ret = status = "?"
    for ln in out.splitlines():
        if "x-retcode" in ln: ret = ln.split("=", 1)[-1].strip()
        if ":status" in ln and "report" in ln: status = ln.split("=", 1)[-1].strip()
    btxt = io.open(dump, encoding="utf-8", errors="replace").read() if os.path.exists(dump) else ""
    print("[AB][%s] api=%s status=%s ret=%s punish=%s headers=%d" % (
        a.tag, a.api, status, ret, "bxpunish" in out, len(heads)), flush=True)
    print("[AB] body=", btxt[:400], flush=True)
    return 0 if ret == "SUCCESS" else 1


if __name__ == "__main__":
    sys.exit(main())

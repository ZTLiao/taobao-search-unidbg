#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端拍立淘识图搜索（HTTP/1.1 直发，复用 209B 长 wua + 41 头 + 持久化登录态）。

与 H3 通道共用完全相同的 70102 四头、页面上下文和登录 Cookie；
绕开 native H3 客户端 body_accum 4KB 分片截断缺陷，直接收取完整明文 JSON 商品响应。
"""
import gzip
import io
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import h3_image_search as h3


def collect_items(node, out=None, depth=0):
    if out is None:
        out = []
    if node is None or depth > 8:
        return out
    if isinstance(node, dict):
        if any(k in node for k in ("title", "rawTitle", "itemTitle", "auctionId", "itemId")):
            out.append(node)
            return out
        for v in node.values():
            collect_items(v, out, depth + 1)
    elif isinstance(node, list):
        for v in node:
            collect_items(v, out, depth + 1)
    return out


def prepare(image_path):
    """组装纯服务端 70102 同源四头 + 41 头 + body；返回 (url, heads, body, t)。"""
    profile = "config/pure-server-device.json"
    p = json.load(io.open(profile, encoding="utf-8"))
    ck_path = os.environ.get("H3_PLT_COOKIE_FILE", "config/login-auth/cookies.txt")
    if not os.path.isfile(ck_path):
        ck_path = "target/smslogin-cookies.txt"
    ck = io.open(ck_path, encoding="utf-8").read().strip() if os.path.isfile(ck_path) else ""
    sid = uid = ""
    for part in ck.split("; "):
        if part.startswith("cookie2="): sid = part.split("=", 1)[1]
        if part.startswith("unb="): uid = part.split("=", 1)[1]
    if not ck or not sid or not uid:
        raise SystemExit("缺少完整登录 Cookie（cookie2 + unb）")
    ck = "; ".join(part for part in ck.split("; ")
                   if part.split("=", 1)[0] not in ("x5secdata", "x5step", "bxuuid"))
    challenge = os.environ.get("H3_PLT_CHALLENGE_COOKIE", "").strip()
    if challenge:
        ck = (ck + "; " + challenge) if ck else challenge
    print("[PLT] authCookie source=%s keys=%d" % (ck_path, len(ck.split("; "))), flush=True)

    t = int(time.time())
    data = h3.build_image_data(image_path, p["utdid"], t * 1000)
    data_file = "target/plt-http-data.json"
    io.open(data_file, "w", encoding="utf-8").write(json.dumps({"data": data}, ensure_ascii=False))
    sign_out = "target/plt-http-sign.json"
    page_url = os.environ.get("H3_PLT_PAGE_URL", "taobao://s.taobao.com/search")
    page_name = os.environ.get("H3_PLT_PAGE_NAME", "com.taobao.search.uniform.SearchActivity")
    java_cmd = ["java", "-cp", h3.CP,
                "-Dexport.profile=" + profile,
                "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                "-Dsg.rootfs=true", "-Dsg.rootfs.dir=target/rootfs/default",
                "-Dexport.data=" + data_file,
                "-Dexport.t=" + str(t),
                "-Dexport.out=" + sign_out,
                "-Dexport.api=" + h3.API,
                "-Dexport.sid=" + sid, "-Dexport.uid=" + uid,
                "-Dexport.utdid=" + p["utdid"], "-Dexport.devid=" + p["deviceId"],
                "-Dexport.umt=" + p["umt"],
                "-Dexport.page-id=" + page_url, "-Dexport.page-name=" + page_name,
                "com.taobao.search.sign.PureServerSignExport"]
    r = subprocess.run(java_cmd, cwd=h3.ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
    out = r.stdout.decode("utf-8", "replace")
    four = [l for l in out.splitlines() if "FOUR " in l]
    print("\n".join(four) or out[-800:], flush=True)
    if not four:
        raise RuntimeError("70102 未产出四头")
    s = json.load(io.open(sign_out, encoding="utf-8"))
    if len(s.get("x-mini-wua", "")) < 200:
        raise RuntimeError("x-mini-wua 退化为短态，拒绝发包")
    ua = p["appUa"].replace("10.69.10", "10.69.0")
    regid = p.get("regid") or ("reg0" + __import__("base64").urlsafe_b64encode(
        __import__("hashlib").sha256((s["utdid"] + "|" + s["deviceId"]).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")[:28])
    orange_dq = os.environ.get("MTOP_ORANGE_DQ", (
        "appKey=21646297&appVersion=10.69.0"
        "&clientAppIndexVersionDp=1120261225011203094"
        "&clientAppIndexVersionSwitch=2026121414354080132"))
    heads = {
        "Accept-Encoding": "identity",
        "x-nw-fm": "ap=1",
        "x-gst": s["x-gst"],
        "x-user-unit": "unsh",
        "x-umt": s["x-umt"],
        "x-c-traceid": s["x-c-traceid"],
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "x-system-lang": "zh-CN",
        "x-pv": "6.3",
        "cro-privacy-recommend-switch": "noUid",
        "x-ttid": s["ttid"],
        "x-falco-id": s["x-c-traceid"],
        "c-launch-info": "0,0,%d,%d,1" % (t * 1000, t * 1000 - 240000),
        "x-appkey": "21646297",
        "x-app-ver": "10.69.0",
        "x-tb-user-font-setting": "standard",
        "x-bx-version": "6.8.260901",
        "x-devid": s["deviceId"],
        "x-tb-user-interface-style": "light",
        "x-mini-wua": s["x-mini-wua"],
        "x-regid": regid,
        "x-extdata": "openappkey=DEFAULT_AUTH",
        "user-agent": ua,
        "x-features": "27",
        "x-nq": "WIFI",
        "x-sgext": s["x-sgext"],
        "x-page-url": page_url,
        "x-page-name": page_name,
        "x-utdid": s["utdid"],
        "x-app-conf-v": "0",
        "f-refer": "mtop",
        "x-sign": s["x-sign"],
        "a-orange-dq": orange_dq,
        "x-nettype": "WIFI",
        "x-social-attr": "3",
        "x-t": str(t),
        "x-sid": sid,
        "x-uid": uid,
        "x-region-channel": "CN",
        "cookie": ck,
    }
    body = ("data=" + urllib.parse.quote(data, safe="")).encode("utf-8")
    url = "https://guide-acs.m.taobao.com/gw/" + h3.API + "/1.0/"
    return url, heads, body, t


def save_result(tag, status, rheads, raw, t, nheads):
    if rheads.get("content-encoding") == "gzip" or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    btxt = raw.decode("utf-8", "replace")
    ret = rheads.get("x-retcode", "?")
    sret = rheads.get("x-aserver-sret", "?")
    io.open("target/h3-verify-%s-body.json" % tag, "w", encoding="utf-8").write(btxt)
    io.open("target/h3-verify-%s.log" % tag, "w", encoding="utf-8").write(
        "\n".join("[receive report] %s = %s" % (k, v) for k, v in rheads.items())
        + "\n[receive report] :status = %s\n" % status)
    root = None
    try:
        root = json.loads(btxt)
    except Exception:
        pass
    items = collect_items(root) if root else []
    print("[PLT][%s] status=%s ret=%s sret=%s bodyLen=%d items=%d" % (
        tag, status, ret, sret, len(btxt), len(items)), flush=True)
    if items:
        for it in items[:3]:
            print("  -", str(it.get("title") or it.get("rawTitle") or "")[:80], flush=True)
    json.dump({"tag": tag, "status": status, "ret": ret, "sret": sret,
               "t": t, "headers": nheads, "bodyLen": len(btxt), "items": items[:60],
               "body": btxt[:2000]},
              io.open("target/h3-verify-%s.json" % tag, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    return 0 if ret == "SUCCESS" and items else 1


def main():
    image_path = sys.argv[1] if len(sys.argv) > 1 else "C:/tmp/tb_img/iphone18-pro.png"
    tag = sys.argv[2] if len(sys.argv) > 2 else "C_plt_http_1"
    url, heads, body, t = prepare(image_path)
    req = urllib.request.Request(url, data=body, headers=heads, method="POST")
    ctx = ssl._create_unverified_context()
    try:
        resp = urllib.request.urlopen(req, timeout=90, context=ctx)
        status = resp.status
        rheads = dict((k.lower(), v) for k, v in resp.headers.items())
        raw = resp.read()
    except urllib.error.HTTPError as e:
        status = e.code
        rheads = dict((k.lower(), v) for k, v in e.headers.items())
        raw = e.read()
    return save_result(tag, status, rheads, raw, t, len(heads))


if __name__ == "__main__":
    sys.exit(main())

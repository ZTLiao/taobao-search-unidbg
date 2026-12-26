#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从同一次真机 H3 会话固化「长 wua 设备态」同源包。

同源判据：
  - H3 抓包中的 x-t 必须等于 diag-real-body.json riskControlInfo.t 的秒级值
  - 293 字符 x-mini-wua（raw 219B）、60 字符 x-gst（raw 44B）、32 字符 x-umt（raw 24B）
    与 285 字符 riskControlInfo.wua（raw 212B）来自同一会话，不允许跨场次拼接

用法：
  python tools/long_wua_state.py [capture_log] [diag_body_json] [out_json]
默认：
  target/real-h3-capture2.log target/diag-real-body.json config/long-wua-state.json
"""
import base64
import io
import json
import os
import re
import sys
import urllib.parse

ROOT = os.getcwd()


def parse_h3_headers(path):
    txt = io.open(path, encoding="utf-8", errors="replace").read()
    heads = {}
    for line in txt.splitlines():
        m = re.search(r"\[H3HDR\]\s+(\S+)\s*=\s*(.*)$", line)
        if m:
            heads[m.group(1)] = urllib.parse.unquote(m.group(2).strip())
    return heads


def b64_raw_len(s):
    try:
        return len(base64.b64decode(s + "=" * ((4 - len(s) % 4) % 4)))
    except Exception:
        return -1


def main():
    cap = sys.argv[1] if len(sys.argv) > 1 else "target/real-h3-capture2.log"
    body = sys.argv[2] if len(sys.argv) > 2 else "target/diag-real-body.json"
    out = sys.argv[3] if len(sys.argv) > 3 else "config/long-wua-state.json"

    h = parse_h3_headers(cap)
    b = json.load(io.open(body, encoding="utf-8"))
    risk = json.loads(b["riskControlInfo"])
    login = json.loads(b["loginInfo"])

    t_sec = int(h["x-t"])
    risk_t = int(risk["t"]) // 1000
    assert t_sec == risk_t, "同源判据失败: x-t=%d vs riskControlInfo.t=%d" % (t_sec, risk_t)

    mini = h["x-mini-wua"]
    wua = risk["wua"]
    gst = h["x-gst"]
    umt = h["x-umt"]
    sgext = h.get("x-sgext", "")
    sign = h.get("x-sign", "")

    assert len(mini) == 293 and b64_raw_len(mini) == 219, "x-mini-wua 长度异常"
    assert len(wua) == 285 and b64_raw_len(wua.replace("-", "+").replace("_", "/")) == 212, "risk wua 长度异常"
    assert len(gst) == 60 and b64_raw_len(gst) == 44, "x-gst 长度异常"
    assert len(umt) == 32 and b64_raw_len(umt) == 24, "x-umt 长度异常"
    assert gst == h["x-gst"] and umt == risk["umidToken"], "x-umt 与 data.umidToken 不同源"

    gst_raw = base64.b64decode(gst)
    assert gst_raw[:2] == b"\x33\x3f" and gst_raw[-2:] == b"\x4d\x40", "x-gst 设备态信封异常"

    state = {
        "_source": "%s + %s (x-t=%d, x-c-traceid=%s)" % (cap, body, t_sec, h.get("x-c-traceid", "")),
        "xT": str(t_sec),
        "xTraceId": h.get("x-c-traceid", ""),
        "xMiniWua": mini,
        "riskWua": wua,
        "xGst": gst,
        "xUmt": umt,
        "xSgext": sgext,
        "xSign": sign,
        "lengths": {
            "xMiniWua": len(mini),
            "xMiniWuaRaw": b64_raw_len(mini),
            "riskWua": len(wua),
            "riskWuaRaw": b64_raw_len(wua.replace("-", "+").replace("_", "/")),
            "xGst": len(gst),
            "xGstRaw": len(gst_raw),
            "xUmt": len(umt),
            "xUmtRaw": b64_raw_len(umt),
        },
    }
    io.open(out, "w", encoding="utf-8").write(json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    print("[LONG-WUA] wrote %s" % out)
    print("[LONG-WUA] same-source x-t=%d trace=%s mini=%d/%dB riskWua=%d/%dB gst=%d/%dB umt=%d" % (
        t_sec, state["xTraceId"], len(mini), b64_raw_len(mini), len(wua),
        b64_raw_len(wua.replace("-", "+").replace("_", "/")), len(gst), len(gst_raw), len(umt)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

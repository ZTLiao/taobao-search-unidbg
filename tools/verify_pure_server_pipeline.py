#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""严格纯服务端四头链路离线自检（不发网络请求）。

连续执行 N 轮（默认 3 轮）：全新模拟设备身份 → 纯服务端 build.prop →
smssend data → unidbg 70102 四头；逐轮校验：
  1. 四头完整性与 x-sgext 编解码往返 EXACT
  2. x-sgext count / pre12 / 550B 字段表补丁命中
  3. data 结构（顶层 3 个 JSON 字符串段）与 wua 留空
  4. 设备画像 / build.prop / 四头产物零真机身份残留
"""
import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sgext_codec

ROOT = os.getcwd()
CP = "target/classes;target/test-classes;" + io.open("target/cp.txt", encoding="utf-8").read().strip().replace(":", ";")
# 历史真机身份片段的 SHA-256 前缀（不把明文身份写进开源代码），
# 用于在每轮产物中自动检测是否误混入真机参数。
REAL_TOKEN_HASHES = {
    "b16ddecc33ccce0f", "b0d20c01d12b7b36", "8a959001905524ff",
    "224c45dee47bc8a8", "ceb8f847f1f48517", "efeb905847e424f1",
}
REAL_SUBSTRINGS = ["TrebleDroid", "cb76b262"]


def run(cmd, **kw):
    r = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    if r.returncode != 0:
        raise RuntimeError("cmd failed: %s\n%s" % (cmd, r.stderr.decode("utf-8", "replace")[-500:]))
    return r.stdout.decode("utf-8", "replace")


def check_roundtrip(b64_sgext):
    raw = base64.b64decode(b64_sgext)
    dec = sgext_codec.decode(raw)
    assert sgext_codec.encode(dec) == raw, "sgext codec round-trip mismatch"
    return dec


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    phone = sys.argv[2] if len(sys.argv) > 2 else "18819343562"
    results = []
    for i in range(n):
        t = int(time.time())
        run([sys.executable, "tools/build_pure_server_data.py", str(t), phone, "fresh"])
        run([sys.executable, "tools/build_pure_server_env.py", "config/pure-server-device.json"])
        out = run(["java", "-cp", CP,
                   "-Dexport.profile=config/pure-server-device.json",
                   "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                   "-Dexport.data=target/pure-server-data-sim.json",
                   "-Dexport.t=" + str(t),
                   "-Dexport.out=target/pure-server-sign-sim.json",
                   "com.taobao.search.sign.PureServerSignExport"])

        s = json.load(io.open("target/pure-server-sign-sim.json", encoding="utf-8"))
        p = json.load(io.open("config/pure-server-device.json", encoding="utf-8"))
        bp = io.open("config/pure-server-build.prop", encoding="utf-8").read()
        blob = json.dumps(s, ensure_ascii=False) + json.dumps(p, ensure_ascii=False) + bp
        leaks = [m for m in REAL_SUBSTRINGS if m in blob]
        for token in set(re.findall(r"[A-Za-z0-9_+/=-]{16,}", blob)):
            if hashlib.sha256(token.encode("utf-8")).hexdigest()[:16] in REAL_TOKEN_HASHES:
                leaks.append(token[:8] + "...")
        assert not leaks, "real-device marker leaked: %s" % leaks

        four = [l for l in out.splitlines() if "FOUR " in l][-1]
        assert "fieldPatchCnt=1" in four, "field list patch not hit: " + four
        assert "premidPatchCnt=12" in four and "countPatchCnt=1" in four, four
        assert len(s["x-sign"]) == 102 and len(s["x-mini-wua"]) == 101, "head length mismatch"
        assert len(s["x-sgext"]) == 940 and int(s["sgextCount"], 16) == 0x14, "sgext length/count mismatch"

        dec = check_roundtrip(s["x-sgext"])
        assert dec["count"] == 0x14, "decoded count mismatch"

        data = json.loads(s["data"])
        assert sorted(data.keys()) == ["ext", "loginInfo", "riskControlInfo"], "data section structure mismatch"
        assert all(isinstance(v, str) for v in data.values()), "data sections must be JSON strings"
        assert json.loads(data["riskControlInfo"]).get("wua") == "", "riskControlInfo.wua must be empty"
        assert json.loads(data["loginInfo"])["loginId"] == phone, "phone mismatch"

        results.append({"i": i + 1, "t": t, "utdid": s["utdid"], "umt": s["x-umt"],
                        "sign": len(s["x-sign"]), "sgext": len(s["x-sgext"]),
                        "mini": len(s["x-mini-wua"]), "count": dec["count"],
                        "pre12": dec["pre"][:12].hex(), "leaks": 0})
        print("[V%d] OK t=%d utdid=%s sign=%d sgext=%d mini=%d count=0x%02x pre12=%s leaks=0" % (
            i + 1, t, s["utdid"], len(s["x-sign"]), len(s["x-sgext"]),
            len(s["x-mini-wua"]), dec["count"], dec["pre"][:12].hex()), flush=True)

    pre12s = set(r["pre12"] for r in results)
    assert len(pre12s) == 1, "pre12 differs across runs: %s" % pre12s
    print("[VERIFY] %d/%d offline rounds PASS, pre12 stable=%s" % (n, n, pre12s.pop()), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

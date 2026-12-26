#!/usr/bin/env python3
"""构造带完整硬件字段的纯服务端硬件上报体，探测 UMID/eeid 签发条件。

依据公开文章《淘宝长x-mini-wua分析与破解》的硬件字段表（4 位哈希键），
在 6.8.260901 的 bi/cs/ct/bcu 结构上向 ct 注入完整硬件面，
按已复现算法 base64(AES-CBC(K=IV=48c2dce0af8d070aa7223587327c4d15,
zlib.compress(json,6)+PKCS7)) 生成上报体。
"""
import argparse
import base64
import json
import zlib

from Crypto.Cipher import AES

PLAIN = "target/pure-hw-report-plain.json"
KEY = bytes.fromhex("48c2dce0af8d070aa7223587327c4d15")
OUT = "target/hw-var-eeid.b64"


def pkcs7(data, bs=16):
    p = bs - len(data) % bs
    return data + bytes([p]) * p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plain", default=PLAIN)
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--no-hw", action="store_true", help="不注入文章硬件字段，只做 --set 补丁")
    ap.add_argument("--set", action="append", default=[], help="点分路径=值，如 cs.gs_uri=400001")
    args = ap.parse_args()
    j = json.load(open(args.plain, encoding="utf-8"))
    ct = j["ct"]
    # 文章中的 4 位哈希键硬件面 + 纯模拟设备值（不含任何真机身份）
    hw = {
        "403e": "coral", "aaca": "Pixel 4 XL", "b07c": "sm8150", "2b23": "Google",
        "2b09": "SP1A.210812.016", "f471": "12", "b8c8": "release-keys", "f31c": "31",
        "0048": "860000000000001", "1090": "460000000000001",
        "79c0": "89000000000000100001", "aaa0": "1080*2280", "a2c2": "1080*2280",
        "1462": "MPSS-SM8150-0727_1666_2b0e169", "f02e": "CHINA_MOBILE",
        "fd52": "google/coral/coral:12/SP1A.210812.016/7744874:user/release-keys",
        "8fdc": "coral-user 12 SP1A.210812.016 7744874 release-keys",
        "1cdb": "android-build", "3b0a": "7744874",
        "0864": [{"s": "cecf", "v": "02:00:00:00:00:01"}],
        "a506": [{"s": "cecf", "v": "1662518624366"}],
    }
    if not args.no_hw:
        ct.update(hw)
    for item in args.set:
        if "=" not in item:
            raise SystemExit("bad --set: " + item)
        path, val = item.split("=", 1)
        node = j
        parts = path.split(".")
        for p in parts[:-1]:
            node = node[p]
        old = node.get(parts[-1])
        try:
            new = int(val)
        except ValueError:
            new = val
        node[parts[-1]] = new
        print("[EEIDVAR] SET %s: %r -> %r" % (path, old, new))
    raw = json.dumps(j, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    comp = zlib.compress(raw, 6)
    body = pkcs7(comp)
    out = base64.b64encode(AES.new(KEY, AES.MODE_CBC, KEY).encrypt(body))
    open(args.out, "wb").write(out)
    dec = AES.new(KEY, AES.MODE_CBC, KEY).decrypt(base64.b64decode(out))
    p = dec[-1]
    assert zlib.decompress(dec[:-p]) == raw
    print("[EEIDVAR] wrote %s len=%d plain=%d comp=%d pad=%d roundtrip=OK"
          % (args.out, len(out), len(raw), len(comp), p))


if __name__ == "__main__":
    main()

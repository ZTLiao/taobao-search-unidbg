#!/usr/bin/env python3
"""生成纯服务端硬件上报体等长变体（用于受控 A/B 定位服务端签发条件）。

输入 target/pure-hw-report-plain.json（5064B 明文），对指定 key 做等长替换，
再按已复现算法 base64(AES-CBC(K=IV=48c2dce0af8d070aa7223587327c4d15,
zlib.compress(plain,6)+PKCS7)) 生成 3116B 上报体。

用法：
  python tools/gen_hw_report_variant.py --patch model=Pixel 7 XL \
      --patch e1011=400018 --out target/hw-variant.b64
"""
import argparse
import base64
import re
import zlib

from Crypto.Cipher import AES

PLAIN = "target/pure-hw-report-plain.json"
KEY = bytes.fromhex("48c2dce0af8d070aa7223587327c4d15")


def pkcs7(data, bs=16):
    p = bs - len(data) % bs
    return data + bytes([p]) * p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plain", default=PLAIN)
    ap.add_argument("--patch", action="append", default=[], help="key=value (等长替换)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    text = open(args.plain, "r", encoding="utf-8").read()
    orig = text
    for item in args.patch:
        if "=" not in item:
            raise SystemExit("bad patch: " + item)
        key, val = item.split("=", 1)
        pat = re.compile(r'("' + re.escape(key) + r'":)("[^"]*"|-?\d+)')
        m = pat.search(text)
        if not m:
            raise SystemExit("key not found: " + key)
        old = m.group(2)
        new = ('"' + val + '"') if old.startswith('"') else val
        if len(new) != len(old):
            raise SystemExit("length mismatch for %s: %r(%d) -> %r(%d)"
                             % (key, old, len(old), new, len(new)))
        text = text[:m.start(2)] + new + text[m.end(2):]
        print("[VAR] %s: %s -> %s" % (key, old, new))

    if len(text) != len(orig):
        raise SystemExit("plain length changed")
    comp = zlib.compress(text.encode("utf-8"), 6)
    body = pkcs7(comp)
    if len(body) > 2336:
        raise SystemExit("cipher too long: %d" % len(body))
    body = body.ljust(2336, b"\x00")
    enc = AES.new(KEY, AES.MODE_CBC, KEY).encrypt(body)
    out = base64.b64encode(enc)
    open(args.out, "wb").write(out)
    # 逐字节回验
    dec = AES.new(KEY, AES.MODE_CBC, KEY).decrypt(base64.b64decode(out))
    p = dec[-1]
    assert zlib.decompress(dec[:-p]).decode("utf-8") == text
    print("[VAR] wrote %s (%dB), plain=%dB comp=%dB pad=%d roundtrip=OK"
          % (args.out, len(out), len(text), len(comp), p))


if __name__ == "__main__":
    main()

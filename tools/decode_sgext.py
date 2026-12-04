#!/usr/bin/env python3
"""离线解析 SG x-sgext 二进制（仅用于诊断）。

格式（实测 libsgmainso 6.8.260901）：
  byte 0      magic 0x24
  byte 1      field count（真机 0x13/0x14）
  byte 2..29  非ce 头部；byte2..17 的 XOR 校验恒为 0xcc
  byte 2..3   用于派生 2 字节 XOR key：key = (b2 ^ 0x23, b3 ^ 0x31)
  byte 30..   后续数据从 byte 31 起按 key 交替 XOR
  明文记录    以 1e 6e 开头：`1e 6e <type> <id> 7c <value>`
  字段        设备 id / 分辨率 / 传感器 / 网络 / 时间戳 / nonce

用法：
  python tools/decode_sgext.py target/real-sgext.bin
  python tools/decode_sgext.py --b64 JBO...
"""

import base64
import sys


def decode(raw: bytes):
    if len(raw) < 32 or raw[0] != 0x24:
        raise ValueError("not an x-sgext blob (magic=%02x len=%d)" % (raw[0], len(raw)))
    key = bytes((raw[2] ^ 0x23, raw[3] ^ 0x31))
    body = bytes(b ^ key[(i - 31) % 2] for i, b in enumerate(raw[31:], start=31))
    records = []
    pos = 0
    while True:
        at = body.find(b"\x1e\x6e", pos)
        if at < 0:
            break
        if at + 5 <= len(body) and body[at + 4] == 0x7C:
            end = body.find(b"\x1e\x6e", at + 5)
            if end < 0:
                end = len(body)
            records.append((body[at + 2], body[at + 3], body[at + 5:end]))
        pos = at + 2
    return key, body, records


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    if argv[1].startswith("J"):
        raw = base64.b64decode(argv[1] + "=" * (-len(argv[1]) % 4))
    else:
        raw = open(argv[1], "rb").read()
    key, body, records = decode(raw)
    print("len=%d fields=%d key=%s" % (len(raw), raw[1], key.hex()))
    print("plain hex: " + body.hex(" "))
    print("plain latin1: " + repr(body))
    for typ, fid, value in records:
        print("record type=%02x id=%02x len=%d value=%s" % (typ, fid, len(value), value.hex(" ")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

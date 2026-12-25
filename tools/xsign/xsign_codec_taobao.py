"""x-sign 76 字节载荷编解码器（淘宝 10.69.10 / SG 6.8.260901 现场样本校准）。

来源与依据：
- 编码结构参考 ltlly/MikuTrace 的 examples/libsgmainso/xsign_codec.py（SG 6.8.260602）。
- 本文件的 header/len_field 使用当前项目真机现场样本 target/live-bridge-smoke.json 校准。

已确定：
- 外层标准 Base64（'+'/'/'，无 padding），解码后 76 字节。
- 从偏移 10 起用最后两字节做交替掩码：
  n[i] = b[i] ^ b[74 + (i & 1)]，i >= 10。
- 归一化后 74/75 恒为 0。
- 72..73 是大端 16 位计数器，现场样本为 0x3020 = 12320。

未确定：
- nonce(11..21)、device_blob(26..69)、tail_a(70..71)、mask(74..75) 的 native 生产者。
  本工具只做无损编解码与结构对齐，不宣称可以自行从零产出这些字段。

用法：
  python tools/xsign_codec_taobao.py --selftest
  python tools/xsign_codec_taobao.py --sample target/live-bridge-smoke.json
  python tools/xsign_codec_taobao.py --decode '<x-sign>'
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import struct
import sys
from typing import Any, Dict

REC_SIGN_LEN = 76
MASK_START = 10
MASK_EVEN = 74
MASK_ODD = 75
COUNTER_OFF = 72

# 当前淘宝现场样本：azYBCM007xAA... 解码后头部。
TAOBAO_HEADER = bytes.fromhex("6b360108cd34ef10")
# MikuTrace 千问样本头部：6b364c827d34e710，len_field=00000183。
# 当前淘宝样本 len_field=000008f7，说明该字段随 app/env/版本变化。
TAOBAO_LEN_FIELD = bytes.fromhex("000008f7")

FIELDS = [
    (0, 8, "header"),
    (8, 1, "pad8"),
    (9, 1, "a"),
    (10, 1, "pad10"),
    (11, 11, "nonce"),
    (22, 4, "len_field"),
    (26, 44, "device_blob"),
    (70, 2, "tail_a"),
    (72, 2, "counter"),
    (74, 2, "mask_raw"),
]


def b64decode(s: str) -> bytes:
    t = s.rstrip("=")
    return base64.b64decode(t + "=" * (-len(t) % 4))


B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def b64encode(b: bytes) -> str:
    """SG 手写 Base64：前 75 字节标准编码，末 2 字符用非标准 pad bit。

    现场 5 个样本全部验证：76B payload 的标准 base64 只在最后一个字符不同，
    其低 4 bit = payload[74] 的高半字节（编码器未清零 pad）。公式：
      x-sign = b64(payload[:75]) + A[b75>>2] + A[((b75&3)<<4) | (b74>>4)]
    """
    if len(b) != REC_SIGN_LEN:
        return base64.b64encode(b).decode("ascii").rstrip("=")
    head = base64.b64encode(b[:75]).decode("ascii")
    b74, b75 = b[74], b[75]
    return head + B64_ALPHABET[b75 >> 2] + B64_ALPHABET[((b75 & 3) << 4) | (b74 >> 4)]


def unmask(raw: bytes) -> bytes:
    if len(raw) != REC_SIGN_LEN:
        raise ValueError(f"期望 {REC_SIGN_LEN} 字节，得到 {len(raw)}")
    k0, k1 = raw[MASK_EVEN], raw[MASK_ODD]
    out = bytearray(raw)
    for i in range(MASK_START, REC_SIGN_LEN):
        out[i] ^= k0 if i % 2 == 0 else k1
    return bytes(out)


def apply_mask(normalized: bytes, mask: bytes) -> bytes:
    if len(normalized) != REC_SIGN_LEN:
        raise ValueError(f"期望 {REC_SIGN_LEN} 字节，得到 {len(normalized)}")
    if len(mask) != 2:
        raise ValueError("mask 必须是 2 字节")
    k0, k1 = mask
    out = bytearray(normalized)
    for i in range(MASK_START, REC_SIGN_LEN):
        out[i] ^= k0 if i % 2 == 0 else k1
    return bytes(out)


def decode(xsign: str) -> Dict[str, Any]:
    raw = b64decode(xsign)
    n = unmask(raw)
    out: Dict[str, Any] = {
        "encoded_len": len(raw),
        "xsign": xsign,
        "raw": raw.hex(),
        "normalized": n.hex(),
    }
    for off, ln, name in FIELDS:
        out[name] = n[off:off + ln].hex()
    out["counter"] = struct.unpack_from(">H", n, COUNTER_OFF)[0]
    out["mask"] = raw[MASK_EVEN:MASK_ODD + 1].hex()
    out["mask_hex"] = out["mask"]
    return out


def field_int(value: Any) -> int:
    if isinstance(value, str):
        s = value.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        try:
            return int(s, 10)
        except ValueError:
            return int(s, 16)
    return int(value)


def encode(fields: Dict[str, Any]) -> str:
    need = ["a", "nonce", "device_blob", "tail_a", "counter", "mask"]
    missing = [k for k in need if k not in fields]
    if missing:
        raise KeyError("缺少字段：" + ", ".join(missing))

    n = bytearray(REC_SIGN_LEN)
    n[0:8] = bytes.fromhex(fields.get("header", TAOBAO_HEADER.hex()))
    n[8] = 0
    n[9] = field_int(fields["a"]) & 0xFF
    n[10] = 0

    nonce = bytes.fromhex(fields["nonce"])
    if len(nonce) != 11:
        raise ValueError("nonce 必须是 11 字节")
    n[11:22] = nonce

    n[22:26] = bytes.fromhex(fields.get("len_field", TAOBAO_LEN_FIELD.hex()))
    blob = bytes.fromhex(fields["device_blob"])
    if len(blob) != 44:
        raise ValueError("device_blob 必须是 44 字节")
    n[26:70] = blob

    tail_a = bytes.fromhex(fields["tail_a"])
    if len(tail_a) != 2:
        raise ValueError("tail_a 必须是 2 字节")
    n[70:72] = tail_a

    struct.pack_into(">H", n, COUNTER_OFF, field_int(fields["counter"]) & 0xFFFF)
    n[74:76] = b"\x00\x00"

    mask = bytes.fromhex(fields["mask"])
    return b64encode(apply_mask(bytes(n), mask))


def load_sample(path: str) -> str:
    p = pathlib.Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "result" in data:
        return str(data["result"]["x-sign"])
    if isinstance(data, dict) and "x-sign" in data:
        return str(data["x-sign"])
    raise KeyError("样本中没有 x-sign 字段")


def selftest(sample: str) -> int:
    xsign = load_sample(sample)
    dec = decode(xsign)
    back = encode(dec)
    ok = b64decode(back) == b64decode(xsign)
    print("sample=" + sample)
    print("len=" + str(len(xsign)) + " raw=" + str(len(b64decode(xsign))))
    print("header=" + dec["header"])
    print("len_field=" + dec["len_field"])
    print("counter=" + str(dec["counter"]))
    print("nonce=" + dec["nonce"])
    print("mask=" + dec["mask"])
    print("roundtrip=" + ("OK" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--sample", default="target/live-bridge-smoke.json")
    ap.add_argument("--decode")
    a = ap.parse_args()

    if a.decode:
        print(json.dumps(decode(a.decode), indent=2, ensure_ascii=False))
        return 0
    if a.selftest:
        return selftest(a.sample)
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

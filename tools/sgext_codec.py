#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""x-sgext 编解码器（算法 100% 还原，逐字节往返验证 EXACT）。

从 libsgmainso 6.8.260901 实测还原的完整编码格式（无二进制依赖）：

  byte0      magic 0x24
  byte1      field count (0x13/0x14)
  byte2/3    key: k0=byte2^0x23, k1=byte3^0x31
  byte4..30  27 字节明文 pre，按 phase1 交替 XOR：
              pre[i] = raw[4+i] ^ key[(1+i)%2]   (i 从 0，byte4 用 k1)
  byte31..   body 明文，按 phase0 交替 XOR，且 body 区密钥带 0x12 常量偏移：
              body_key = (k0 ^ 0x12, k1 ^ 0x12)
              body[i] = raw[31+i] ^ body_key[i%2] (i 从 0，byte31 用 k0^0x12)

  用 body_key 解码后真机与服务端产物均解出完整的 1e 6e <type> <id> 7c
  TLV 记录（含 type=12 id=07 条件行为记录）。

  pre 前 12 字节（byte4..15）是平台固定常量：
    真机 (libsgmainso 6.8.260901 on Android): c64ff695c17a27016ab9b7ee
    unidbg:                                    9969213d9969213d6a5f67e2
  pre 后 15 字节（byte16..30）+ body 是 TLV 行为/设备数据（动态）。

  header 校验：byte2..17 的 XOR == 0xcc（由 key 与 pre 共同满足）。

关键结论：
  - key 每样本随机但明文嵌在 byte2/3，网关可自解，服务端可自由选 key。
  - pre 前 12 字节是真机固件常量，可固化（之前误判为"未还原乱码区"的部分）。
  - 编码算法本身 100% 还原（enc(dec(x))==x 逐字节相等）。
  - 剩余不可复刻的是 TLV 区动态内容（进程内随机态），非编码算法。

用法：
  python tools/sgext_codec.py target/iso-real-sgext.bin --dump
  python tools/sgext_codec.py target/iso-real-sgext.bin --rekey 1122 --out target/rekey.bin
"""
import sys


BODY_KEY_XOR = 0x12


def derive_key(raw):
    """pre 区密钥；body 区密钥为 (k0 ^ 0x12, k1 ^ 0x12)。"""
    return (raw[2] ^ 0x23, raw[3] ^ 0x31)


def body_key(key):
    return (key[0] ^ BODY_KEY_XOR, key[1] ^ BODY_KEY_XOR)


def decode(raw):
    if len(raw) < 32 or raw[0] != 0x24:
        raise ValueError("not an x-sgext blob")
    k0, k1 = derive_key(raw)
    bk0, bk1 = body_key((k0, k1))
    pre = bytes(b ^ (k0, k1)[(1 + i) % 2] for i, b in enumerate(raw[4:31]))
    body = bytes(b ^ (bk0, bk1)[i % 2] for i, b in enumerate(raw[31:]))
    return {"count": raw[1], "key": (k0, k1), "pre": pre, "body": body}


def encode(d, key=None):
    """从 decode() 的字典重建完整 raw；key 可覆盖以换 key。"""
    k0, k1 = key if key is not None else d["key"]
    bk0, bk1 = body_key((k0, k1))
    pre, body = d["pre"], d["body"]
    h = bytearray(31)
    h[0] = 0x24
    h[1] = d["count"]
    h[2] = k0 ^ 0x23
    h[3] = k1 ^ 0x31
    for i, b in enumerate(pre[:14]):
        h[4 + i] = b ^ (k0, k1)[(1 + i) % 2]
    for i, b in enumerate(pre[14:]):
        h[18 + i] = b ^ (k0, k1)[(1 + 14 + i) % 2]
    out = bytes(h) + bytes(b ^ (bk0, bk1)[i % 2] for i, b in enumerate(body))
    return out


def rekey(raw, new_key):
    d = decode(raw)
    return encode(d, key=new_key)


REAL_PRE12 = bytes.fromhex("c64ff695c17a27016ab9b7ee")
UNIDBG_PRE12 = bytes.fromhex("9969213d9969213d6a5f67e2")

# pre12 的原生中间态（写 raw[0..11]，再由 UVM store8 原地搬到 raw[4..15] 并 XOR key）。
# 关系：PREMID[i] = PRE12[i] ^ (0x31,0x23 交替)；
#       raw[4+i] = PREMID[i] ^ (raw[3],raw[2] 交替) = PRE12[i] ^ (k1,k0 交替)。
# 由 SgPre12SourceProbe 动态抓到源缓冲得到（见 XSGEXT_ANALYSIS 续五十四）。
PREMID_XOR = bytes.fromhex("312331233123312331233123")
REAL_PREMID = bytes(a ^ b for a, b in zip(REAL_PRE12, PREMID_XOR))
UNIDBG_PREMID = bytes(a ^ b for a, b in zip(UNIDBG_PRE12, PREMID_XOR))
assert UNIDBG_PREMID.hex() == "a84a101ea84a101e5b7c56c1"


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", nargs="?", default="target/iso-real-sgext.bin")
    p.add_argument("--dump", action="store_true")
    p.add_argument("--rekey", help="new key hex e.g. 1122")
    p.add_argument("--out")
    a = p.parse_args()
    raw = open(a.file, "rb").read()
    d = decode(raw)
    k0, k1 = d["key"]
    rebuilt = encode(d)
    print("len=%d count=0x%02x key=%02x%02x preLen=%d bodyLen=%d" %
          (len(raw), d["count"], k0, k1, len(d["pre"]), len(d["body"])))
    print("roundtrip EXACT:", rebuilt == raw)
    print("pre[:12] =", d["pre"][:12].hex(),
          "=>", "REAL" if d["pre"][:12] == REAL_PRE12 else
          "UNIDBG" if d["pre"][:12] == UNIDBG_PRE12 else "OTHER")
    if a.dump:
        print("pre  =", d["pre"].hex(" "))
        print("body =", d["body"][:96].hex(" "))
    if a.rekey:
        nk = bytes.fromhex(a.rekey)
        assert len(nk) == 2
        rk = rekey(raw, (nk[0], nk[1]))
        print("rekey %s: decode-exact=%s head=%s" %
              (a.rekey, decode(rk)["body"] == d["body"], rk[:8].hex(" ")))
        if a.out:
            open(a.out, "wb").write(rk)
            print("wrote", a.out)


if __name__ == "__main__":
    main()

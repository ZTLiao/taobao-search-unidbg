#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端 M1g eeid 加密记录自产器（还原 libsgmainso-6.8.260901.so 0x118ef0 协议）。

逆向结论（2026-12-26，真机 Frida + 纯服务端 Unicorn 同偏移对照）：
  so+0x118cc8 调用 so+0x118ef0(x0=key20, x1=20, x2=key20, x3=16,
                               x4=cipher128, x5=128, x6=out)
  对 128B 密文做 AES-128-CBC 解密（K = IV = key20[0:16]），
  输出 112B "M1g..." base64 + 16B PKCS#7(0x10)；
  随后 so+0x118d18 -> 0x1175fc 去 PKCS#7 填充，得到 112B M1g base64，
  再 base64 解码为 82B raw = "3X"(33 58) + 80B payload，
  最终 Java 侧拼成 133B eeid: a_10_193_<112B M1g>_0_uc1-0-0-0。

本脚本零真机依赖：20B key 与 80B payload 全部由纯服务端设备种子派生，
生成同形 128B 密文记录与 133B eeid，供 SG native 侧注入/回放验证。
--verify-real 仅用于离线算法一致性校验（不参与纯服务端生成）。
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys

from Crypto.Cipher import AES

SG_STATE_K = 0x7658A4B8
EEID_PREFIX = "a_10_193_"
BANNED = ("M1gA3JJ9", "dc927dfd", "a51a9bb4", "cd09135f")


def rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def hmac_stream(seed, label, n):
    out = bytearray()
    ctr = 0
    while len(out) < n:
        msg = ("pure-m1g-eeid|" + label + "|" + str(ctr)).encode("utf-8")
        out.extend(hmac.new(seed, msg, hashlib.sha512).digest())
        ctr += 1
    return bytes(out[:n])


def mix_state(seed, state40):
    s = bytearray(state40)
    c0 = rotl32(int.from_bytes(s[0:4], "little") ^ SG_STATE_K, 15).to_bytes(4, "little")
    c1 = rotl32(int.from_bytes(s[4:8], "little") ^ SG_STATE_K, 15).to_bytes(4, "little")
    s[0:4] = c0
    s[4:8] = c1
    return bytes(s)


def derive_key20(seed, state40):
    """纯服务端 20B eeid 密钥：与 SG_SDFSDS_KEY / 设备种子 / 内态绑定，SHA-1 形态。"""
    mat = b"pure-eeid-key-v1|" + seed + b"|" + mix_state(seed, state40)
    return hashlib.sha1(mat).digest()


def make_m1g_raw(seed, state40):
    """82B raw = '3X'(33 58) + 80B 高熵 payload；base64 前缀固定 'M1g'。"""
    raw = bytearray(hmac_stream(seed, "m1g-payload|" + state40.hex(), 82))
    raw[0:2] = b"\x33\x58"
    raw[2] &= 0x3F  # 保证 b64 前 3 字符为 "M1g"
    return bytes(raw)


def pkcs7(data, bs=16):
    pad = bs - (len(data) % bs)
    return data + bytes([pad]) * pad


def encrypt_record(m1g_b64, key20):
    """AES-128-CBC(K=IV=key20[:16])，明文为 112B M1g base64 + PKCS#7 → 128B。"""
    assert len(key20) == 20
    assert len(m1g_b64) == 112
    plain = pkcs7(m1g_b64.encode("ascii"), 16)
    assert len(plain) == 128
    c = AES.new(key20[:16], AES.MODE_CBC, key20[:16])
    return c.encrypt(plain)


def decrypt_record(cipher, key20):
    assert len(key20) == 20 and len(cipher) % 16 == 0
    c = AES.new(key20[:16], AES.MODE_CBC, key20[:16])
    plain = c.decrypt(cipher)
    pad = plain[-1]
    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
        return plain[:-pad]
    return plain


def make_eeid(m1g_b64, prefix=EEID_PREFIX):
    return prefix + m1g_b64 + "_0_uc1-0-0-0"


def generate(seed, state40, prefix=EEID_PREFIX):
    key20 = derive_key20(seed, state40)
    raw82 = make_m1g_raw(seed, state40)
    m1g_b64 = b64(raw82)
    assert len(raw82) == 82 and len(m1g_b64) == 112 and m1g_b64.startswith("M1g")
    cipher128 = encrypt_record(m1g_b64, key20)
    eeid = make_eeid(m1g_b64, prefix)
    assert len(cipher128) == 128 and len(eeid) == 133
    assert decrypt_record(cipher128, key20) == m1g_b64.encode("ascii")
    return {
        "key20": key20.hex(),
        "cipher128": cipher128.hex(),
        "m1g_b64": m1g_b64,
        "m1g_raw82": raw82.hex(),
        "eeid": eeid,
        "lengths": {"key20": 20, "cipher128": 128, "m1g_b64": 112, "m1g_raw82": 82, "eeid": 133},
        "prefix": prefix,
    }


def verify_real():
    """离线校验：用真机捕获的 20B key + 128B 密文验证 AES-128-CBC(K=IV) 完全还原。"""
    key20 = bytes.fromhex("cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742")
    cipher = bytes.fromhex(
        "a51a9bb4a0d43c5553ca0f92bf1c3d1b333ed46573377d2fed1471f58aa42e42"
        "cfda414e36a9de0f8daff38cef46b4997a7face7f06cf6052bc5448e0116e2a"
        "88d2569d5703b58015e3c964839992d4af3a1309e8f25f98cbf7afa61f000035"
        "73cd90b5d727db14771bfea99ebfe1f60b7af88a9d7e0d4a89da513d341ea405f"
    )
    plain = decrypt_record(cipher, key20)
    assert len(plain) == 112 and plain.startswith(b"M1g")
    raw82 = base64.b64decode(plain)
    assert len(raw82) == 82 and raw82[:2] == b"\x33\x58"
    assert encrypt_record(plain.decode("ascii"), key20) == cipher
    print("[VERIFY_REAL] AES-128-CBC(K=IV=key20[:16]) OK: 128B -> 112B M1g b64 -> 82B raw(3358+80B)")
    print("[VERIFY_REAL] sha256(m1g_b64)=" + hashlib.sha256(plain).hexdigest()[:32])
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", default="", help="纯服务端设备种子（十六进制或任意字符串）")
    ap.add_argument("--state40", default="", help="40 字节十六进制内态")
    ap.add_argument("--prefix", default=EEID_PREFIX, choices=(EEID_PREFIX, "a_11_201_"))
    ap.add_argument("--out", default="", help="输出 JSON 路径")
    ap.add_argument("--verify-real", action="store_true", help="离线校验真机密文算法")
    args = ap.parse_args()

    if args.verify_real:
        sys.exit(verify_real())

    seed = (args.seed or ("pure-server-m1g|" + os.urandom(24).hex())).encode("utf-8")
    if len(args.seed) >= 32 and all(c in "0123456789abcdefABCDEF" for c in args.seed):
        seed = bytes.fromhex(args.seed)
    state40 = bytes.fromhex(args.state40) if args.state40 else hmac_stream(seed, "state40", 40)
    assert len(state40) == 40

    st = generate(seed, state40, args.prefix)
    blob = json.dumps(st, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(blob + "\n")
    for banned in BANNED:
        assert banned not in blob, "real-device byte leaked: " + banned
    print("[PURE_EEID] key20=%s cipher128=%s m1g_b64=%s eeid=%s" % (
        st["key20"][:32], st["cipher128"][:32], st["m1g_b64"][:24], st["eeid"][:40]))
    print("[PURE_EEID] lengths=%s verified=AES-128-CBC(K=IV) roundtrip, no real-device data" % st["lengths"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

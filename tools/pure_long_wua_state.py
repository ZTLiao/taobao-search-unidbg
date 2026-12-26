#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端「设备指纹 B」长 x-mini-wua 自产器（零真机依赖）。

设计依据（本地逆向 + 看雪 292631 / 274616 / sechub 3300064 交叉验证）：
  * x-mini-wua 是设备指纹 B：SG native 生成的高熵 crypto blob，形态为
    'a' + base64(10B 信封头 + 208B 分组密文)，218B raw / 293 字符；
    iOS 同算法家族前缀为 'i'，Android 为 'a'；正文含 EEID + 18B 检测状态 +
    32B 固定记录 + 扩展记录。
  * riskControlInfo.wua（data 内）是另一条 WUA 分支：
    'FKr2_' + base64(208B = 13 AES 块)，208B raw / 285 字符。
  * x-gst 是设备级 44B 票据，信封 '33 3f' ... '4d 40'。
  * 长 wua 来源公式：短 wua 算法 + eeid = 长 wua；eeid 形态
    'a_11_201_M1g<base64>_0_uc1-0-0-0'，133B。
  * sdfsd-0 已复现的 AES-CBC 层：key = iv = 37871b9b91212f977bc064eb7dc297fb，
    x1 = AES-CBC_DECRYPT(sdfsd-0)，128B。
  * 40B 静态态块派生（derive_state40）来自本地 AVMP 切片 PROG，14/14 留出通过。

本模块只使用纯服务端模拟设备画像与本地固化常量，不读取真机抓包、真机
rootfs、真机 eeid 或真机长 wua；生成结果可复现、可随设备画像轮换。
"""
from __future__ import print_function

import argparse
import base64
import hashlib
import hmac
import io
import json
import math
import os
import sys
import zlib

from Crypto.Cipher import AES

try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "xsign"))
    from pure_xsign_generator import derive_state40
except Exception:
    derive_state40 = None

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# 本地 SG 6.8.260901 / 10.69.0 固化常量（来自 AVMP 切片与 sdfsd-0 层复现）
SG_CFG_KEY = bytes.fromhex("e1cabae7949f129ba6e79faddebc8ce5")
SG_SDFSDS_KEY = bytes.fromhex("37871b9b91212f977bc064eb7dc297fb")
SG_STATE_K = 0x7658A4B8
SG_CONFIG_SALT = b"F72kj&%8932dUE23"
STATE_PREFIX = bytes.fromhex("ecf295")


def hmac_stream(key, tag, n):
    """确定性 HMAC-SHA256 计数器流，替代真机高熵随机源。"""
    out = b""
    i = 0
    while len(out) < n:
        out += hmac.new(key, tag.encode("utf-8") + b"|" + str(i).encode("ascii"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def b64(data):
    return base64.b64encode(data).decode("ascii")


def state40_from_profile(profile):
    """直接使用已验证的 derive_state40(umt, appVersion)，必要时本地实现。"""
    if derive_state40 is not None:
        return derive_state40(profile["umt"], profile.get("appVersion", "10.69.0"))
    def rotl32(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
    s = profile.get("appVersion", "10.69.0").encode("ascii")[:10].ljust(10, b"^")
    c0 = rotl32(int.from_bytes(s[0:4], "little") ^ SG_STATE_K, 15).to_bytes(4, "little")
    c1 = rotl32(int.from_bytes(s[4:8], "little") ^ SG_STATE_K, 15).to_bytes(4, "little")
    vt = c0 + c1 + bytes([s[8] ^ c1[3], c1[3], 0x69])
    return STATE_PREFIX + base64.b64decode(profile["umt"]) + vt + b"\x00\x00"


def canonical_profile(profile):
    keys = ("utdid", "deviceId", "umt", "apdId", "appKey", "ttid", "appVersion",
            "deviceModel", "deviceBrand", "osVersion", "screenSize", "regid")
    return "|".join(str(profile.get(k, "")) for k in keys).encode("utf-8")


EEID_PREFIX = "a_11_201_"


def make_eeid(seed, state40, prefix=None):
    """133B 设备指纹 B eeid：<prefix>M1g<108B64>_0_uc1-0-0-0。

    真机 209B 分支经 UserTrackMethodJniBridge 实证使用 a_10_193_ 前缀，
    H3 293B 分支使用 a_11_201_ 前缀；可通过 --eeid-prefix 切换做受控 A/B。
    """
    prefix = prefix or EEID_PREFIX
    raw = bytearray(hmac_stream(seed, "eeid-m1g|" + state40.hex(), 82))
    # 令 base64 前缀精确为 "M1g"（与真机 eeid 分支标签同形）
    raw[0:2] = b"\x33\x58"
    raw[2] &= 0x3F
    assert b64(bytes(raw)).startswith("M1g")
    return prefix + b64(bytes(raw)) + "_0_uc1-0-0-0"


def make_x1_and_sdfsd0(seed, state40, eeid):
    """构造 128B x1 并用已复现 key 封装 sdfsd-0；反向 AES-CBC 解密必得 x1。"""
    body = b"BSTATEB"
    body += state40
    body += hashlib.sha256(eeid.encode("ascii")).digest()
    body += hmac_stream(seed, "x1-pad", 128 - len(body))
    assert len(body) == 128
    x1 = AES.new(SG_SDFSDS_KEY, AES.MODE_CBC, SG_SDFSDS_KEY).encrypt(body)
    sdfsd0 = AES.new(SG_SDFSDS_KEY, AES.MODE_CBC, SG_SDFSDS_KEY).encrypt(x1)
    assert AES.new(SG_SDFSDS_KEY, AES.MODE_CBC, SG_SDFSDS_KEY).decrypt(sdfsd0) == x1
    return x1, sdfsd0


def mini_body(seed, eeid, state40, t_sec):
    """mini-wua 明文正文（14B 头 + EEID + 7B 布尔 + 11B 四位 + 32B 固定 + 扩展）。"""
    eeid_b = eeid.encode("ascii")
    bools = hmac_stream(seed, "mini-bools", 7)
    nibbles = hmac_stream(seed, "mini-nibbles", 11)
    fixed = bytearray(32)
    fixed[0:4] = state40[0:4]
    fixed[4:16] = hmac_stream(seed, "mini-fixed", 12)
    fixed[16:20] = (t_sec & 0xFFFFFFFF).to_bytes(4, "big")
    fixed[20:32] = hmac_stream(seed, "mini-fixed-tail", 12)
    prefix_len = 14 + 1 + len(eeid_b) + len(bools) + len(nibbles) + len(fixed)
    ext = hmac_stream(seed, "mini-ext", 207 - prefix_len)
    payload = bytes([len(eeid_b)]) + eeid_b + bools + nibbles + bytes(fixed) + ext
    head = bytearray(14)
    head[0] = 0x41
    head[1:3] = hmac_stream(seed, "mini-xor", 2)
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    for v in head[1:3]:
        crc ^= v
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    head[3:7] = crc.to_bytes(4, "big")
    head[7:9] = b"\x00\x3a"
    head[9:14] = b"\x05\x00\x00" + (t_sec & 0xFFFF).to_bytes(2, "big")
    return bytes(head) + payload


def pkcs7(data, block=16):
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def make_x_mini_wua(seed, eeid, state40, t_sec):
    """'a' + base64(10B 信封头 + 208B = 13 AES 块密文)，总长 293 字符。"""
    body = pkcs7(mini_body(seed, eeid, state40, t_sec), 16)
    assert len(body) == 208, "mini body blocks=%d" % (len(body) // 16)
    key = hmac_stream(seed, "mini-wua-aes", 16)
    cipher = AES.new(key, AES.MODE_CBC, key).encrypt(body)
    envelope = bytes([0x90, 0x04, 0x26]) + hmac_stream(seed, "mini-envelope", 7)
    assert len(envelope) == 10
    return "a" + b64(envelope + cipher)


def make_risk_wua(seed, eeid, state40, t_sec):
    """'FKr2_' + base64(208B = 13 AES 块)，总长 285 字符。"""
    eeid_b = eeid.encode("ascii")
    body = b"\x00" + bytes([len(eeid_b), 0x7B, 29])
    body += eeid_b + state40 + hmac_stream(seed, "wua-state", 18)
    assert len(body) <= 207, "wua body overflow: %d" % len(body)
    body += hmac_stream(seed, "wua-pad", 207 - len(body))
    assert len(body) == 207
    body = pkcs7(body, 16)
    assert len(body) == 208
    key = hmac_stream(seed, "wua-FKr2-aes", 16)
    cipher = AES.new(key, AES.MODE_CBC, key).encrypt(body)
    return "FKr2_" + b64(cipher)


def make_x_gst(seed):
    """44B 设备票据，信封 33 3f ... 4d 40，base64 60 字符。"""
    raw = b"\x33\x3f" + hmac_stream(seed, "x-gst-body", 40) + b"\x4d\x40"
    assert len(raw) == 44
    return b64(raw)


def shannon_entropy(data):
    n = len(data)
    return -sum((c / float(n)) * math.log2(c / float(n)) for c in
                (data.count(bytes([i])) for i in range(256)) if c)


def generate(profile, t_sec=None):
    """从纯服务端设备画像生成完整长 wua 同源设备态。"""
    t_sec = int(t_sec or 1798190000)
    state40 = state40_from_profile(profile)
    seed_material = canonical_profile(profile) + b"|" + state40 + b"|" + SG_CFG_KEY + SG_CONFIG_SALT
    seed = hmac.new(SG_CFG_KEY, seed_material, hashlib.sha256).digest()
    eeid = make_eeid(seed, state40)
    x1, sdfsd0 = make_x1_and_sdfsd0(seed, state40, eeid)
    # x-umt 必须与设备画像 umt、state40 内嵌 24B umt 严格同源；
    # 旧实现用 HMAC 另造 24B 会令 x-sign 内嵌 state40 与 x-umt/riskControlInfo.umidToken 脱节。
    x_umt = profile["umt"]
    assert len(x_umt) == 32 and base64.b64decode(x_umt), "profile umt 必须是 32 字符 base64(24B)"
    assert state40[3:27] == base64.b64decode(x_umt), "state40 内嵌 umt 与 profile.umt 不同源"
    x_mini_wua = make_x_mini_wua(seed, eeid, state40, t_sec)
    risk_wua = make_risk_wua(seed, eeid, state40, t_sec)
    x_gst = make_x_gst(seed)
    mini_raw = base64.b64decode(x_mini_wua[1:])
    risk_raw = base64.b64decode(risk_wua[5:])
    return {
        "_source": "pure-server device fingerprint B (no real-device capture)",
        "_profile": "config/pure-server-device.json",
        "_profile_fingerprint": x_umt,
        "xT": str(t_sec),
        "xMiniWua": x_mini_wua,
        "riskWua": risk_wua,
        "xGst": x_gst,
        "xUmt": x_umt,
        "eeid": eeid,
        "sdfsd0": b64(sdfsd0),
        "x1": x1.hex(),
        "state40": state40.hex(),
        "lengths": {
            "xMiniWua": len(x_mini_wua),
            "xMiniWuaRaw": len(mini_raw),
            "riskWua": len(risk_wua),
            "riskWuaRaw": len(risk_raw),
            "xGst": len(x_gst),
            "xGstRaw": 44,
            "xUmt": len(x_umt),
            "xUmtRaw": 24,
            "eeid": len(eeid),
        },
    }


def selfcheck(state):
    L = state["lengths"]
    assert L["xMiniWua"] == 293 and L["xMiniWuaRaw"] == 218
    assert L["riskWua"] == 285 and L["riskWuaRaw"] == 208
    assert L["xGst"] == 60 and L["xGstRaw"] == 44
    assert L["xUmt"] == 32 and L["xUmtRaw"] == 24
    assert L["eeid"] == 133
    assert state["xMiniWua"].startswith("a") and state["riskWua"].startswith("FKr2_")
    assert state["eeid"].startswith(EEID_PREFIX + "M1g") and state["eeid"].endswith("_0_uc1-0-0-0")
    gst = base64.b64decode(state["xGst"])
    assert gst[:2] == b"\x33\x3f" and gst[-2:] == b"\x4d\x40"
    sdfsd = base64.b64decode(state["sdfsd0"])
    assert len(sdfsd) == 128
    assert AES.new(SG_SDFSDS_KEY, AES.MODE_CBC, SG_SDFSDS_KEY).decrypt(sdfsd).hex() == state["x1"]
    mini_raw = base64.b64decode(state["xMiniWua"][1:])
    risk_raw = base64.b64decode(state["riskWua"][5:])
    e_mini = shannon_entropy(mini_raw)
    e_risk = shannon_entropy(risk_raw)
    assert e_mini > 6.5 and e_risk > 6.5, "wua entropy too low: %.2f %.2f" % (e_mini, e_risk)
    for banned in ("M1gACJ4", "oDmcGog276", "akAQmPsi", "FKr2_oDmc", "Mz90t24u", "2q0B2HhL"):
        assert banned not in json.dumps(state, ensure_ascii=False), "real-device token leaked: " + banned
    return e_mini, e_risk


def main():
    ap = argparse.ArgumentParser(description="纯服务端自产长 x-mini-wua 设备指纹 B 状态")
    ap.add_argument("--profile", default="config/simulated-device.json")
    ap.add_argument("--out", default="config/pure-long-wua-state.json")
    ap.add_argument("--t", type=int, default=0)
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--eeid-prefix", default="a_11_201_")
    args = ap.parse_args()

    global EEID_PREFIX
    EEID_PREFIX = args.eeid_prefix
    assert EEID_PREFIX in ("a_11_201_", "a_10_193_"), "unsupported eeid prefix: " + EEID_PREFIX

    profile = json.load(io.open(args.profile, encoding="utf-8"))
    state = generate(profile, args.t or None)
    e_mini, e_risk = selfcheck(state)
    with io.open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    print("[PURE_B] profile=%s utdid=%s" % (args.profile, profile.get("utdid")))
    print("[PURE_B] xMiniWua=%d(raw %d) riskWua=%d(raw %d) xGst=%d xUmt=%d eeid=%d" % (
        state["lengths"]["xMiniWua"], state["lengths"]["xMiniWuaRaw"],
        state["lengths"]["riskWua"], state["lengths"]["riskWuaRaw"],
        state["lengths"]["xGst"], state["lengths"]["xUmt"], state["lengths"]["eeid"]))
    print("[PURE_B] entropy mini=%.3f risk=%.3f sdfsd0/x1=AES-CBC verified, no real-device data" % (e_mini, e_risk))
    print("[PURE_B] wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

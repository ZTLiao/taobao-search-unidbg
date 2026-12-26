"""纯服务端 x-sign 生成器骨架（算法 = md5 + PROG 直线程序）。

公开证据：
- 看雪 2026-08《AI手撕AVMP，实现四神脱机python纯算》给出 v10.65.0 的可落地公式：
  a1 = utdid&uid&reqbiz-ext&appKey&md5(data)&t&api&v&sid&ttid&deviceId&lat&lng
       &extdata&x-features&&&&&&&
  APPENDED = '&' + x-mini-wua + '&&' + x-sgext
  c434 = md5(a1 || APPENDED)
  x-sign = 固定模板 azYBCM007xAA... + base64(白盒变换(c434))
- 白盒变换在产品中被 AVMP threaded-code VM 摊成几十万条指令；作者用符号执行压成
  5533 步无循环直线程序 PROG，并配套 TBL / OUT / XTMPL。公开帖子未公开这些资产。
- 本文件实现完整输入层、md5 层、PROG 解释器、输出层；PROG/TBL/OUT/XTMPL 作为
  版本专属资产从 JSON 加载。没有该资产时，工具会导出 c434 与现场 x-sign 结构，
  供后续 devirt/symbolic-execution 提取，不伪造可用签名。

用法：
  python tools/pure_xsign_generator.py --sample target/live-bridge-smoke.json
  python tools/pure_xsign_generator.py --sample target/live-bridge-smoke.json --prog tools/xsign_prog.json
  python tools/pure_xsign_generator.py --write-prog-template tools/xsign_prog.template.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Tuple

MASK64 = (1 << 64) - 1
LOGIC64 = (1 << 32) - 1
EMPTY_SLOTS = 7

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
PAYLOAD_LEN = 76
# 干净 A/B dump（同 JVM、固定熵、仅改 data）证明：c434 只驱动 payload[11..20] 这 10 字节。
# 之前把 [9]/[21]/[69..73] 也算作动态槽，是标准 base64 解码末尾字符错误导致的误判：
# SG 手写 base64 的最后 2 字符不是标准尾编码，必须按 xsign_codec_taobao.py 的非标准尾公式解码。
# 用正确解码后，A/B 的 raw/unmasked payload 差异严格只在 [11..20]。
DYNAMIC_PAYLOAD_OFFSETS = list(range(11, 21))       # c434 -> nonce[11..20]（10 字节）
NONCE_LEN = len(DYNAMIC_PAYLOAD_OFFSETS)

# 现场固定的 payload 基线（normalized / unmasked），nonce[11..20] 置 0。
# 由 avmp-dump-clean-A 的 x-sign 经非标准尾解码 + unmask 得到，并用 A/B 双样本往返验证：
#   build(template, nonce_A, mask) == sign_A ; build(template, nonce_B, mask) == sign_B
STATIC_PAYLOAD_TEMPLATE_HEX = (
    "6b360108cd34ef1000c90000000000000000000000"
    "10000005079236b79ecf295667862306b5355534b"
    "79356b722b66347031705776726e433ba0444a34a3"
    "40c59bc56900009005030100000"
)
# 现场 mask（payload[74:76] 原文），来自 A/B 样本；PROG 资产可覆盖。
DEFAULT_PAYLOAD_MASK = bytes.fromhex("ce69")

# 40B 设备静态态块（AVMP step 1069 写出口 0x40cfcce8..0x40cfcd0c）派生常量：
#   state = ecf295 || base64decode(umt) || ver_tail(appVersion) || 0000
#   ver_tail: 版本串 ASCII 取前 10B、不足补 '^'，分两组 4B 与 K 异或后 rotl32(...,15)，
#             再附 [s[8] ^ c1[3], c1[3], 0x69] 共 11B。
STATE40_LEN = 40
STATE40_PREFIX_HEX = "ecf295"
STATE40_SUFFIX_HEX = "0000"
STATE40_VERSION_KEY = 0x7658A4B8
STATE40_VERSION_ROT = 15
STATE40_VERSION_LEN = 10
STATE40_VERSION_PAD = ord("^")
STATE40_VERSION_MAGIC = 0x69


def _build_static_template() -> bytes:
    buf = bytearray.fromhex(STATIC_PAYLOAD_TEMPLATE_HEX)
    if len(buf) != PAYLOAD_LEN:
        raise ValueError("STATIC_PAYLOAD_TEMPLATE_HEX 长度错误: %d" % len(buf))
    return bytes(buf)


STATIC_PAYLOAD_TEMPLATE = _build_static_template()


def encode_payload(payload: bytes) -> str:
    """SG 手写 Base64：前 75B(索引0..74) 标准 base64 = 100 字符，
    末字节 payload[75] 用 2 字符编码，其中最后一字符低 4 bit 未清零，
    取的是 payload[74] 的高半字节（非标准 pad bit）。
    逆解码：head=b64decode(s[:100]+'==') 得 payload[0..74]，
    payload[75]=((A.index(s[100])<<2)|((A.index(s[101])>>4)&3))。
    """
    if len(payload) != PAYLOAD_LEN:
        raise ValueError("payload 必须 76 字节")
    out = __import__("base64").b64encode(payload[:75]).decode("ascii")
    b74, b75 = payload[74], payload[75]
    return out + B64_ALPHABET[b75 >> 2] + B64_ALPHABET[((b75 & 3) << 4) | (b74 >> 4)]


def apply_mask(normalized: bytes, mask: bytes) -> bytes:
    """现场 mask 作用于 payload[10..74]（[74] 自身是 mask 原文，只参与偶数位异或）。

    注意：掩码后 payload[74:76] 必须保留 mask 原文，
    因为 SG 手写 base64 的最后 2 字符正是从 payload[74] 高半字节取 pad bit。
    """
    out = bytearray(normalized)
    for i in range(10, 74):
        out[i] ^= mask[0] if i % 2 == 0 else mask[1]
    out[74:76] = mask
    return bytes(out)


def transform_payload(c434: bytes, asset: Dict[str, Any],
                      device_blob: bytes = None,
                      state: Optional[bytes] = None) -> str:
    """按现场编码链生成 x-sign：PROG -> nonce[11..20] -> 76B normalized -> mask -> base64。

    干净 A/B 证明 PROG 的唯一目标是 c434 -> nonce[11..20]（10 字节），
    其余 66 字节来自 STATIC_PAYLOAD_TEMPLATE（设备态/计数/mask 固定）。
      - PROG 的前 10 个输出节点依次写入 payload[11..20]
      - mask 默认 ce69，可由 asset['mask'] 覆盖
    PROG 资产未就绪时不可签名；本函数让「OUT 的最后一段」可验证。
    """
    prog = asset.get("prog")
    if not prog:
        raise KeyError("PROG 资产为空")
    tbl = load_table(asset)
    tbl_base = int(asset.get("tbl_base", 0), 0) if isinstance(asset.get("tbl_base", 0), str) else int(asset.get("tbl_base", 0))
    vals: List[int] = []
    for step in prog:
        if isinstance(step, dict):
            op, args = step["op"], step.get("args", [])
        else:
            op, args = step[0], (step[1] if len(step) > 1 else [])
        inp = (asset.get("digest_input") or c434
               if asset.get("input_mode") == "digest_input" else c434)
        if isinstance(inp, str):
            inp = inp.encode("utf-8")
        v = eval_step(op, args, vals, c434, tbl, tbl_base, inp, state=state)
        vals.append(v)
    if len(vals) < NONCE_LEN:
        raise ValueError("PROG 输出节点不足 %d 个，无法填充 nonce[11..20]" % NONCE_LEN)

    norm = bytearray(STATIC_PAYLOAD_TEMPLATE)
    if len(norm) != PAYLOAD_LEN:
        raise ValueError("STATIC_PAYLOAD_TEMPLATE 长度错误: %d" % len(norm))
    if device_blob is not None and len(device_blob) == 43:
        norm[26:69] = device_blob
    for slot, node in zip(DYNAMIC_PAYLOAD_OFFSETS, range(NONCE_LEN)):
        norm[slot] = vals[node] & 0xFF

    raw_mask = asset.get("mask")
    if isinstance(raw_mask, str):
        mask = bytes.fromhex(raw_mask)
    elif isinstance(raw_mask, (bytes, bytearray)):
        mask = bytes(raw_mask)
    else:
        mask = DEFAULT_PAYLOAD_MASK
    if len(mask) != 2:
        raise ValueError("mask 必须 2 字节")
    return encode_payload(apply_mask(bytes(norm), mask))


def eval_step(op: str, args: List[Any], vals: List[int], c434: bytes,
              tbl: bytes, tbl_base: int, inp: Optional[bytes] = None,
              width: int = 64, state: Optional[bytes] = None) -> int:
    """transform 与 transform_payload 共用的单步求值。

    input_mode=digest_input 时，in(off,size) 从 a1||appended 的摘要输入字节取；
    否则从 c434 取。默认保持与旧 PROG 资产一致。
    width=32/64 还原 ARM64 W/X 目的寄存器宽度，保证 32 位截断和移位模数一致。
    """
    buf = c434 if inp is None else inp
    mask = (1 << width) - 1
    bits = width
    if op == "state":
        a = args[0] if isinstance(args[0], dict) else {"state": int(args[0])}
        off = int(a.get("state", a.get("state_off", 0)))
        size = int(a.get("size", 4))
        st = state if state is not None else b""
        if off < 0 or off + size > len(st):
            return 0
        return int.from_bytes(st[off:off + size], "little") & mask
    if op == "in":
        a = args[0]
        if isinstance(a, dict) and "in" in a:
            idx = int(a["in"])
            size = int(a.get("size", 1))
            return int.from_bytes(buf[idx:idx + size], "little")
        idx = resolve(a, vals)
        return buf[idx] if 0 <= idx < len(buf) else 0
    if op == "memld":
        addr = resolve(args[0], vals) - tbl_base
        size = int(resolve(args[1], vals)) if len(args) > 1 else 8
        if addr < 0 or addr + size > len(tbl):
            return 0
        return int.from_bytes(tbl[addr:addr + size], "little", signed=False)
    if op == "extract":
        # 源值按 64 位口径提取位段（load 的 partial_load 可能从高 32 位取字节，
        # 不能按目的寄存器宽度先截断），结果再按目的宽度截断。
        x = resolve(args[0], vals) & MASK64
        lsb = int(resolve(args[1], vals))
        w = int(resolve(args[2], vals))
        return ((x >> lsb) & ((1 << w) - 1)) & mask
    if op == "combine":
        sh = (int(args[1]["shift"]) if isinstance(args[1], dict)
              else int(resolve(args[1], vals)))
        av = resolve(args[0], vals)
        bv = resolve(args[2], vals)
        return u64((av & ((1 << sh) - 1)) | (bv << sh))
    if op == "add":
        return u64((resolve(args[0], vals) + resolve(args[1], vals)) & mask)
    if op == "sub":
        return u64((resolve(args[0], vals) - resolve(args[1], vals)) & mask)
    if op == "and":
        return u64((resolve(args[0], vals) & resolve(args[1], vals)) & mask)
    if op == "orr":
        return u64((resolve(args[0], vals) | resolve(args[1], vals)) & mask)
    if op == "eor":
        return u64((resolve(args[0], vals) ^ resolve(args[1], vals)) & mask)
    if op == "lsl":
        return u64((resolve(args[0], vals) & mask) << (resolve(args[1], vals) & (bits - 1)) & mask)
    if op == "lsr":
        return u64((resolve(args[0], vals) & mask) >> (resolve(args[1], vals) & (bits - 1)))
    if op == "ror":
        x = resolve(args[0], vals) & mask
        r = resolve(args[1], vals) & (bits - 1)
        return u64(((x >> r) | (x << (bits - r))) & mask) if r else u64(x)
    if op == "mul":
        return u64(resolve(args[0], vals) * resolve(args[1], vals))
    if op in ("udiv", "sdiv"):
        a = resolve(args[0], vals)
        b = resolve(args[1], vals)
        if b == 0:
            return 0
        if op == "sdiv":
            a = sign_extend(a, 64)
            b = sign_extend(b, 64)
            return u64(int(a / b))
        return u64(a // b)
    if op == "mvn":
        return u64(~resolve(args[0], vals))
    if op == "sxtb":
        return sign_extend(resolve(args[0], vals), 8)
    if op == "sxth":
        return sign_extend(resolve(args[0], vals), 16)
    if op == "sxtw":
        return sign_extend(resolve(args[0], vals), 32)
    if op == "uxtb":
        return u64(resolve(args[0], vals) & 0xFF)
    if op == "uxth":
        return u64(resolve(args[0], vals) & 0xFFFF)
    if op == "asr":
        return asr64(resolve(args[0], vals), resolve(args[1], vals))
    if op == "eon":
        return u64(resolve(args[0], vals) & ~resolve(args[1], vals))
    if op == "bic":
        return u64(resolve(args[0], vals) & ~resolve(args[1], vals))
    if op == "orn":
        return u64(resolve(args[0], vals) | ~resolve(args[1], vals))
    if op == "neg":
        return u64(-resolve(args[0], vals))
    if op == "mov":
        return resolve(args[0], vals) & MASK64
    if op == "umulh":
        a = resolve(args[0], vals) & MASK64
        b = resolve(args[1], vals) & MASK64
        return ((a * b) >> 64) & MASK64
    if op == "madd":
        a = resolve(args[0], vals) & MASK64
        b = resolve(args[1], vals) & MASK64
        c = resolve(args[2], vals) & MASK64
        return (a * b + c) & MASK64
    if op == "msub":
        a = resolve(args[0], vals) & MASK64
        b = resolve(args[1], vals) & MASK64
        c = resolve(args[2], vals) & MASK64
        return (c - a * b) & MASK64
    if op == "rbit":
        x = resolve(args[0], vals) & MASK64
        return int("{:064b}".format(x)[::-1], 2)
    if op == "clz":
        x = resolve(args[0], vals) & MASK64
        return 64 - x.bit_length() if x else 64
    if op == "rev":
        x = resolve(args[0], vals) & MASK64
        return int.from_bytes(x.to_bytes(8, "little"), "big")
    raise ValueError("未知 PROG op: " + str(op))


def u64(v: int) -> int:
    return int(v) & MASK64


def resolve(arg: Any, vals: List[int]) -> int:
    """PROG 参数：整数立即数；{"v":i} / "v12" / [i] 都是前序节点引用。"""
    if isinstance(arg, dict) and "v" in arg:
        return vals[int(arg["v"])]
    if isinstance(arg, str):
        m = re.fullmatch(r"v(\d+)", arg)
        if m:
            return vals[int(m.group(1))]
        return int(arg, 0)
    if isinstance(arg, list) and len(arg) == 1 and isinstance(arg[0], int):
        return vals[arg[0]]
    return int(arg)


def load_table(asset: Dict[str, Any]) -> bytes:
    tbl = asset.get("tbl", "")
    if isinstance(tbl, list):
        return bytes(int(x) & 0xFF for x in tbl)
    if isinstance(tbl, str):
        return bytes.fromhex(tbl.replace(" ", "").replace("\n", ""))
    raise ValueError("PROG 资产 tbl 必须是 hex 字符串或字节数组")


def sign_extend(value: int, width: int) -> int:
    mask = (1 << width) - 1
    value &= mask
    if value & (1 << (width - 1)):
        value -= 1 << width
    return u64(value)


def asr64(value: int, shift: int) -> int:
    value = u64(value)
    shift &= 63
    if value & (1 << 63):
        return u64(value >> shift | (~0 << (64 - shift) if shift else 0))
    return u64(value >> shift)


def _rotl32(value: int, n: int) -> int:
    return ((value << n) | (value >> (32 - n))) & LOGIC64


def version_tail(app_version: str) -> bytes:
    """由 appVersion 派生 40B 状态块的 11B 版本尾（AVMP 0x40872f40 工作缓冲）。"""
    s = app_version.encode("ascii")[:STATE40_VERSION_LEN].ljust(
        STATE40_VERSION_LEN, bytes([STATE40_VERSION_PAD]))
    c0 = _rotl32(int.from_bytes(s[0:4], "little") ^ STATE40_VERSION_KEY,
                 STATE40_VERSION_ROT).to_bytes(4, "little")
    c1 = _rotl32(int.from_bytes(s[4:8], "little") ^ STATE40_VERSION_KEY,
                 STATE40_VERSION_ROT).to_bytes(4, "little")
    return c0 + c1 + bytes([s[8] ^ c1[3], c1[3], STATE40_VERSION_MAGIC])


def derive_state40(umt: str, app_version: str) -> bytes:
    """由设备 profile 的 umt + appVersion 派生 40B 静态态块。

    已用 A/K/P1/P2 四组静态态组合精确复现 research/s3p-state-map.json：
      state[0:3]   = ecf295（固定前缀）
      state[3:27]  = base64decode(umt)（32 字符 -> 24B）
      state[27:38] = version_tail(appVersion)（11B）
      state[38:40] = 0000（固定后缀）
    utdid / deviceId / apdId / sdkSessionTraceID / regid 不参与该块。
    """
    state = (bytes.fromhex(STATE40_PREFIX_HEX)
             + base64.b64decode(str(umt))
             + version_tail(str(app_version))
             + bytes.fromhex(STATE40_SUFFIX_HEX))
    if len(state) != STATE40_LEN:
        raise ValueError("派生 state 长度应为 %d，得到 %d" % (STATE40_LEN, len(state)))
    return state


def _resolve_profile_state(path: str) -> bytes:
    """从设备 profile JSON（含 umt / appVersion）派生 40B 状态块。"""
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "result" in data and isinstance(data["result"], dict):
        data = data["result"]
    if not isinstance(data, dict) or "umt" not in data or "appVersion" not in data:
        raise KeyError("profile 必须包含 umt 与 appVersion: " + str(path))
    return derive_state40(data["umt"], data["appVersion"])


def selfcheck_state40() -> int:
    """内置向量自检：4 组静态态组合对应 A/K/P1/P2 的 40B 状态块。"""
    umt_a = "JprKIFgtUXS7wAxh7C6o4gUTOTJlAwDR"
    umt_k = "8zGNmp1w7broFQS7OIe7+Llaoklr3rhF"
    vectors = [
        ("A", umt_a, "10.69.0",
         "ecf295269aca20582d5174bbc00c61ec2ea8e205133932650300d13ba0444a349440451b45690000"),
        ("K", umt_k, "10.69.10",
         "ecf295f3318d9a9d70edbae81504bb3887bbf8b95aa2496bdeb8453ba0444a34a340c59bc5690000"),
        ("p1", umt_k, "10.69.0",
         "ecf295f3318d9a9d70edbae81504bb3887bbf8b95aa2496bdeb8453ba0444a349440451b45690000"),
        ("p2", umt_a, "10.69.10",
         "ecf295269aca20582d5174bbc00c61ec2ea8e205133932650300d13ba0444a34a340c59bc5690000"),
    ]
    ok = True
    for name, umt, ver, expected in vectors:
        got = derive_state40(umt, ver).hex()
        match = got == expected
        ok = ok and match
        print("[PXSIGN] state40 %s umt=%s ver=%s match=%s" %
              (name, umt[:8], ver, "1" if match else "0"))
        if not match:
            print("[PXSIGN]   expected=" + expected)
            print("[PXSIGN]   got     =" + got)
    return 0 if ok else 2


def state_to_device_blob(state: bytes, asset: Dict[str, Any]) -> bytes:
    """c434_state40 模式：40B 静态态块 -> 44B device_blob（payload[26:70]）。

    现场 4 组静态态组合（A/K/P1/P2）验证：device_blob =
    固定 4B 前缀 + 状态块半字节流左移 4bit（去掉首 nibble、末尾补常数 nibble）。
    """
    want = int(asset.get("state_len", 40))
    if len(state) != want:
        raise ValueError("state 长度应为 %d，得到 %d" % (want, len(state)))
    prefix = bytes.fromhex(asset.get("device_blob_prefix", "9236b79e"))
    pad = str(asset.get("device_blob_pad_nibble", "d"))
    shifted = state.hex()[1:] + pad
    return prefix + bytes.fromhex(shifted)


def transform(c434: bytes, asset: Dict[str, Any],
              digest_input: Optional[bytes] = None,
              state: Optional[bytes] = None) -> str:
    """按直线 PROG 生成 x-sign（单一求值器，支持 32/64 位与摘要输入模式）。"""
    prog = asset.get("prog")
    out = asset.get("out")
    xtmpl = asset.get("xtmpl")
    if not prog or not out or not xtmpl:
        raise KeyError("PROG 资产必须包含 prog / out / xtmpl")

    tbl = load_table(asset)
    tbl_base = int(asset.get("tbl_base", 0), 0) if isinstance(asset.get("tbl_base", 0), str) else int(asset.get("tbl_base", 0))
    if asset.get("input_mode") == "digest_input":
        inp = digest_input if digest_input is not None else asset.get("digest_input", c434)
        if isinstance(inp, str):
            inp = inp.encode("utf-8")
    else:
        inp = c434
    vals: List[int] = []

    for step in prog:
        if isinstance(step, dict):
            op, args = step["op"], step.get("args", [])
            width = int(step.get("width", 64))
        else:
            op = step[0]
            args = step[1] if len(step) > 1 else []
            width = 64
        v = eval_step(op, args, vals, c434, tbl, tbl_base, inp, width,
                      state=state)
        vals.append(v)

    if asset.get("input_mode") == "c434_state40":
        if state is None:
            raise ValueError("input_mode=c434_state40 需要显式 40B state 块")
        tmpl_hex = asset.get("payload_template")
        if not tmpl_hex:
            raise KeyError("c434_state40 资产必须包含 payload_template")
        norm = bytearray(bytes.fromhex(tmpl_hex))
        if len(norm) != PAYLOAD_LEN:
            raise ValueError("payload_template 长度错误: %d" % len(norm))
        norm[26:70] = state_to_device_blob(state, asset)
        mask = bytes.fromhex(asset.get("payload_mask", "5d4a"))
        if len(mask) != 2:
            raise ValueError("payload_mask 必须 2 字节")
        chars = list(encode_payload(apply_mask(bytes(norm), mask)))
    else:
        chars = list(xtmpl)
    for entry in out:
        if len(entry) == 3:
            node, byte_index, sign_index = int(entry[0]), int(entry[1]), int(entry[2])
        elif len(entry) == 2:
            node, sign_index = int(entry[0]), int(entry[1])
            byte_index = 0
        else:
            raise ValueError("OUT 条目必须是 [node, index] 或 [node, byte, index]")
        if node < 0 or node >= len(vals):
            raise IndexError("OUT 引用了不存在的节点 " + str(node))
        if sign_index < 0 or sign_index >= len(chars):
            raise IndexError("OUT 超出了 XTMPL 长度 " + str(sign_index))
        byte = (vals[node] >> (8 * byte_index)) & 0xFF
        chars[sign_index] = chr(byte)

    return "".join(chars)


def build_input(bundle: Dict[str, Any]) -> str:
    fields = [
        bundle.get("utdid", ""),
        bundle.get("uid", ""),
        bundle.get("reqbiz-ext", bundle.get("reqbiz_ext", "")),
        bundle.get("appKey", ""),
        hashlib.md5(str(bundle.get("data", "")).encode("utf-8")).hexdigest(),
        bundle.get("t", ""),
        bundle.get("api", ""),
        bundle.get("v", "1.0"),
        bundle.get("sid", ""),
        bundle.get("ttid", ""),
        bundle.get("deviceId", ""),
        bundle.get("lat", ""),
        bundle.get("lng", ""),
        bundle.get("extdata", ""),
        bundle.get("x-features", bundle.get("xFeatures", "")),
    ]
    fields.extend([""] * EMPTY_SLOTS)
    return "&".join(str(x) for x in fields)


def load_bundle(path: str) -> Dict[str, Any]:
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "result" in data:
        bundle = dict(data["result"])
    elif isinstance(data, dict):
        bundle = dict(data)
    else:
        raise ValueError("样本必须是 JSON 对象")
    if "data" not in bundle and isinstance(data, dict) and "body" in data:
        body = data["body"]
        bundle.setdefault("data", body.get("data", ""))
        for key in ("api", "appKey", "t", "v"):
            bundle.setdefault(key, body.get(key, ""))
    return bundle


def write_context(bundle: Dict[str, Any], out_path: str) -> None:
    a1 = build_input(bundle)
    appended = "&" + str(bundle.get("x-mini-wua", "")) + "&&" + str(bundle.get("x-sgext", ""))
    c434 = hashlib.md5((a1 + appended).encode("utf-8")).digest()
    ctx = {
        "a1": a1,
        "appended": appended,
        "md5_a1": hashlib.md5(a1.encode("utf-8")).hexdigest(),
        "c434": c434.hex(),
        "expected_x_sign": bundle.get("x-sign", ""),
        "note": "PROG 资产缺失时只导出 c434；PROG/TBL/OUT/XTMPL 需从当前 SG 版本 devirt 提取。",
    }
    p = pathlib.Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(ctx, indent=2, ensure_ascii=False), encoding="utf-8")
    print("[PXSIGN] wrote " + str(p))
    print("[PXSIGN] c434=" + c434.hex())


def validate_asset(asset: Dict[str, Any], expected_len: int = 0) -> Dict[str, Any]:
    """只做结构校验，不生成签名；用于区分“可运行 PROG”和“候选资产”。"""
    errors: List[str] = []
    prog = asset.get("prog") or []
    out = asset.get("out") or []
    xtmpl = asset.get("xtmpl") or ""
    if not prog:
        errors.append("prog 为空")
    if not out:
        errors.append("out 为空")
    if not xtmpl:
        errors.append("xtmpl 为空")
    if expected_len and xtmpl and len(xtmpl) != expected_len:
        errors.append("xtmpl 长度 %d != %d" % (len(xtmpl), expected_len))
    supported = {
        "in", "memld", "extract", "combine", "add", "sub", "and", "orr", "eor",
        "lsl", "lsr", "ror", "mul", "udiv", "sdiv", "mvn", "sxtb", "asr", "eon",
        "bic", "orn", "neg", "uxtb", "uxth", "sxtw", "sxth",
    }
    for i, step in enumerate(prog):
        op = step["op"] if isinstance(step, dict) else step[0]
        if op not in supported:
            errors.append("prog[%d] op 不支持: %s" % (i, op))
            break
        args = step.get("args", []) if isinstance(step, dict) else (step[1] if len(step) > 1 else [])
        for arg in args:
            if isinstance(arg, dict) and "v" in arg:
                try:
                    ref = int(arg["v"])
                except (TypeError, ValueError):
                    errors.append("prog[%d] 参数引用非整数: %r" % (i, arg))
                    break
                if ref < 0 or ref >= i:
                    errors.append("prog[%d] 前向/越界引用: %d" % (i, ref))
                    break
        if errors:
            break
    for i, entry in enumerate(out):
        try:
            node = int(entry[0])
            idx = int(entry[-1])
        except (TypeError, ValueError):
            errors.append("out[%d] 格式错误" % i)
            break
        if node < 0 or node >= len(prog):
            errors.append("out[%d] 引用不存在节点 %d" % (i, node))
            break
        if idx < 0 or idx >= len(xtmpl):
            errors.append("out[%d] 超出 xtmpl 长度" % i)
            break
    return {
        "ok": not errors,
        "prog_nodes": len(prog),
        "out_entries": len(out),
        "xtmpl_len": len(xtmpl),
        "errors": errors,
    }


def write_template(path: str) -> None:
    tmpl = {
        "version": "SG-6.8.260901-taobao-10.69.10",
        "tbl_base": "0x0",
        "tbl": "",
        "prog": [
            ["in", [0]],
            ["memld", ["0x0", 8]],
            ["extract", ["v0", 0, 8]],
            ["eor", ["v1", "v2"]],
        ],
        "out": [[3, 0, 0]],
        "xtmpl": "azYBCM007xAA" + "." * 90,
        "note": "模板仅演示字段结构，不是可签名资产；必须用当前版本 real PROG 替换。",
    }
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(tmpl, indent=2, ensure_ascii=False), encoding="utf-8")
    print("[PXSIGN] wrote template " + str(p))


def selfcheck_nonce() -> int:
    """用干净 A/B 现场样本验证：STATIC_TEMPLATE + nonce[11..20] + mask 可精确复现 x-sign。

    这验证的是 OUT 编码链（不含 PROG 的 c434->nonce 变换），是 PROG 提取的校验集。
    """
    samples = [
        ("c00a702dfb49218eb17f0308ed4fa06b",
         "azYBCM007xAAyc5o9jaTUihTsaO+ec5py25cX3n3AUCYDkhKyNz7PPreXT95S3gKiWrZbLkO6I3908otbSP6ZZfVmPnOYM45/nnOac",
         bytes.fromhex("01385f5d3be63a7fca70")),
        ("d4130be4a2d5356db4524e4d3a1b9fbd",
         "azYBCM007xAAyc5mYOqJWAjPwQQuec5py25cX3n3AUCYDkhKyNz7PPreXT95S3gKiWrZbLkO6I3908otbSP6ZZfVmPnOYM45/nnOac",
         bytes.fromhex("0fae834731c6a60f6de0")),
    ]
    ok = True
    for c434hex, expected, nonce in samples:
        norm = bytearray(STATIC_PAYLOAD_TEMPLATE)
        norm[11:21] = nonce
        raw = apply_mask(bytes(norm), DEFAULT_PAYLOAD_MASK)
        got = encode_payload(raw)
        match = got == expected
        ok = ok and match
        print("[PXSIGN] selfcheck c434=%s nonce=%s match=%s" %
              (c434hex[:8], nonce.hex(), "1" if match else "0"))
        if not match:
            print("[PXSIGN]   expected=" + expected)
            print("[PXSIGN]   got     =" + got)
    print("[PXSIGN] template=%s mask=%s nonce_len=%d" %
          (STATIC_PAYLOAD_TEMPLATE_HEX, DEFAULT_PAYLOAD_MASK.hex(), NONCE_LEN))
    return 0 if ok else 2


def _sample_key(path: str) -> str:
    base = os.path.basename(path)
    if base == "sign-input.json":
        return os.path.basename(os.path.dirname(path))
    stem = os.path.splitext(base)[0]
    for pre in ("sign-input-s3p-", "sign-input-probe-", "sign-input-"):
        if stem.startswith(pre):
            return stem[len(pre):]
    return stem


def _resolve_state(arg: str, sample_path: str) -> bytes:
    """解析 --state：直接 40B hex、含 hex 的文件，或样本名 -> hex 的 JSON 映射。"""
    text = arg.strip()
    if pathlib.Path(text).is_file():
        text = pathlib.Path(text).read_text(encoding="utf-8").strip()
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            key = _sample_key(sample_path)
            if key not in data:
                raise KeyError("状态映射中没有样本 %s（可用：%s）" %
                               (key, ",".join(sorted(data))))
            text = str(data[key])
        elif isinstance(data, str):
            text = data
    if text.startswith("0x"):
        text = text[2:]
    return bytes.fromhex(text)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", default="target/live-bridge-smoke.json")
    ap.add_argument("--prog")
    ap.add_argument("--state", default="",
                    help="input_mode=c434_state40 的 40B 状态块（hex / 文件 / 映射 JSON）")
    ap.add_argument("--profile", default="",
                    help="设备 profile JSON（含 umt/appVersion），自动派生 40B 状态块")
    ap.add_argument("--out", default="target/pure-xsign-context.json")
    ap.add_argument("--selfcheck-state40", action="store_true",
                    help="自检 40B 状态块派生公式（A/K/P1/P2 四组静态态）")
    ap.add_argument("--write-prog-template")
    ap.add_argument("--selfcheck-nonce", action="store_true",
                    help="验证模板+nonce+mask 闭环（OUT 编码链，不含 PROG 变换）")
    ap.add_argument("--validate-prog", action="store_true",
                    help="只校验 PROG 资产结构，不生成签名")
    a = ap.parse_args()

    if a.selfcheck_nonce:
        return selfcheck_nonce()

    if a.selfcheck_state40:
        return selfcheck_state40()

    if a.write_prog_template:
        write_template(a.write_prog_template)
        return 0

    if a.validate_prog:
        if not a.prog:
            print("[PXSIGN] --validate-prog 需要 --prog")
            return 2
        asset = json.loads(pathlib.Path(a.prog).read_text(encoding="utf-8"))
        expected = 0
        try:
            expected = len(str(load_bundle(a.sample).get("x-sign", "")))
        except Exception:
            pass
        report = validate_asset(asset, expected)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 2

    bundle = load_bundle(a.sample)
    if not a.prog:
        write_context(bundle, a.out)
        print("[PXSIGN] PROG 未提供：未生成 x-sign，避免伪造结果。")
        return 0

    asset = json.loads(pathlib.Path(a.prog).read_text(encoding="utf-8"))
    a1 = str(bundle["a1"]) if bundle.get("a1") else build_input(bundle)
    appended = ("&" + str(bundle.get("x-mini-wua", "")) + "&&"
                + str(bundle.get("x-sgext", "")))
    digest_input = (a1 + appended).encode("utf-8")
    c434 = hashlib.md5(digest_input).digest()
    state = None
    if asset.get("input_mode") == "c434_state40":
        if a.state:
            state = _resolve_state(a.state, a.sample)
        elif a.profile:
            state = _resolve_profile_state(a.profile)
        elif bundle.get("umt") and bundle.get("appVersion"):
            state = derive_state40(bundle["umt"], bundle["appVersion"])
        else:
            print("[PXSIGN] input_mode=c434_state40 需要 --profile（umt/appVersion）或 --state（40B hex/映射文件）")
            return 2
        if len(state) != int(asset.get("state_len", STATE40_LEN)):
            print("[PXSIGN] state 长度错误: %d" % len(state))
            return 2
    generated = transform(c434, asset, digest_input, state=state)
    expected = str(bundle.get("x-sign", ""))
    print("[PXSIGN] x-sign=" + generated)
    if expected:
        print("[PXSIGN] match=" + ("1" if generated == expected else "0"))
        return 0 if generated == expected else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

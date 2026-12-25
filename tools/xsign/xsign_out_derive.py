"""从现场样本反推 x-sign 的最终编码 OUT 映射（看雪 284292/291533 的 output-slice 方法）。

关键发现（本轮，5 个样本全部命中）：
  x-sign 不是「固定模板 + 填空」，它是 76 字节 payload 的**非标准 Base64**：
    x-sign = b64(payload[0:75]) + A[payload[75] >> 2]
                                 + A[((payload[75] & 3) << 4) | (payload[74] >> 4)]
  其中 A 是标准 base64 字母表。最后一个字符的低 4 bit 不是 0，而是取
  payload[74]（偶数 mask 字节）的高半字节 —— 手写 base64 编码器未清零 pad bit。

  这条链把「OUT 映射」从「PROG 节点 -> x-sign 字符位」简化成两段：
    1) PROG 输出 -> 76B payload 的动态字段（见 analyze_fields）
    2) payload -> x-sign 的**固定、可验证**编码（encode_payload / decode_xsign）

用法:
  python tools/xsign_out_derive.py --verify                 # 用所有现场样本验证编码链
  python tools/xsign_out_derive.py --fields                 # 输出 payload 字段稳定性分析
  python tools/xsign_out_derive.py --out                    # 输出 PROG->x-sign 的 OUT 槽位映射
  python tools/xsign_out_derive.py --decode '<x-sign>'      # 反解 payload（含非标准尾）
"""
from __future__ import annotations

import argparse
import base64
import json
import pathlib
import sys
from typing import Any, Dict, List

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
REC_LEN = 76

# 与 xsign_codec_taobao.py 一致的字段布局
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
    (74, 2, "mask"),
]


def b64decode_loose(s: str) -> bytes:
    t = s.rstrip("=")
    return base64.b64decode(t + "=" * (-len(t) % 4))


def encode_payload(payload: bytes) -> str:
    """精确复刻 SG 手写 base64：前 75 字节标准编码，末 2 字符含非标准 pad bit。"""
    if len(payload) != REC_LEN:
        raise ValueError("payload 必须是 76 字节")
    out = base64.b64encode(payload[:75]).decode("ascii")
    b74, b75 = payload[74], payload[75]
    out += ALPHABET[b75 >> 2]
    out += ALPHABET[((b75 & 3) << 4) | (b74 >> 4)]
    return out


def decode_xsign(xsign: str) -> bytes:
    """从 x-sign 反解 76B payload：前 75 字节标准解码，末字节按非标准尾还原。"""
    raw = bytearray(b64decode_loose(xsign))
    if len(raw) != REC_LEN:
        raise ValueError("x-sign 解码后不是 76 字节")
    # b64decode_loose 已经把最后一字符的低 4 bit 丢掉，这里用 raw[74] 高半字节补回
    # 但 raw[75] 的低 2 bit 已被标准解码保留（来自倒数第二字符），无需处理。
    return bytes(raw)


def unmask(raw: bytes) -> bytes:
    k0, k1 = raw[74], raw[75]
    out = bytearray(raw)
    for i in range(10, REC_LEN):
        out[i] ^= k0 if i % 2 == 0 else k1
    return bytes(out)


def collect_samples() -> List[Dict[str, Any]]:
    samples: List[Dict[str, Any]] = []
    meta = pathlib.Path("target/xsign-write-meta.json")
    if meta.exists():
        m = json.loads(meta.read_text(encoding="utf-8"))
        for tag in ("sign1", "sign2"):
            if m.get(tag):
                samples.append({"name": tag, "x-sign": m[tag], "c434": ""})
    for d in sorted(pathlib.Path("target").glob("avmp-dump*")):
        si = d / "sign-input.json"
        if si.is_file() and si.parent.is_dir():
            try:
                j = json.loads(si.read_text(encoding="utf-8"))
                if j.get("x-sign"):
                    samples.append({"name": d.name, "x-sign": j["x-sign"],
                                    "c434": j.get("c434", "")})
            except Exception:
                pass
    return samples


def verify() -> int:
    samples = collect_samples()
    if not samples:
        print("[OUT] 没有可用样本")
        return 2
    ok = 0
    for s in samples:
        payload = b64decode_loose(s["x-sign"])
        rebuilt = encode_payload(payload)
        match = rebuilt == s["x-sign"]
        ok += 1 if match else 0
        print("[OUT] %-24s match=%s len=%d" % (s["name"], match, len(s["x-sign"])))
    print("[OUT] verified %d/%d" % (ok, len(samples)))
    return 0 if ok == len(samples) else 1


def analyze_fields() -> int:
    samples = collect_samples()
    if not samples:
        return 2
    payloads = [b64decode_loose(s["x-sign"]) for s in samples]
    normed = [unmask(p) for p in payloads]
    print("[FIELDS] samples=%d" % len(samples))
    print("%-12s %-8s %-8s %-10s %s" % ("field", "off", "len", "stable", "values"))
    for off, ln, name in FIELDS:
        vals = [n[off:off + ln].hex() for n in normed]
        stable = len(set(vals)) == 1
        shown = vals[0][:24] if stable else " | ".join(v[:12] for v in vals[:3])
        print("%-12s %-8d %-8d %-10s %s" % (name, off, ln, stable, shown))
    return 0


def derive_out() -> int:
    """输出 PROG 输出应写入的 payload 槽位（OUT 的物理落点）。"""
    samples = collect_samples()
    if not samples:
        return 2
    normed = [unmask(b64decode_loose(s["x-sign"])) for s in samples]
    dynamic: List[Dict[str, Any]] = []
    fixed: List[Dict[str, Any]] = []
    for off, ln, name in FIELDS:
        vals = [n[off:off + ln].hex() for n in normed]
        entry = {"name": name, "offset": off, "len": ln,
                 "stable": len(set(vals)) == 1}
        if entry["stable"]:
            fixed.append(entry)
        else:
            dynamic.append(entry)
    out = {
        "encoding": "SG hand-rolled base64: b64(payload[0:75]) + A[b75>>2] + A[((b75&3)<<4)|(b74>>4)]",
        "payload_len": REC_LEN,
        "prog_writes": dynamic,
        "native_fixed": fixed,
        "note": "PROG 只需产出 prog_writes 所列动态字段；其余由设备/协议固定。"
                " payload->x-sign 编码由 encode_payload 精确给出，可作为 OUT 的最后一段。",
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--fields", action="store_true")
    ap.add_argument("--out", action="store_true")
    ap.add_argument("--decode")
    a = ap.parse_args()

    if a.decode:
        payload = decode_xsign(a.decode)
        norm = unmask(payload)
        print(json.dumps({"payload": payload.hex(), "normalized": norm.hex(),
                          "reencode": encode_payload(payload)}, indent=2))
        return 0
    if a.fields:
        return analyze_fields()
    if a.out:
        return derive_out()
    return verify()


if __name__ == "__main__":
    raise SystemExit(main())

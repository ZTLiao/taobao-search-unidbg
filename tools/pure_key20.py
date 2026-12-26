#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端 key20 确定性派生器（零真机数据依赖）。

逆向结论（research/logs/sh.log，so+0xe4c48 -> 0xe4df4 -> 0x1135f8）：
    key20 = SHA1( SG_RSA_DER_141 + "&com.taobao.taobao&" + ino(app_data_dir)
                  + "&" + ino(files_dir) + "&\\x00" )
其中 SG_RSA_DER_141 是 libsgmain.so 内固定 141B RSA 公钥 DER；
ino(app_data_dir) 与 ino(files_dir) 是应用数据目录及 files 子目录的 st_ino，
两者在 app_SGLib 清空后仍保持不变，因此 key20 在新安装/多次冷启动后逐字节一致。

用法：
    python tools/pure_key20.py --verify-real
    python tools/pure_key20.py --ino-data 6521468 --ino-files 6520921 --out config/pure-key20.json
"""
import argparse
import hashlib
import json
from pathlib import Path

SG_RSA_DER_141 = bytes.fromhex(
    "00308189028181008406125f369fde2720f7264923a63dc48e1243c1d9783ed44d"
    "8c276602d2d570073d92c155b81d5899e9a8a97e06353ac4b044d07ca3e2333677"
    "d199e0969c96489f6323ed5368e1760731704402d0112c002ccd09a06d27946269a"
    "438fe4b0216b718b658eed9d165023f24c6ddaec0af6f47ada8306ad0c4f0fcd80"
    "d9b69110203010001"
)
PKG = "com.taobao.taobao"
REAL_KEY20 = "cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742"
REAL_INO_DATA = 6521468
REAL_INO_FILES = 6520921


def derive_key20(ino_data: int, ino_files: int, pkg: str = PKG,
                 rsa_der: bytes = SG_RSA_DER_141) -> bytes:
    assert len(rsa_der) == 141, "SG_RSA_DER_141 must be 141 bytes"
    suffix = ("&%s&%d&%d&\x00" % (pkg, ino_data, ino_files)).encode("utf-8")
    return hashlib.sha1(rsa_der + suffix).digest()


def main():
    ap = argparse.ArgumentParser(description="纯服务端 key20 确定性派生")
    ap.add_argument("--verify-real", action="store_true", help="离线复验真机 key20")
    ap.add_argument("--ino-data", type=int, default=REAL_INO_DATA)
    ap.add_argument("--ino-files", type=int, default=REAL_INO_FILES)
    ap.add_argument("--pkg", default=PKG)
    ap.add_argument("--out", default="", help="输出 JSON 路径")
    args = ap.parse_args()

    k = derive_key20(args.ino_data, args.ino_files, args.pkg)
    suffix = ("&%s&%d&%d&\x00" % (args.pkg, args.ino_data, args.ino_files)).encode("utf-8")
    print("[PK20] rsa_der141=%s" % SG_RSA_DER_141.hex())
    print("[PK20] suffix=%s" % suffix.hex())
    print("[PK20] AES K=IV (key20[:16])=%s" % k[:16].hex())
    print("[PK20] key20=%s" % k.hex())
    if args.verify_real:
        assert k.hex() == REAL_KEY20, "Mismatch: %s != %s" % (k.hex(), REAL_KEY20)
        print("[PK20] VERIFY_REAL OK: SHA1(141B DER + 36B suffix) == %s" % REAL_KEY20)
    if args.out:
        obj = {
            "source": "pure-server-derivation: SHA1(SG_RSA_DER_141 + &pkg&ino_data&ino_files&\\0)",
            "rsaDer141Hex": SG_RSA_DER_141.hex(),
            "pkg": args.pkg,
            "inoData": args.ino_data,
            "inoFiles": args.ino_files,
            "suffixHex": suffix.hex(),
            "key20Hex": k.hex(),
            "aesKeyIvHex": k[:16].hex(),
        }
        Path(args.out).write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("[PK20] WROTE %s" % args.out)


if __name__ == "__main__":
    main()

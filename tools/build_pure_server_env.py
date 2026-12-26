#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成纯服务端模拟设备（Pixel 4 XL / Android 12）的 unidbg build.prop。

以 config/pure-build-prop-template.prop 的属性键集合（Android 系统属性协议契约）为源，
所有设备/厂商/序列号/指纹/版本值全部替换为纯服务端模拟设备值，
与 TaobaoJni BUILD_* 常量及 config/simulated-device.json 同源。
"""
import hashlib
import io
import json
import sys

SRC = "config/pure-build-prop-template.prop"
PROFILE = sys.argv[1] if len(sys.argv) > 1 else "config/pure-server-device.json"
OUT = "config/pure-server-build.prop"

FP = "google/coral/coral:12/SP1A.210812.016/7744874:user/release-keys"

OVERRIDES = {
    "ro.boot.serialno": "SERIAL",
    "ro.serialno": "SERIAL",
    "ro.boot.bootdevice": "sdfc",
    "ro.boot.vbmeta.device_state": "locked",
    "ro.bootimage.build.fingerprint": FP,
    "ro.build.fingerprint": FP,
    "ro.build.description": "coral-user 12 SP1A.210812.016 7744874 release-keys",
    "ro.build.flavor": "coral-user",
    "ro.build.host": "abfarm2004",
    "ro.build.date": "Mon Sep 13 18:16:12 UTC 2021",
    "ro.build.date.utc": "1631561772",
    "ro.build.version.incremental": "7744874",
    "ro.product.first_api_level": "29",
    "ro.hardware": "coral",
    "ro.product.brand": "google",
    "ro.product.manufacturer": "Google",
    "ro.product.model": "Pixel 4 XL",
    "ro.product.device": "coral",
    "ro.product.board": "coral",
    "ro.product.name": "coral",
    "ro.product.product.brand": "google",
    "ro.product.product.device": "coral",
    "ro.product.product.model": "Pixel 4 XL",
    "ro.product.system.brand": "google",
    "ro.product.system.device": "coral",
    "ro.product.system.model": "Pixel 4 XL",
    "ro.product.system_ext.brand": "google",
    "ro.product.system_ext.device": "coral",
    "ro.product.system_ext.model": "Pixel 4 XL",
    "ro.product.vendor.brand": "google",
    "ro.product.vendor.device": "coral",
    "ro.product.vendor.model": "Pixel 4 XL",
    "ro.product.odm.brand": "google",
    "ro.product.build.fingerprint": FP,
    "ro.system.build.fingerprint": FP,
    "ro.system_ext.build.fingerprint": FP,
    "ro.vendor.build.fingerprint": FP,
    "ro.odm.build.fingerprint": FP,
    "ro.build.id": "SP1A.210812.016",
    "ro.build.display.id": "SP1A.210812.016",
    "ro.build.version.release": "12",
    "ro.build.version.sdk": "31",
    "ro.build.version.preview_sdk": "0",
    "ro.build.version.preview_sdk_fingerprint": "REL",
    "ro.build.version.security_patch": "2021-10-05",
    "ro.build.type": "user",
    "ro.build.tags": "release-keys",
    "ro.build.user": "android-build",
    "ro.debuggable": "0",
    "ro.secure": "1",
}


def main():
    p = json.load(io.open(PROFILE, encoding="utf-8"))
    serial = hashlib.sha256((p["utdid"] + "|" + p["deviceId"]).encode("utf-8")).hexdigest()[:16]
    out = []
    for line in io.open(SRC, encoding="utf-8").read().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        eq = line.find("=")
        if eq <= 0:
            continue
        k, v = line[:eq].strip(), line[eq + 1:].strip()
        if k in OVERRIDES:
            val = OVERRIDES[k]
            out.append("%s=%s" % (k, serial if val == "SERIAL" else val))
            continue
        # 清除残余真机特征（序列号/机型/指纹/系统版本）
        low = v.lower()
        if any(x in low for x in ("cb76b262", "treble", "tdgsi", "sdm660",
                                  "oppo", "root12101840", "tq3a", "qkq1")):
            continue
        out.append("%s=%s" % (k, v))
    io.open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("[ENV] wrote %s keys=%d serial=%s" % (OUT, len(out), serial))


if __name__ == "__main__":
    main()

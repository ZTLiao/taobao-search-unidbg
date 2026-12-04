#!/usr/bin/env python3
"""生成一套全新的模拟设备身份（不读取真机）。

输出两个文件，二者字段同源：

  config/simulated-device.properties  Spring 启动时 import 的标量配置
  config/simulated-device.json       登录链路使用的完整设备画像

默认不覆盖已有文件；轮换设备时加 --force。生成后重启服务生效。
"""
import argparse
import base64
import json
import os
import secrets
import uuid
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "config")
PROPS = os.path.join(OUT_DIR, "simulated-device.properties")
PROFILE = os.path.join(OUT_DIR, "simulated-device.json")

# 新设备：Samsung Galaxy S24 Ultra（国行 SM-S9280），与仓库里旧的
# TrebleDroid/真机抓包值和 Xiaomi 22081212C 默认值都不同。
MODEL = "SM-S9280"
BRAND = "samsung"
OS_VERSION = "14"
SCREEN = "1440x3120"
APP_VERSION = "10.69.10"
TTID = "231200@taobao_android_10.69.10"
SDK_VERSION = "android_7.10.2"
APP_UA = f"MTOPSDK/3.1.1.7 (Android;{OS_VERSION};{BRAND};{MODEL}) DeviceType(Phone)"


def b64(n):
    return base64.b64encode(secrets.token_bytes(n)).decode("ascii")


def b64url(n):
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode("ascii").rstrip("=")


def build():
    utdid = b64(18)          # 24 字符
    device_id = b64url(33)   # 44 字符
    umt = b64(24)            # 32 字符
    apd_id = b64(48)         # 64 字符
    trace = str(uuid.uuid4())
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    return {
        "generatedAt": now,
        "utdid": utdid,
        "deviceId": device_id,
        "umt": umt,
        "umidToken": umt,
        "apdId": apd_id,
        "appKey": "21646297",
        "ttid": TTID,
        "appVersion": APP_VERSION,
        "sdkVersion": SDK_VERSION,
        "deviceModel": MODEL,
        "deviceBrand": BRAND,
        "loginDeviceBrand": BRAND,
        "screenSize": SCREEN,
        "osVersion": OS_VERSION,
        "appUa": APP_UA,
        "locale": "zh_CN",
        "sdkSessionTraceID": trace,
        "hid": "0",
        "site": 0,
        "supportNewWebBridge": "true",
        "firstLogin": "true",
        "pageUrl": "http://m.taobao.com/index.htm",
        "pageName": "com.taobao.tao.welcome.Welcome",
        "netType": "WIFI",
        "nq": "WIFI",
        "pv": "6.3",
        "xFeatures": "27",
        "appConfV": "0",
        "extdata": "openappkey=DEFAULT_AUTH",
        "aFrom": "",
        "apiReferer": "",
        "wua": "",
        "wuaT": "",
        "xgst": "",
    }


PROP_KEYS = [
    ("device.profile", "config/simulated-device.json"),
    ("mtop.utdid", "utdid"),
    ("mtop.device-id", "deviceId"),
    ("mtop.umt", "umt"),
    ("mtop.app-conf-v", "appConfV"),
    ("mtop.ttid", "ttid"),
    ("mtop.app-version", "appVersion"),
    ("login.device-model", "deviceModel"),
    ("login.device-brand", "deviceBrand"),
    ("login.login-device-brand", "loginDeviceBrand"),
    ("login.screen-size", "screenSize"),
    ("login.sdk-version", "sdkVersion"),
]


def write(force):
    if os.path.exists(PROPS) and not force:
        raise SystemExit("%s 已存在；轮换设备请加 --force" % PROPS)
    os.makedirs(OUT_DIR, exist_ok=True)
    d = build()
    lines = [
        "# 由 tools/generate_simulated_device.py 生成，勿手改散落在 application.properties。",
        "# 生成时间：%s" % d["generatedAt"],
        "# 设备：%s %s / Android %s / Taobao %s" % (BRAND, MODEL, OS_VERSION, APP_VERSION),
        "",
    ]
    for key, field in PROP_KEYS:
        lines.append("%s=%s" % (key, d[field] if field in d else field))
    lines.append("")
    with open(PROPS, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    with open(PROFILE, "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("written %s" % PROPS)
    print("written %s" % PROFILE)
    print("device=%s %s utdid=%s deviceId=%s" % (BRAND, MODEL, d["utdid"], d["deviceId"]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="覆盖已有模拟设备")
    write(ap.parse_args().force)

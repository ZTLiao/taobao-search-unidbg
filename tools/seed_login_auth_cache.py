#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把已成功登录的 smslogin 响应落盘为跨重启持久化的登录授权缓存。

默认读取 target/h3-verify-C_smslogin_<TAG>-body.json（登录成功响应），
提取 returnValue.data 中的 cookieHeader / autoLoginToken / sid / userId / expires，
写入 config/login-auth/auth.json 与 config/login-auth/cookies.txt，
供 Spring Boot 启动时 LoginSession.@PostConstruct 自动恢复。
"""
import gzip
import io
import json
import os
import sys
import time

SRC = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("LOGIN_RESPONSE_BODY", "")
if not SRC:
    raise SystemExit("请通过第一个参数或 LOGIN_RESPONSE_BODY 环境变量指定登录响应体路径")
DIR = "config/login-auth"
AUTH = os.path.join(DIR, "auth.json")
COOKIES = os.path.join(DIR, "cookies.txt")


def cookie_header(session_data):
    pairs = {}
    for raw in session_data.get("cookies", []) + session_data.get("externalCookies", []):
        parts = [p.strip() for p in raw.split(";")]
        if len(parts) < 2 or "1970" in parts[1]:
            continue
        domain = parts[1]
        if ".taobao.com" not in domain and ".tmall.com" not in domain:
            continue
        kv = parts[0]
        if "=" not in kv:
            continue
        k, v = kv.split("=", 1)
        if not v or k in ("x5secdata", "x5step", "bx-uuid", "bxuuid"):
            continue
        pairs[k] = kv
    return "; ".join(pairs.values())


def main():
    raw = io.open(SRC, "rb").read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    v = json.loads(raw.decode("utf-8", "replace"))
    rv = v.get("data", {}).get("returnValue", {})
    inner = rv.get("data")
    if isinstance(inner, str):
        inner = json.loads(inner)
    if not isinstance(inner, dict):
        print("[SEED] 响应中没有 returnValue.data 登录模型", file=sys.stderr)
        return 2
    ck = cookie_header(inner)
    if "cookie2=" not in ck or "unb=" not in ck:
        print("[SEED] Cookie 不完整（缺少 cookie2/unb）", file=sys.stderr)
        return 3
    auth = {
        "phone": inner.get("loginPhone") or inner.get("phone") or "",
        "cookieHeader": ck,
        "cookieKeys": [p.split("=", 1)[0] for p in ck.split("; ") if "=" in p],
        "mtopSid": inner.get("sid") or "",
        "mtopUid": str(inner.get("userId") or ""),
        "autoLoginToken": inner.get("autoLoginToken") or "",
        "ssoToken": inner.get("havanaSsoToken") or "",
        "displayNick": inner.get("nick") or "",
        "mobile": inner.get("loginPhone") or inner.get("phone") or "",
        "site": inner.get("loginSite") or "",
        "deviceTokenKey": "",
        "deviceTokenSalt": "",
        "authExpiresAt": int(inner.get("expires") or 0),
        "savedAt": int(time.time() * 1000),
    }
    os.makedirs(DIR, exist_ok=True)
    io.open(AUTH, "w", encoding="utf-8").write(json.dumps(auth, ensure_ascii=False, indent=2))
    io.open(COOKIES, "w", encoding="utf-8").write(ck)
    expired = auth["authExpiresAt"] > 0 and auth["authExpiresAt"] < time.time()
    print("[SEED] phone=%s cookieKeys=%d sid=%s uid=%s autoLoginTokenLen=%d expiresAt=%d expired=%s" % (
        auth["phone"], len(auth["cookieKeys"]), bool(auth["mtopSid"]), auth["mtopUid"],
        len(auth["autoLoginToken"]), auth["authExpiresAt"], expired))
    print("[SEED] written %s + %s" % (AUTH, COOKIES))
    return 0


if __name__ == "__main__":
    sys.exit(main())

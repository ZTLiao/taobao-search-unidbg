#!/usr/bin/env python3
"""纯服务端单次发码验收。默认只读本地配置；--send 才发一条，不重试、不换号。

证据不保存 Cookie、smsSid、签名、WUA 或原始登录数据。手机收件需本人确认。
"""
import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def request(base, path, payload=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base.rstrip("/") + path, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as res:
        return json.load(res)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:9090")
    parser.add_argument("--send", action="store_true", help="明确执行一次短信发送，不做预检或重试")
    parser.add_argument("--phone", default="18819343567", choices=["18819343567"])
    parser.add_argument("--out", default="target/sms-server-only-evidence.json")
    args = parser.parse_args()
    evidence = {"time": datetime.now(timezone.utc).isoformat(), "base": args.base, "smsAttempted": False}
    exit_code = 2
    try:
        runtime = request(args.base, "/api/login/diagnostics")
        if not runtime.get("ok"):
            raise RuntimeError("本地诊断接口未成功，拒绝发码")
        config = runtime["data"]
        # 不保存完整设备 ID，只保留来源和配置检查。
        device = config.pop("device", {})
        config["device"] = {k: device.get(k) for k in ("path", "loaded", "brand", "model", "osVersion")}
        evidence["runtime"] = config
        if not config.get("strictServerOnly") or not config.get("profileLoaded"):
            raise RuntimeError("未强制 http + unidbg + live WUA 或未加载画像，拒绝发码")
        if config.get("sessionPresent") or config.get("realDeviceRootfsEnabled"):
            raise RuntimeError("存在历史登录态或真机 rootfs，不能验收新设备纯服务端发码")
        if args.send:
            evidence["smsAttempted"] = True
            response = request(args.base, "/api/login/send-code", {"phone": args.phone})
            data = response.get("data", {})
            evidence["response"] = {k: data.get(k) for k in
                                    ("success", "ret", "http", "signBackend", "businessCode",
                                     "businessMessage", "hint", "diagnostics")}
            evidence["smsSidPresent"] = bool(data.get("smsSid"))
            diag = data.get("diagnostics", {})
            accepted = (response.get("ok") and data.get("success") and data.get("smsSid")
                        and data.get("businessCode") == "3000" and 200 <= data.get("http", 0) < 300
                        and diag.get("serverOnly") and diag.get("smsAccepted"))
            evidence["outcome"] = "GATEWAY_ACCEPTED_DELIVERY_UNCONFIRMED" if accepted else "NOT_ACCEPTED"
            exit_code = 0 if accepted else 1
        else:
            evidence["outcome"] = "CONFIG_CHECK_ONLY_NO_SMS"
            exit_code = 0
    except Exception as exc:
        # 超时后不重试：请求有可能已到网关，不能断言未发送。
        evidence["outcome"] = "INCONCLUSIVE"
        evidence["error"] = str(exc)
    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(evidence, ensure_ascii=False, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成严格纯服务端 smssend data 与设备画像（不使用任何真机参数）。

设备身份来自 config/simulated-device.json（纯服务端模拟设备），协议字段结构来自
脱敏模板 config/smssend-template.json，所有设备态值均由模拟画像替换：
  - utdid / deviceId / umt / apdId / ttid / deviceName / deviceModel
  - deviceBrand / osVersion / screenSize / wua / sdkSessionTraceID
  - loginId / t（全新参数）
"""
import io
import json
import os
import re
import sys
import time
import uuid

SIM = "config/simulated-device.json"
TEMPLATE = "config/smssend-template.json"
OUT_PROFILE = "config/pure-server-device.json"
OUT_DATA = "target/pure-server-data-sim.json"
OUT_JSON = "target/pure-server-sign-sim.json"


def main():
    t_sec = int(sys.argv[1]) if len(sys.argv) > 1 else int(time.time())
    t_ms = t_sec * 1000
    phone = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("LOGIN_PHONE", "")

    sim = json.load(io.open(SIM, encoding="utf-8"))
    # 与 libsgmainso-6.8.260901 对应的客户端版本保持对齐
    sim["appVersion"] = "10.69.0"
    sim["ttid"] = "231200@taobao_android_10.69.0"
    # 纯服务端模拟硬件画像：Pixel 4 XL / Android 12，与 TaobaoJni / build.prop 同源
    sim["deviceModel"] = "Pixel 4 XL"
    sim["deviceBrand"] = "google"
    sim["loginDeviceBrand"] = "google"
    sim["osVersion"] = "12"
    sim["screenSize"] = "1440x3040"
    sim["appUa"] = ("MTOPSDK/3.1.1.7 (Android;12;google;Pixel 4 XL) DeviceType(Phone)")
    # 每次测试生成全新未使用过的纯服务端模拟设备身份（非真机采样），硬件画像保持 Pixel 2
    if len(sys.argv) > 3 and sys.argv[3] == "fresh":
        import base64, secrets
        # 格式严格对齐 tools/generate_simulated_device.py：utdid 24B64 / deviceId 44B64url /
        # umt 32B64 / apdId 64B64，避免风控按格式判定为伪造身份
        sim["utdid"] = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
        sim["deviceId"] = base64.urlsafe_b64encode(secrets.token_bytes(33)).decode("ascii").rstrip("=")
        sim["umt"] = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
        sim["umidToken"] = sim["umt"]
        sim["apdId"] = base64.b64encode(secrets.token_bytes(42)).decode("ascii")
        sim["sdkSessionTraceID"] = str(uuid.uuid4())
    # 纯服务端模拟设备自己的 regid（由模拟设备身份确定性派生，非真机采样）
    import hashlib
    import base64, secrets
    sim["regid"] = "reg0" + base64.urlsafe_b64encode(
        hashlib.sha256((sim["utdid"] + "|" + sim["deviceId"]).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")[:28]
    # 长 wua 设备态：同源注入 293B x-mini-wua 对应的 285B riskControlInfo.wua / x-umt / x-gst。
    # 短 wua 模式下 riskControlInfo.wua 必须留空：把 101B x-mini-wua 填入该字段会触发业务侧 14100。
    long_state_path = os.environ.get("PURE_LONG_WUA_STATE", "")
    long_state = None
    if os.environ.get("PURE_SELF_LONG_WUA", "1") == "1" and not long_state_path:
        # 纯服务端自产设备指纹 B：从本次生成的模拟画像确定性派生长 wua 同源态，
        # 不读取真机抓包 / rootfs / eeid；输出 config/pure-long-wua-state.json。
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import pure_long_wua_state as plw
        long_state = plw.generate(sim, t_sec)
        e_mini, e_risk = plw.selfcheck(long_state)
        long_state_path = "config/pure-long-wua-state.json"
        io.open(long_state_path, "w", encoding="utf-8").write(
            json.dumps(long_state, ensure_ascii=False, indent=2) + "\n")
        print("[SIM] pure-server long wua state: mini=%d risk=%d gst=%d umt=%d eeid=%d entropy=%.2f/%.2f" % (
            len(long_state["xMiniWua"]), len(long_state["riskWua"]),
            len(long_state["xGst"]), len(long_state["xUmt"]),
            len(long_state["eeid"]), e_mini, e_risk))
    if long_state_path and os.path.isfile(long_state_path):
        if long_state is None:
            long_state = json.load(io.open(long_state_path, encoding="utf-8"))
        sim["wua"] = long_state["riskWua"]
        sim["umt"] = long_state["xUmt"]
        sim["umidToken"] = long_state["xUmt"]
        sim["xgst"] = long_state["xGst"]
        print("[SIM] long-wua state: riskWua=%d umt=%d gst=%d" % (
            len(sim["wua"]), len(sim["umt"]), len(long_state["xGst"])))
    else:
        sim["wua"] = ""
    profile_json = json.dumps(sim, ensure_ascii=False, indent=2)
    io.open(OUT_PROFILE, "w", encoding="utf-8").write(profile_json)
    io.open(SIM, "w", encoding="utf-8").write(profile_json)
    # Spring 标量配置必须与纯服务端画像同源，否则运行期会出现第二套 utdid/umt，
    # 与长 wua 设备态拼接后触发 419 FAIL_SYS_USER_VALIDATE。
    props = [
        "# 由 tools/build_pure_server_data.py 与 %s 同步生成，勿手改。" % OUT_PROFILE,
        "device.profile=%s" % SIM,
        "mtop.utdid=%s" % sim["utdid"],
        "mtop.device-id=%s" % sim["deviceId"],
        "mtop.umt=%s" % sim["umt"],
        "mtop.app-conf-v=0",
        "mtop.ttid=%s" % sim["ttid"],
        "mtop.app-version=%s" % sim["appVersion"],
        "login.device-model=%s" % sim["deviceModel"],
        "login.device-brand=%s" % sim["deviceBrand"],
        "login.login-device-brand=%s" % sim["loginDeviceBrand"],
        "login.screen-size=%s" % sim["screenSize"],
        "login.sdk-version=%s" % sim["sdkVersion"],
        "",
    ]
    io.open("config/simulated-device.properties", "w", encoding="utf-8").write("\n".join(props))

    tmpl = json.load(io.open(TEMPLATE, encoding="utf-8"))
    # 顶层 3 个字段（ext/loginInfo/riskControlInfo）在 MTOP 契约中是 JSON 字符串，
    # 必须保持字符串层级：解析→替换→再序列化回字符串，不能变成嵌套对象。
    data = dict(tmpl)
    str_sections = {}
    for k, v in list(data.items()):
        if isinstance(v, str):
            try:
                str_sections[k] = json.loads(v)
            except Exception:
                pass

    def patch(o, path=""):
        if isinstance(o, dict):
            for k, val in list(o.items()):
                p = path + k
                if isinstance(val, (dict, list)):
                    patch(val, p + ".")
                elif isinstance(val, str):
                    o[k] = replace_val(p, val)
                elif (p.endswith(".t") or p == "t") and isinstance(val, int):
                    o[k] = t_ms
        elif isinstance(o, list):
            for i, val in enumerate(o):
                if isinstance(val, (dict, list)):
                    patch(val, path + str(i) + ".")

    def replace_val(p, s):
        if p.endswith("deviceId") or p.endswith(".deviceId"):
            return sim["deviceId"]
        if p.endswith("utdid") or p.endswith(".utdid"):
            return sim["utdid"]
        if p.endswith("umidToken") or p.endswith(".umt"):
            return sim["umt"]
        if p.endswith("apdId"):
            return sim["apdId"]
        if p.endswith("ttid") or p.endswith("appStore"):
            return sim["ttid"]
        if p.endswith("deviceName") or p.endswith("deviceModel"):
            return sim["deviceModel"] if p.endswith("deviceModel") else "google(%s)" % sim["deviceModel"] if "loginInfo" in p else sim["deviceModel"]
        if p.endswith("deviceBrand"):
            return sim["deviceBrand"]
        if p.endswith("osVersion"):
            return sim["osVersion"]
        if p.endswith("screenSize"):
            return sim["screenSize"]
        if p.endswith("wua"):
            return sim.get("wua", "")
        if p.endswith("sdkSessionTraceID"):
            return str(uuid.uuid4())
        if p.endswith("sdkTraceId"):
            return ("smsLogin_%s_%s_PageSMSLogin0inputcode" % (sim["utdid"], t_sec))
        if p.endswith("aFrom"):
            return "native"
        if p.endswith("loginId"):
            return phone
        if p.endswith("smsSid"):
            return ""
        if p.endswith(".t") or p == "t":
            return str(t_ms)
        return s

    for obj in str_sections.values():
        patch(obj)
    for k, obj in str_sections.items():
        data[k] = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    data_str = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    io.open(OUT_DATA, "w", encoding="utf-8").write(json.dumps({"data": data_str}, ensure_ascii=False))
    print("[SIM] t=%s phone=%s profile=%s dataLen=%d" % (t_sec, phone, OUT_PROFILE, len(data_str)))
    build_sgext_fields(sim)
    print("[SIM] wrote %s / %s" % (OUT_PROFILE, OUT_DATA))




def build_sgext_fields(sim):
    """按模拟设备身份确定性派生 550B _N_ 字段夹具，避免所有模拟设备共用固定 nonce/指纹。

    仅替换等长噪声/时间戳/nonce 字段，保持字段数量、顺序与总长度不变，
    确保 x-sgext 与 c434 链路同构且四头仍由 70102 现场同源产出。
    """
    import base64, hashlib
    src = json.load(io.open("config/sgext-device-fields.json", encoding="utf-8"))
    fields = src["fields"]
    seed = sim["utdid"] + "|" + sim["deviceId"] + "|" + sim["umt"]

    def digest(tag, n):
        out = b""
        i = 0
        while len(out) < n:
            out += hashlib.sha256((seed + "|" + tag + "|" + str(i)).encode("utf-8")).digest()
            i += 1
        return out[:n]

    def b64_same_len(tag, s):
        pad = len(s) - len(s.rstrip("="))
        body_len = len(s) - pad
        raw_len = body_len * 3 // 4
        enc = base64.b64encode(digest(tag, raw_len)).decode("ascii").rstrip("=")
        return (enc + "A" * body_len)[:body_len] + ("=" * pad)

    fields["d"] = base64.b64encode(digest("d", 9)).decode("ascii")[:12]
    for fid in ("28", "29", "31", "32", "34"):
        fields[fid] = b64_same_len("nonce_" + fid, fields[fid])
    # 14 为长 TLV blob，仅等长整体替换，保持 base64 长度一致
    fields["14"] = b64_same_len("blob_14", fields["14"])
    # 1c 传感器数值中 e5a 段按身份派生（保持 3 位十六进制形态）
    import re
    fields["1c"] = re.sub(r"e5a", digest("sensor", 2).hex()[:3], fields["1c"])
    out = "config/pure-server-sgext-fields.json"
    io.open(out, "w", encoding="utf-8").write(json.dumps(src, ensure_ascii=False, indent=2) + "\n")
    return out


if __name__ == "__main__":
    main()

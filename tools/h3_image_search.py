#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端 H3 拍立淘识图搜索（复用跨重启持久化登录授权 + 在线 209B 长 wua）。

与已通过的 smssend/smslogin 走完全相同的 H3 通道与 70102 四头生成链路，
避免 HTTP/1.1 + h5 token 形态触发的 FAIL_SYS_USER_VALIDATE / jcapuzzle。

用法：
  python tools/h3_image_search.py /tmp/tb_img/iphone18-pro.png C_h3_plt_1
  H3_PLT_COHERENT=1 python tools/h3_image_search.py ...   # 旧 293B 同源态 A/B

默认走纯服务端在线 repTg/dt 注册 + 209B 原生 AVMP 长 wua（零真机状态文件）；
授权 Cookie 优先读 config/login-auth/cookies.txt（服务重启不丢失），
兼容回退 target/smslogin-cookies.txt。网关返回 SESSION_EXPIRED 时清空持久化缓存
并调用 /api/login/relogin 触发自动重登（优先 autoLoginToken，失败则重发短信验证码）。
"""
import base64
import io
import json
import os
import subprocess
import sys
import time
import urllib.parse

ROOT = os.getcwd()
CP = "target/classes;target/test-classes;" + io.open("target/cp.txt", encoding="utf-8").read().strip().replace(":", ";")
API = "mtop.relationrecommend.PailitaoRecommend.recommend"
OUTDIR = os.environ.get("H3_CLIENT_DIR", "target/h3-client-pure-sim")
EXE_NAME = "mtop_h3_client.exe" if os.name == "nt" else "mtop_h3_client"
EXE = os.path.join(ROOT, OUTDIR, EXE_NAME)
HOST = "guide-acs.m.taobao.com"


def h3enc(v):
    return urllib.parse.quote(str(v), safe="-._~")


def jpeg_base64(path, max_dim=1600, quality=70):
    from PIL import Image
    im = Image.open(path)
    w, h = im.size
    if w > max_dim or h > max_dim:
        scale = min(max_dim / w, max_dim / h)
        w, h = max(1, round(w * scale)), max(1, round(h * scale))
        im = im.resize((w, h), Image.BICUBIC)
    rgb = Image.new("RGB", (w, h), (255, 255, 255))
    rgb.paste(im if im.mode == "RGB" else im.convert("RGB"))
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=quality)
    return base64.b64encode(buf.getvalue()).decode("ascii"), w, h


def build_image_data(image_path, utdid, t_ms):
    strimg, w, h = jpeg_base64(image_path)
    maxn = os.environ.get("H3_PLT_MAXN", "60")
    inner = {
        "strimg": strimg,
        "utd_id": utdid,
        "region": "0,%d,0,%d" % (w, h),
        "full_region_size": "0,%d,0,%d" % (w, h),
        "pssource": "sy",
        "photofrom": "album",
        "psfrom": "",
        "m": "api4etao",
        "n": maxn,
        "maxn": maxn,
        "busiKey": "face,floatBar1,icons,poplayer,tjbIcon,atmosphere,resultPoplayer",
        "hdpoplayer": "true",
        "vm": "nw",
        "biz_type": "pai",
        "setSpApp": "picture",
        "closepict": "false",
        "page": "1",
        "from": "",
        "sversion": "10.69.0",
        "musPageVersion": "",
        "deviceLevel": "",
        "subSearchType": "imageText_v3",
        "newPhotoSearch": "true",
        "base91": "nw",
        "_sid_": "69148",
        "scene": "multiObject",
        "extraParams": (
            "use_multi_cat:1;use_pid_summary:1;cat_deleted:1;use_pid_tag:1;"
            "extend_count:3;agg:;auction_agg:tag,svid;"
            "photofrom:album;psfrom:;pssource:sy;region:0,%d,0,%d;"
            "backflow_id:;sellid:;shopid:;" % (w, h)
        ),
    }
    outer = {"params": json.dumps(inner, separators=(",", ":"), ensure_ascii=False), "appId": "21834"}
    return json.dumps(outer, separators=(",", ":"), ensure_ascii=False)


def main():
    image_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/tb_img/iphone18-pro.png"
    tag = sys.argv[2] if len(sys.argv) > 2 else "C_h3_plt_1"
    coherent = os.environ.get("H3_PLT_COHERENT") == "1"
    profile = os.environ.get("H3_PLT_PROFILE",
                             "config/long-wua-device.json" if coherent else "config/pure-server-device.json")
    # 默认纯服务端在线注册链路自产 209B 长 wua；仅 H3_PLT_COHERENT=1 时切旧状态文件 A/B。
    long_state = os.environ.get("PURE_LONG_WUA_STATE",
                                "config/long-wua-state.json" if coherent else "")
    # 关键：70102 第 5 参 extendParas 由 pageId/pageName 组成，必须与业务上下文一致。
    # 拍立淘是搜索页业务，沿用登录页 Welcome 会让网关 bx 判 419 + jcappuzzle；
    # 与真机统一搜索页一致：taobao://s.taobao.com/search + com.taobao.search.uniform.SearchActivity。
    # A/B（T_plt_searchpage vs spring_h3_*）：仅改这两项，PailitaoRecommend 从 419 变 200 SUCCESS。
    page_name = os.environ.get("H3_PLT_PAGE_NAME", "com.taobao.search.uniform.SearchActivity")
    page_url = os.environ.get("H3_PLT_PAGE_URL", "taobao://s.taobao.com/search")
    p = json.load(io.open(profile, encoding="utf-8"))
    st = json.load(io.open(long_state, encoding="utf-8")) if os.path.isfile(long_state) else {}
    # 发包前强制同源：x-mini-wua / x-gst / x-umt / state40 与画像 umt/profile 必须一致。
    bound = os.path.basename(st.get("_profile", "").replace("\\", "/"))
    if st and bound and bound != os.path.basename(profile) and st.get("xUmt") != p.get("umt"):
        raise SystemExit("长 wua 态绑定画像 %s 与当前 profile %s 不一致，拒绝跨设备拼接" % (bound, profile))
    if st and st.get("xUmt") != p.get("umt"):
        raise SystemExit("长 wua 态 xUmt 与 profile.umt 不同源，拒绝发包：%s vs %s" % (st.get("xUmt"), p.get("umt")))
    if st and st.get("state40"):
        emb = bytes.fromhex(st["state40"])[3:27]
        if emb != base64.b64decode(p["umt"]):
            raise SystemExit("state40 内嵌 umt 与 profile.umt 不同源，拒绝发包")
    if st and st.get("xT"):
        age = int(time.time()) - int(st["xT"])
        print("[H3-PLT] long-wua xT=%s age=%ds (如已陈旧需重新采集/派生同源态)" % (st["xT"], age), flush=True)

    cookie_source = os.environ.get("H3_PLT_COOKIE_FILE", "config/login-auth/cookies.txt")
    if not os.path.isfile(cookie_source):
        cookie_source = "target/smslogin-cookies.txt"
    ck = io.open(cookie_source, encoding="utf-8").read().strip() if os.path.isfile(cookie_source) else ""
    sid = uid = ""
    for part in ck.split("; "):
        if part.startswith("cookie2="): sid = part.split("=", 1)[1]
        if part.startswith("unb="): uid = part.split("=", 1)[1]
    if not ck or not sid or not uid:
        raise SystemExit("缺少完整登录 Cookie（cookie2 + unb），请先登录或注入 config/login-auth/cookies.txt")
    print("[H3-PLT] authCookie source=%s keys=%d" % (cookie_source, len(ck.split("; "))), flush=True)
    # 短时效风控 Cookie 不能长期缓存并随识图请求重发
    ck = "; ".join(part for part in ck.split("; ")
                   if part.split("=", 1)[0] not in ("x5secdata", "x5step", "bxuuid"))
    # 用户在官方验证页通过拼图后拿到的短时效 x5secdata 仅当次透传，绝不写入持久化缓存。
    challenge = os.environ.get("H3_PLT_CHALLENGE_COOKIE", "").strip()
    if challenge:
        ck = (ck + "; " + challenge) if ck else challenge

    # 纯服务端在线注册一次换取的 1620B SG_INNER_DATA_AVMP 资产（非真机运行态文件）：
    # 让 0x118ef0 拿到 128B M1g eeid，由原生 AVMP 自产 209B 长 wua + 60B 同源 x-gst。
    use_rootfs = os.environ.get("SG_ROOTFS", "true") != "false" and os.environ.get("SG_ROOTFS", "true") != "0"
    inner_asset = os.path.join(ROOT, "config/pure-server-sg-inner-data-avmp.bin")
    inner_target = os.path.join(ROOT, "target/rootfs/default/data/user/0/com.taobao.taobao/app_SGLib/SG_INNER_DATA_AVMP")
    if use_rootfs and os.path.isfile(inner_asset):
        os.makedirs(os.path.dirname(inner_target), exist_ok=True)
        if not os.path.isfile(inner_target) or os.path.getsize(inner_target) != 1620:
            import shutil
            shutil.copyfile(inner_asset, inner_target)

    t = int(time.time())
    data = build_image_data(image_path, p["utdid"], t * 1000)
    data_file = "target/h3-image-search-data.json"
    io.open(data_file, "w", encoding="utf-8").write(json.dumps({"data": data}, ensure_ascii=False))
    sign_out = "target/h3-image-search-sign.json"

    java_cmd = ["java", "-cp", CP,
                "-Dexport.profile=" + profile,
                "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                "-Dsg.rootfs=" + ("true" if use_rootfs else "false"),
                "-Dsg.rootfs.dir=target/rootfs/default",
                "-Dexport.data=" + data_file,
                "-Dexport.t=" + str(t),
                "-Dexport.out=" + sign_out,
                "-Dexport.api=" + API,
                "-Dexport.sid=" + sid,
                "-Dexport.uid=" + uid,
                "-Dexport.utdid=" + p["utdid"],
                "-Dexport.devid=" + p["deviceId"],
                "-Dexport.umt=" + p["umt"],
                "-Dexport.page-id=" + page_url,
                "-Dexport.page-name=" + page_name,
                "com.taobao.search.sign.PureServerSignExport"]
    if long_state:
        java_cmd.insert(3, "-Dexport.long-wua-state=" + long_state)
    r = subprocess.run(java_cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
    out = r.stdout.decode("utf-8", "replace")
    four = [l for l in out.splitlines() if "FOUR " in l]
    print("\n".join(four) or out[-800:], flush=True)
    if r.returncode != 0 or not four:
        return 2

    s = json.load(io.open(sign_out, encoding="utf-8"))
    mini_len = len(s.get("x-mini-wua", ""))
    print("[H3-PLT] four-heads miniLen=%d gstLen=%d signLen=%d" % (
        mini_len, len(s.get("x-gst", "")), len(s.get("x-sign", ""))), flush=True)
    if mini_len < 200:
        print("[H3-PLT] 拒绝发包：x-mini-wua 退化为短态，需检查 SG_INNER_DATA_AVMP 资产与 key20 keyswap",
              file=sys.stderr, flush=True)
        return 4
    ua = p["appUa"].replace("10.69.10", "10.69.0")
    regid = p.get("regid") or ("reg0" + base64.urlsafe_b64encode(
        __import__("hashlib").sha256((s["utdid"] + "|" + s["deviceId"]).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")[:28])
    orange_dq = os.environ.get("MTOP_ORANGE_DQ", (
        "appKey=21646297&appVersion=10.69.0"
        "&clientAppIndexVersionDp=1120261225011203094"
        "&clientAppIndexVersionSwitch=2026121414354080132"))
    heads = {
        "Accept-Encoding": os.environ.get("H3_PLT_ACCEPT_ENCODING", "identity"),
        "x-nw-fm": "ap=1",
        "x-gst": h3enc(s["x-gst"]),
        "x-user-unit": "unsh",
        "x-umt": h3enc(s["x-umt"]),
        "x-c-traceid": h3enc(s["x-c-traceid"]),
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "content-type": "application/x-www-form-urlencoded;charset=UTF-8",
        "cookie": ck,
        "x-system-lang": "zh-CN",
        "x-pv": "6.3",
        "cro-privacy-recommend-switch": "noUid",
        "x-ttid": h3enc(s["ttid"]),
        "x-falco-id": h3enc(s["x-c-traceid"]),
        "c-launch-info": "0,0,%d,%d,1" % (t * 1000, t * 1000 - 240000),
        "x-appkey": "21646297",
        "x-app-ver": "10.69.0",
        "x-tb-user-font-setting": "standard",
        "x-bx-version": "6.8.260901",
        "x-devid": h3enc(s["deviceId"]),
        "x-tb-user-interface-style": "light",
        "x-mini-wua": h3enc(s["x-mini-wua"]),
        "x-regid": h3enc(regid),
        "x-extdata": h3enc("openappkey=DEFAULT_AUTH"),
        "user-agent": urllib.parse.quote_plus(ua),
        "x-features": "27",
        "x-nq": "WIFI",
        "x-sgext": h3enc(s["x-sgext"]),
        "x-page-url": h3enc(page_url),
        "x-page-name": h3enc(page_name),
        "x-utdid": h3enc(s["utdid"]),
        "x-app-conf-v": "0",
        "f-refer": "mtop",
        "x-sign": h3enc(s["x-sign"]),
        "a-orange-dq": orange_dq,
        "x-nettype": "WIFI",
        "x-social-attr": "3",
        "x-t": str(t),
        "x-sid": h3enc(sid),
        "x-uid": h3enc(uid),
        "x-region-channel": "CN",
    }

    # 与已验签通过的 smssend/smslogin 保持完全一致：body 只有 data=<urlencoded>，
    # 其余公共参数由 H3 头表（x-sign/x-t/x-appkey/x-ttid/x-sid/x-uid）承载。
    body = "data=" + urllib.parse.quote(data, safe="")
    os.makedirs(OUTDIR, exist_ok=True)
    body_path = os.path.abspath(os.path.join(OUTDIR, "body.txt")).replace("\\", "/")
    io.open(body_path, "w", encoding="utf-8").write(body)
    dump = os.path.abspath("target/h3-verify-%s-body.json" % tag)
    conf = ["# pure-server H3 image search with logged-in cookie",
            "PATH /gw/" + API + "/1.0/",
            "HOST " + HOST,
            "BODY_FILE " + body_path]
    conf += ["%s: %s" % (k, v) for k, v in heads.items()]
    conf_path = os.path.join(OUTDIR, "mtop-request.conf")
    io.open(conf_path, "w", encoding="utf-8").write("\n".join(conf) + "\n")

    env = os.environ.copy()
    env["MTOP_NO_TP"] = "1"
    env["MTOP_RECV_BODY_DUMP"] = dump
    cmd = [EXE, "--conf", "mtop-request.conf"]
    pr = subprocess.run(cmd, cwd=os.path.join(OUTDIR),
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    out = pr.stdout.decode("utf-8", "replace")
    # 重建 BoringSSL / xquic 后旧 session_ticket 的 0-RTT 密码套件可能与新库不匹配，
    # 触发 CIPHER_MISMATCH_ON_EARLY_DATA（packet process err -636，连接被本地关闭）。
    # 仅在该特定错误时清除旧会话票据并完整重跑一次，避免污染正常 0-RTT 快速路径。
    if "CIPHER_MISMATCH_ON_EARLY_DATA" in out or "packet process err, ret: -636" in out:
        for stale in ("session_ticket", "token", "transport_params"):
            sp = os.path.join(OUTDIR, stale)
            if os.path.isfile(sp):
                try:
                    os.remove(sp)
                except OSError:
                    pass
        pr = subprocess.run(cmd, cwd=os.path.join(OUTDIR),
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        out = pr.stdout.decode("utf-8", "replace")
    io.open("target/h3-verify-%s.log" % tag, "w", encoding="utf-8").write(out)
    ret = sret = status = "?"
    punish = {}
    for ln in out.splitlines():
        if "x-retcode" in ln: ret = ln.split("=", 1)[-1].strip()
        if "x-aserver-sret" in ln: sret = ln.split("=", 1)[-1].strip()
        if ":status" in ln and "report" in ln: status = ln.split("=", 1)[-1].strip()
        for key in ("bxpunish", "bx-retry", "x5step", "location", "set-cookie"):
            marker = "[receive report] " + key + " = "
            if marker in ln:
                val = ln.split(marker, 1)[1].strip()
                if key == "set-cookie" and "x5secdata=" not in val:
                    continue
                if key == "location" and "punish" not in val:
                    continue
                punish[key] = val
    btxt = io.open(dump, encoding="utf-8", errors="replace").read() if os.path.exists(dump) else ""
    print("[H3-PLT][%s] headers=%d body=%d status=%s ret=%s sret=%s punish=%s" % (
        tag, len(heads), len(body), status, ret, sret, bool(punish)), flush=True)
    print("[H3-PLT] body=", btxt[:1200], flush=True)
    upper = (ret + " " + btxt[:400]).upper()
    if any(k in upper for k in ("SESSION_EXPIRED", "SESSION_INVALID", "LOGIN_EXPIRED")):
        relogin_hint = expire_and_relogin()
        print("[H3-PLT] 缓存授权过期，已失效并触发重登：%s" % relogin_hint, flush=True)
    json.dump({"tag": tag, "status": status, "ret": ret, "sret": sret,
               "t": t, "headerCount": len(heads), "punish": punish,
               "longWuaState": long_state, "profile": profile, "body": btxt},
              io.open("target/h3-verify-%s.json" % tag, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    return 0 if ret == "SUCCESS" else 1


def expire_and_relogin():
    """清空跨重启持久化授权缓存，并调用 Spring /api/login/relogin 触发自动重登。"""
    for f in ("config/login-auth/auth.json", "config/login-auth/cookies.txt",
              "target/smslogin-cookies.txt"):
        try:
            if os.path.isfile(f):
                os.remove(f)
        except OSError:
            pass
    try:
        import urllib.request
        req = urllib.request.Request(
            "http://127.0.0.1:9090/api/login/relogin",
            data=json.dumps({"reason": "H3 图搜网关报告授权过期"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=60) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
        data = d.get("data", {})
        if data.get("loggedIn"):
            return "autoLogin 静默恢复成功"
        if data.get("smsSent"):
            return "已重发短信验证码 smsSid=%s，请调用 /api/login/confirm 提交 code" % data.get("smsSid", "")
        return "重登失败：%s" % data.get("ret", "unknown")
    except Exception as e:
        return "9090 服务不可用(%s)，请调用 POST /api/login/relogin 或重新短信登录" % e


if __name__ == "__main__":
    sys.exit(main())

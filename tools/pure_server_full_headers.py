#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""严格纯服务端 44 头 H3 发包（不使用任何真机参数/ticket/token）。

全部输入：
  - config/pure-server-device.json : 纯服务端模拟设备身份（由 simulated-device.json 派生）
  - target/pure-server-sign-sim.json : 纯服务端 70102 同源四头 + data + t
  - 协议常量头表（本文件内定义，不读真机抓包）

H3 通道全新建连：不复制 session_ticket / transport_params / token，MTOP_NO_TP=1。
"""
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import urllib.parse
import urllib.request

ROOT = os.getcwd()
SIGN = sys.argv[1] if len(sys.argv) > 1 else "target/pure-server-sign-sim.json"
PROFILE = sys.argv[2] if len(sys.argv) > 2 else "config/pure-server-device.json"
TAG = sys.argv[3] if len(sys.argv) > 3 else "C_pureserver_sim"
OUTDIR = os.environ.get("H3_CLIENT_DIR", "target/h3-client-pure-sim")
HOST = "guide-acs.m.taobao.com"
EXE_NAME = "mtop_h3_client.exe" if os.name == "nt" else "mtop_h3_client"
EXE = os.path.join(ROOT, OUTDIR, EXE_NAME)


def h3enc(v):
    return urllib.parse.quote(str(v), safe="-._~")


def start_local_udp_relay(relay_host, relay_port, bind_ip=""):
    """把 XQUIC 的 UDP 包从 127.0.0.1 转发到外部 UDP 中继（如真机出口）。

    bind_ip 非空时把上游 socket 绑定到本机指定网卡 IP，强制从该网卡出包
    （例如双网卡/双 WiFi 时指定 WLAN IP，走新 WiFi 出口）。
    """
    upstream = (relay_host, relay_port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    local_port = sock.getsockname()[1]
    clients = {}
    lock = threading.Lock()
    stop = threading.Event()

    def pump():
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                data, src = sock.recvfrom(65536)
            except socket.timeout:
                continue
            with lock:
                if src not in clients:
                    fwd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    # 不能绑定 127.0.0.1，否则 Windows 无法发往外部中继地址
                    if bind_ip:
                        fwd.bind((bind_ip, 0))
                    clients[src] = fwd
                    threading.Thread(target=reply_loop, args=(fwd, src), daemon=True).start()
                clients[src].sendto(data, upstream)

    def reply_loop(fwd, src):
        fwd.settimeout(0.5)
        while not stop.is_set():
            try:
                data, _ = fwd.recvfrom(65536)
                sock.sendto(data, src)
            except socket.timeout:
                continue
            except OSError:
                return

    threading.Thread(target=pump, daemon=True).start()
    return sock, local_port, stop


def start_socks5_udp_relay(socks_host, socks_port, target_host, target_port):
    """RFC 1928 SOCKS5 UDP ASSOCIATE：把 XQUIC UDP 流量经 Clash 代理节点转出。"""
    ctrl = socket.create_connection((socks_host, socks_port), 5)
    ctrl.sendall(b"\x05\x01\x00")
    assert ctrl.recv(2) == b"\x05\x00", "socks5 auth failed"
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = ctrl.recv(4)
    assert rep[:2] == b"\x05\x00", "socks5 associate failed: " + rep.hex()
    atyp = rep[3]
    if atyp == 1:
        bnd_ip = socket.inet_ntoa(ctrl.recv(4))
    elif atyp == 3:
        n = ctrl.recv(1)[0]
        bnd_ip = ctrl.recv(n).decode("ascii")
    else:
        raise RuntimeError("unsupported socks5 bind atyp %d" % atyp)
    bnd_port = int.from_bytes(ctrl.recv(2), "big")
    if bnd_ip in ("0.0.0.0", "::"):
        bnd_ip = socks_host
    relay_addr = (bnd_ip, bnd_port)
    dst = socket.inet_aton(target_host) + int(target_port).to_bytes(2, "big")
    socks_hdr = b"\x00\x00\x00\x01" + dst

    # 用独立的上行/下行 socket 避免自收自发混淆
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.bind(("127.0.0.1", 0))
    local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    local.bind(("127.0.0.1", 0))
    local_port = local.getsockname()[1]
    client = {}
    stop = threading.Event()

    def pump():
        local.settimeout(0.5)
        while not stop.is_set():
            try:
                data, src = local.recvfrom(65536)
            except socket.timeout:
                continue
            client["src"] = src
            up.sendto(socks_hdr + data, relay_addr)

    def reply_loop():
        up.settimeout(0.5)
        while not stop.is_set():
            try:
                data, _ = up.recvfrom(65536)
            except socket.timeout:
                continue
            if len(data) < 10 or data[2] != 0:
                continue
            at = data[3]
            if at == 1:
                off = 10
            elif at == 3:
                off = 4 + 1 + data[4] + 2
            elif at == 4:
                off = 4 + 16 + 2
            else:
                continue
            if "src" in client:
                local.sendto(data[off:], client["src"])

    threading.Thread(target=pump, daemon=True).start()
    threading.Thread(target=reply_loop, daemon=True).start()
    print("[PURE] socks5 udp relay 127.0.0.1:%d -> %s:%d -> %s:%d" % (
        local_port, socks_host, socks_port, target_host, target_port), flush=True)
    return (local, up, ctrl), local_port, stop


def main():
    s = json.load(io.open(SIGN, encoding="utf-8"))
    p = json.load(io.open(PROFILE, encoding="utf-8"))
    t_sec = int(s["t"])
    t_ms = t_sec * 1000
    trace = s["x-c-traceid"]
    ua = p["appUa"].replace("10.69.10", "10.69.0")

    # 纯服务端协议常量头表（与 MTOP App 私有网关契约一致，无真机采样值）
    # 注意：静态头已是 H3 线上编码形态，不能再整体 h3enc；只对动态身份/签名头编码。
    regid = p.get("regid") or ("reg0" + __import__("base64").urlsafe_b64encode(
        __import__("hashlib").sha256((s["utdid"] + "|" + s["deviceId"]).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")[:28])
    # a-orange-dq 与真机抓包对齐可通过 MTOP_ORANGE_DQ 覆盖；默认保持已验签通过的配置版本
    orange_dq = os.environ.get("MTOP_ORANGE_DQ", (
        "appKey=21646297&appVersion=10.69.0"
        "&clientAppIndexVersionDp=1120261225011203094"
        "&clientAppIndexVersionSwitch=2026121414354080132"
    ))
    page_name = os.environ.get("MTOP_PAGE_NAME", "com.taobao.tao.welcome.Welcome")
    heads = {
        "Accept-Encoding": "zstd, gzip",
        "x-nw-fm": "ap=1",
        "x-gst": h3enc(s["x-gst"]),
        "x-user-unit": "unsh",
        "x-umt": h3enc(s["x-umt"]),
        "x-c-traceid": h3enc(trace),
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "content-type": "application/x-www-form-urlencoded;charset=UTF-8",
        "x-system-lang": "zh-CN",
        "x-pv": "6.3",
        "cro-privacy-recommend-switch": "noUid",
        "x-ttid": h3enc(s["ttid"]),
        "x-falco-id": h3enc(trace),
        "c-launch-info": "0,0,%d,%d,1" % (t_ms, t_ms - 240000),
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
        "x-page-url": h3enc("http://m.taobao.com/index.htm"),
        "x-utdid": h3enc(s["utdid"]),
        "x-app-conf-v": "0",
        "f-refer": "mtop",
        "x-sign": h3enc(s["x-sign"]),
        "a-orange-dq": orange_dq,
        "x-nettype": "WIFI",
        "x-social-attr": "3",
        "x-t": str(t_sec),
        "x-page-name": page_name,
        "x-region-channel": "CN",
    }
    # 只复用本脚本所在纯服务端工作目录自产的 QUIC 握手状态（session_ticket /
    # transport_params / token），绝不复制真机抓包里的 ticket；首次运行自动全新建连。

    body = "data=" + urllib.parse.quote(str(s["data"]), safe="")
    os.makedirs(OUTDIR, exist_ok=True)
    body_path = os.path.abspath(os.path.join(OUTDIR, "body.txt")).replace("\\", "/")
    io.open(body_path, "w", encoding="utf-8").write(body)
    conf = ["# strict pure-server headers, no real-device params",
            "PATH /gw/" + s["api"] + "/1.0/",
            "HOST " + HOST,
            "BODY_FILE " + body_path]
    for k, v in heads.items():
        conf.append("%s: %s" % (k, v))
    conf_path = os.path.join(OUTDIR, "mtop-request.conf")
    io.open(conf_path, "w", encoding="utf-8").write("\n".join(conf) + "\n")
    if not os.path.exists(EXE):
        shutil.copy(os.path.join(ROOT, "target/h3-client", EXE_NAME), EXE)
    print("[PURE] headers=%d body=%d t=%s utdid=%s devid=%s" % (
        len(heads), len(body), t_sec, s["utdid"], s["deviceId"][:10]), flush=True)

    http_proxy = os.environ.get("MTOP_HTTP_PROXY", "")
    if http_proxy:
        import ssl
        url = "https://" + HOST + "/gw/" + s["api"] + "/1.0/"
        # HTTP/1.1 要求未做 H3 percent-encoding 的原始头值
        raw_heads = dict(heads)
        for k in list(raw_heads.keys()):
            raw_heads[k] = urllib.parse.unquote_plus(raw_heads[k]) if k == "user-agent" else urllib.parse.unquote(raw_heads[k])
        req = urllib.request.Request(url, data=body.encode("utf-8"), headers=raw_heads, method="POST")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": "http://" + http_proxy}),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        resp = opener.open(req, timeout=60)
        out = "\n".join("[receive report] %s = %s" % (k.lower(), v)
                        for k, v in resp.headers.items())
        out += "\n[receive report] :status = %d\n" % resp.status
        btxt = resp.read().decode("utf-8", "replace")
        io.open("target/h3-verify-%s.log" % TAG, "w", encoding="utf-8").write(out + "\n")
        dump = os.path.abspath("target/h3-verify-%s-body.json" % TAG)
        io.open(dump, "w", encoding="utf-8").write(btxt)
        sid = btxt.split('"smsSid":"')[1].split('"')[0] if '"smsSid":"' in btxt else ""
        ret = sret = "?"
        for ln in out.splitlines():
            if "x-retcode" in ln: ret = ln.split("=", 1)[-1].strip()
            if "x-aserver-sret" in ln: sret = ln.split("=", 1)[-1].strip()
        status = str(resp.status)
        print("[PURE][%s] HTTP1.1 proxy=%s status=%s ret=%s sret=%s smsSid=%s" %
              (TAG, http_proxy, status, ret, sret, sid or "-"), flush=True)
        print("[PURE] body=", btxt[:600], flush=True)
        json.dump({"tag": TAG, "status": status, "ret": ret, "sret": sret, "smsSid": sid,
                   "t": t_sec, "utdid": s["utdid"], "deviceId": s["deviceId"],
                   "headerCount": len(heads), "body": btxt},
                  io.open("target/h3-verify-%s.json" % TAG, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
        return

    dump = os.path.abspath("target/h3-verify-%s-body.json" % TAG)
    env = os.environ.copy()
    env["MTOP_NO_TP"] = "1"
    env["MTOP_RECV_BODY_DUMP"] = dump
    exe_args = [EXE, "--conf", "mtop-request.conf"]
    socks5 = os.environ.get("MTOP_SOCKS5", "")
    relay = os.environ.get("MTOP_RELAY", "")
    bind_ip = os.environ.get("MTOP_BIND_IP", "")
    # 仅指定本机出网卡时，默认建立到网关的本地 UDP 转发（不经任何真机）
    if bind_ip and not socks5 and not relay:
        relay = "203.119.213.143:443"
    relay_socks = relay_stop = None
    if socks5:
        sh, sp = socks5.rsplit(":", 1)
        relay_socks, lport, relay_stop = start_socks5_udp_relay(sh, int(sp), "203.119.213.143", 443)
        exe_args += ["--ip", "127.0.0.1", "--port", str(lport)]
    elif relay:
        rh, rp = relay.rsplit(":", 1)
        relay_socks, lport, relay_stop = start_local_udp_relay(rh, int(rp), bind_ip)
        exe_args += ["--ip", "127.0.0.1", "--port", str(lport)]
        print("[PURE] udp relay 127.0.0.1:%d -> %s (bind=%s)" % (
            lport, relay, bind_ip or "auto"), flush=True)
    pr = subprocess.run(exe_args, cwd=os.path.join(ROOT, OUTDIR),
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
    if relay_stop is not None:
        relay_stop.set()
        if isinstance(relay_socks, tuple):
            for sk in relay_socks:
                try: sk.close()
                except OSError: pass
        else:
            relay_socks.close()
    out = pr.stdout.decode("utf-8", "replace")
    io.open("target/h3-verify-%s.log" % TAG, "w", encoding="utf-8").write(out)
    ret = sret = status = "?"
    for ln in out.splitlines():
        if "x-retcode" in ln: ret = ln.split("=", 1)[-1].strip()
        if "x-aserver-sret" in ln: sret = ln.split("=", 1)[-1].strip()
        if ":status" in ln and "report" in ln: status = ln.split("=", 1)[-1].strip()
    btxt = io.open(dump, encoding="utf-8", errors="replace").read() if os.path.exists(dump) else ""
    sid = btxt.split('"smsSid":"')[1].split('"')[0] if '"smsSid":"' in btxt else ""
    print("[PURE][%s] status=%s ret=%s sret=%s smsSid=%s" % (TAG, status, ret, sret, sid or "-"), flush=True)
    print("[PURE] body=", btxt[:600], flush=True)
    json.dump({"tag": TAG, "status": status, "ret": ret, "sret": sret, "smsSid": sid,
               "t": t_sec, "utdid": s["utdid"], "deviceId": s["deviceId"],
               "headerCount": len(heads), "body": btxt},
              io.open("target/h3-verify-%s.json" % TAG, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()

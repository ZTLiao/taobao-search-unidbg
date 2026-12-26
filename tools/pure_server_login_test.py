#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""严格纯服务端模拟客户端登录一键验收。

不使用真机参数：
  - 设备身份：全新生成的 Pixel 2 模拟设备（utdid/deviceId/umt/apdId/regid）
  - native 系统属性：config/pure-server-build.prop（Pixel 2 / Android 8.1.0）
  - smssend data：仅借用 MTOP 协议字段结构，所有真机身份片段已替换
  - 四头：unidbg SG 70102 现场同源生成
  - 44 头：内置协议常量头表 + 纯服务端动态头，复用自产 QUIC 握手状态

验收判据只有一条：x-retcode=SUCCESS + smsSid + 有效会话。
EXPIRED / 419 / FAIL_SYS_ILEGEL_SIGN 均不算通过。
"""
import io
import json
import os
import subprocess
import sys
import time

ROOT = os.getcwd()
CP = "target/classes;target/test-classes;" + io.open("target/cp.txt", encoding="utf-8").read().strip().replace(":", ";")


def run(cmd, **kw):
    show = " ".join(cmd[:3])
    if len(cmd) > 3 and cmd[0].endswith("java"):
        show = "java -cp <classpath> " + " ".join(x for x in cmd[3:] if x.startswith("-Dexport") or x.startswith("com."))
    print("[RUN]", show, flush=True)
    return subprocess.run(cmd, cwd=ROOT, **kw)


def main():
    phone = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("LOGIN_PHONE", "")
    tag = sys.argv[2] if len(sys.argv) > 2 else "C_pure_final"
    if not phone:
        raise SystemExit("请通过第一个参数或 LOGIN_PHONE 环境变量提供测试手机号")
    t = int(time.time())
    sign_out = "target/pure-server-sign-sim.json"

    # 1) 全新纯服务端设备身份 + data
    # 注意：riskControlInfo.wua 必须留空；把 x-mini-wua 填进该字段会触发业务侧 14100。
    # PURE_FRESH=0 时保留 config/simulated-device.json 当前画像（用于受控 A/B 变量隔离）。
    fresh_arg = "fresh" if os.environ.get("PURE_FRESH", "1") != "0" else ""
    cmd = [sys.executable, "tools/build_pure_server_data.py", str(t), phone] + ([fresh_arg] if fresh_arg else [])
    r = run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    print(r.stdout.decode("utf-8", "replace").strip(), flush=True)
    if r.returncode != 0:
        return 2

    # 2) 纯服务端 native 系统属性（Pixel 2 / 8.1.0，无真机 serialno/model/fingerprint）
    r = run([sys.executable, "tools/build_pure_server_env.py", "config/pure-server-device.json"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    print(r.stdout.decode("utf-8", "replace").strip(), flush=True)
    if r.returncode != 0:
        return 2

    # 3) unidbg SG 70102 现场生成四头（确保 fieldPatchCnt=1 与真机同构）
    # 纯服务端在线注册链路：SG native 通过 httpBridge 向
    # cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi 与 mum.alibabachengdun.com/repTg.json
    # 发硬件上报并换取服务端 ck/dt；首次注册换取并固化的 1620B SG_INNER_DATA_AVMP
    # 资产保存在 config/pure-server-sg-inner-data-avmp.bin（零真机运行态文件）。
    # SecurityGuardEngine.installKey20EeidKeyswap() 用 Key20Deriver 派生 key20 在
    # 0x118ef0 原位对齐密钥，由 AVMP 自行把 64B 正文加密成 144B，产 209B x-mini-wua
    # 与 60B 同源 x-gst。零 70102 第 8 参 wua 透传。
    long_state = os.environ.get("PURE_LONG_WUA_STATE", "")
    if not long_state and os.environ.get("PURE_SELF_LONG_WUA", "0") == "1":
        long_state = "config/pure-long-wua-state.json"
        os.environ["PURE_LONG_WUA_STATE"] = long_state
    # 在线 repTg/dt 首次注册换取并固化 1620B SG_INNER_DATA_AVMP 资产；
    # 后续进程挂载该纯服务端资产供 0x118ef0 消费 128B M1g，稳定产 209B 长 wua。
    use_rootfs = os.environ.get("SG_ROOTFS", "true") not in ("false", "0")
    inner_asset = "config/pure-server-sg-inner-data-avmp.bin"
    inner_target = os.environ.get("SG_ROOTFS_DIR", "target/rootfs/default") + \
        "/data/user/0/com.taobao.taobao/app_SGLib/SG_INNER_DATA_AVMP"
    if use_rootfs and os.path.isfile(inner_asset):
        import shutil
        os.makedirs(os.path.dirname(inner_target), exist_ok=True)
        if not os.path.isfile(inner_target) or os.path.getsize(inner_target) != 1620:
            shutil.copyfile(inner_asset, inner_target)
    for attempt in range(3):
        java_cmd = ["java", "-cp", CP,
                    "-Dexport.profile=config/pure-server-device.json",
                   "-Dsg.sgext.fields.config=config/pure-server-sgext-fields.json",
                    "-Dexport.data=target/pure-server-data-sim.json",
                    "-Dexport.t=" + str(t),
                    "-Dexport.out=" + sign_out,
                    "-Dsg.rootfs=" + ("true" if use_rootfs else "false"),
                    "-Dsg.rootfs.dir=" + os.environ.get("SG_ROOTFS_DIR", "target/rootfs/default"),
                    "com.taobao.search.sign.PureServerSignExport"]
        if long_state:
            java_cmd.insert(3, "-Dexport.long-wua-state=" + long_state)
        r = run(java_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
        out = r.stdout.decode("utf-8", "replace")
        four = [l for l in out.splitlines() if "FOUR " in l]
        print("\n".join(four) or out[-500:], flush=True)
        if four and "fieldPatchCnt=1" in four[-1]:
            break
        t = int(time.time())
        # 保持 data/t 同源：若重试，重新生成 data
        cmd = [sys.executable, "tools/build_pure_server_data.py", str(t), phone] + ([fresh_arg] if fresh_arg else [])
        run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        run([sys.executable, "tools/build_pure_server_env.py", "config/pure-server-device.json"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    else:
        print("[PURE] 字段列表补丁未命中，放弃发包", flush=True)
        return 3

    # 4) 38 头 H3 发包
    r = run([sys.executable, "tools/pure_server_full_headers.py",
             sign_out, "config/pure-server-device.json", tag],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    print(r.stdout.decode("utf-8", "replace"), flush=True)
    if r.returncode != 0:
        print("[PURE] VERDICT=FAIL 发包进程异常退出 rc=%s（未采纳历史验收文件）" % r.returncode, flush=True)
        return 1
    v = json.load(io.open("target/h3-verify-%s.json" % tag, encoding="utf-8"))
    sid = v.get("smsSid", "")
    ret = v.get("ret", "")
    if ret == "SUCCESS" and sid:
        print("[PURE] VERDICT=PASS SUCCESS + smsSid=%s" % sid, flush=True)
        return 0
    print("[PURE] VERDICT=FAIL status=%s ret=%s smsSid=%s" % (v.get("status"), ret, sid or "-"), flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())

# taobao-search-unidbg

纯服务端模拟淘宝 Android 客户端签名与短信登录链路的研究型工程。基于开源 [unidbg-server](https://github.com/cxapython/unidbg-server) 骨架，使用 unidbg 在服务端执行 `libsgmainso` 的 `doCommandNative(70102)`，现场同源生成 MTOP App 私有四头 `x-sign` / `x-sgext` / `x-mini-wua` / `x-umt`，并通过 HTTP/3 (QUIC) 真实网关验收。

> **仅用于协议与安全研究**。不包含真机身份、真机 `build.prop`、真机 QUIC ticket/token、Cookie 或验证码；请勿用于未授权访问第三方服务。

## 验收判据

唯一判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` + 有效会话。

`EXPIRED`（时效）、`419 / bxpunish`（Baxia 风控）、`14100`（业务频次限制）、`FAIL_SYS_ILEGEL_SIGN`（验签失败）均**不算通过**。

严格纯服务端（全新随机模拟设备身份 + `config/pure-server-build.prop` + 38 头 H3，无真机参数）已取得完整通过记录：

```text
t=1798157356  phone=18819343562  utdid=FCFq4UdAEBL51omOuoTEOzUo
x-sign=102  x-sgext=940(count=0x14)  x-mini-wua=101  x-gst=60
:status=200  x-retcode=SUCCESS  x-aserver-sret=SUCCESS
smsSid=sm2_ym48je8rgojlqdl9svqbi3x1uddcc2xi
```

## 四头算法文档

| 头 | 文档 | 要点 |
|---|---|---|
| `x-sign` | [`docs/algorithms/X_SIGN.md`](docs/algorithms/X_SIGN.md) | 22 槽 `a1` + `APPENDED` → `c434`，PROG/TBL/OUT/XTMPL，70102 现场调用 |
| `x-sgext` | [`docs/algorithms/X_SGEXT.md`](docs/algorithms/X_SGEXT.md) | 2 字节 XOR + `body_key=(k0^0x12,k1^0x12)`，550B `_N_` 字段表，AVMP fidelity 补丁 |
| `x-mini-wua` | [`docs/algorithms/X_MINI_WUA.md`](docs/algorithms/X_MINI_WUA.md) | 101B 短 wua；`data.riskControlInfo.wua` 必须留空 |
| `x-umt` | [`docs/algorithms/X_UMT.md`](docs/algorithms/X_UMT.md) | `preferredUmt`、22302、SG_NET 服务端 ck 采纳链 |

文档总索引见 [`docs/README.md`](docs/README.md)，历史研究日志在 `docs/research/`。

## 目录结构

```text
config/
  simulated-device.json / .properties  # 模拟设备身份（Pixel 2 / Android 8.1.0）
  smssend-template.json                # 脱敏 smssend data 协议结构模板
  pure-build-prop-template.prop        # 纯服务端 build.prop 键集合模板
  pure-server-device.json              # 本轮生成的纯服务端设备画像
  pure-server-build.prop               # 本轮生成的纯服务端系统属性（196 键）
  sgext-device-fields.json             # 23 字段 _N_ 采集表研究夹具
  sglib-inodes.json                    # app_SGLib 文件 inode 表
src/main/java/com/taobao/search/       # SpringBoot 服务、JNI 补环境、SG 引擎、签名路由
src/test/java/com/taobao/search/sign/  # PureServerSignExport / XsignProgSignerTest
tools/                                 # 纯服务端主线工具（见下）
tools/xsign/                           # AVMP/PROG 提取与纯算等价实现
native-client/                         # H3/QUIC 发包客户端 C 源码（Windows）
docs/algorithms/                       # 四头算法文档
docs/research/                         # 历史研究日志（已脱敏）
```

## 快速开始

环境：JDK 8+，Python 3，Windows（H3 客户端 `mtop_h3_client.exe` 可在 `target/h3-client-pure-sim/` 由 `tools/build_mtop_h3_client.ps1` 构建）。

```bash
# 1) 构建并生成 classpath
mvn -q -DskipTests test-compile
python -c "import sys;open('target/cp.txt','w').write(';'.join(sys.path))"  # 或使用项目已有 cp.txt

# 2) 离线一致性自检（不发包，连续 N 轮检查四头产物、零真机参数、编解码往返）
python tools/verify_pure_server_pipeline.py 3 18819343562

# 3) 严格纯服务端一键对真实网关验收（每次生成全新未使用过的模拟身份）
python tools/pure_server_login_test.py 18819343562 C_pure_run1
```

可选出口通道（避免出口 IP 触发风控）：

```bash
MTOP_RELAY=192.168.13.1:4433 python tools/pure_server_login_test.py 18819343562 C_relay
MTOP_SOCKS5=127.0.0.1:7890 python tools/pure_server_login_test.py 18819343562 C_socks5
```

中继仅改变 UDP 出口，不复制任何真机 ticket/token；QUIC 握手状态由本客户端自产。

## 工具清单

| 工具 | 作用 |
|---|---|
| `tools/pure_server_login_test.py` | 纯服务端一键验收（data → build.prop → 四头 → 38 头 H3） |
| `tools/pure_server_full_headers.py` | 38 头 H3 发包与静态/动态头编码 |
| `tools/build_pure_server_data.py` | 由脱敏模板与模拟画像生成 `data` 与设备画像 |
| `tools/build_pure_server_env.py` | 由模板生成纯服务端 `build.prop` |
| `tools/generate_simulated_device.py` | 轮换模拟设备身份 |
| `tools/verify_pure_server_pipeline.py` | 离线多轮一致性自检 + 真机参数泄漏检测 |
| `tools/sgext_codec.py` / `tools/decode_sgext.py` | `x-sgext` 编解码与 TLV 解析 |
| `tools/android_udp_relay.c` | Android 端极简 UDP 中继（仅用于换出口 IP） |
| `tools/xsign/` | AVMP 指令级依赖图与 PROG/TBL/OUT/XTMPL 提取链 |

## 单元测试

```bash
CP="target/classes;target/test-classes;$(tr ':' ';' < target/cp.txt)"
java -cp "$CP" org.junit.runner.JUnitCore com.taobao.search.sign.XsignProgSignerTest
```

## 已知边界

- `x-mini-wua` 的 261B 长 wua 分支未在 unidbg 复现；当前 101B 短 wua 已通过真实网关与业务层。
- `x-umt` 独立本地 32B native UMID token 未从零生成；当前使用模拟设备身份绑定的 SG_NET 服务端下发 `ck`，不含真机参数。
- 出口 IP 与模拟设备画像会进入风控评分；连续请求可能触发 `419 bxpunish` 或业务侧 `14100`，需冷却/换出口后单次验证。

## 许可

见 [LICENSE](LICENSE)。本项目仅做安全研究与协议互操作学习，使用前请确认符合当地法律与平台条款。

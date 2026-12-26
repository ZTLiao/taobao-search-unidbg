# taobao-search-unidbg

纯服务端模拟淘宝 Android 客户端签名、短信登录与拍立淘识图搜索的研究型工程。基于开源 [unidbg-server](https://github.com/cxapython/unidbg-server) 骨架，使用 unidbg 在服务端执行 `libsgmainso` 的 `doCommandNative(70102)`，**纯服务端自产 209 字符长 `x-mini-wua` 与同源四头**，并通过 H3/QUIC 真实网关完成短信登录、过期重登与识图搜索全闭环。

> **适用范围**：协议与安全研究、互操作性验证。不包含真机身份、真机运行态文件、真机 QUIC ticket/token、Cookie 或验证码；手机号、短信 sid 与凭据均已脱敏或由调用方注入。

## 1. 验收判据

唯一判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + 真实 `smsSid` / 真实商品条目 + 有效会话。

`EXPIRED`（时效）、`419 / bxpunish`（Baxia 风控）、`14100`（业务频次限制）、`FAIL_SYS_ILEGEL_SIGN`（验签失败）、`PRELOGIN_REJECTED`（HTTP/1.1 形态被拒）均**不算通过**。

2026-12-26 最终闭环实测（纯服务端零真机运行态文件，登录授权跨服务重启持久化）：

```text
[EX] FOUR signLen=102 sgextLen=940 sgextCount=0x14 miniLen=209 gstLen=60
     fidelity={installed=true, premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1}
POST /api/login/send-code  → success=true, ret=SUCCESS, signBackend=h3-pure-server, wuaLen=209, smsSid=sm2_...
POST /api/image_search/path → success=true, gatewayRet=SUCCESS, items=59（真实商品标题 / itemId / 价格）
mvn -o -B test              → Tests run: 79, Failures: 0, Errors: 0, BUILD SUCCESS
```

## 2. 核心能力

| 能力 | 实现 | 文档 |
|---|---|---|
| 四头统一规格与现场同源生成 | `SignContext` + `SecurityGuardEngine` + `Key20Deriver` + `TaobaoJni` | [`FOUR_HEADERS_SPEC.md`](docs/algorithms/FOUR_HEADERS_SPEC.md) |
| 纯服务端 209B 长 `x-mini-wua` | 在线 `repTg/dt` 注册 → 1620B `SG_INNER_DATA_AVMP` → key20 硬件派生 → `0x118ef0` keyswap → 原生 AVMP | [`X_MINI_WUA.md`](docs/algorithms/X_MINI_WUA.md) §0、§5.16–§5.24 |
| 短信登录 / 过期重登 | `LoginService` + `H3LoginReloginClient`；`autoLoginToken` 静默恢复失败则重发短信验证码 | [`X_MINI_WUA.md`](docs/algorithms/X_MINI_WUA.md) §5.25、§5.27 |
| 跨重启持久化登录授权 | `config/login-auth/cookies.txt` + `auth.json`（k8s 挂 PVC `/app/config/login-auth`） | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| 拍立淘识图搜索 | `H3ImageSearchClient` + `tools/h3_image_search.py` + 修复后的 4MB H3 客户端 | [`X_MINI_WUA.md`](docs/algorithms/X_MINI_WUA.md) §5.26 |
| Docker / Kubernetes 部署 | Linux 原生 H3 客户端多阶段构建 + ConfigMap `JAVA_OPTS`/`APP_ARGS` + PVC | [`deploy/README.md`](deploy/README.md) |
| 学术级研究报告 | 方法、形式化推导、A/B 实验、结果与局限 | [`RESEARCH_REPORT.md`](docs/RESEARCH_REPORT.md) |

## 3. 四头算法文档

| 头 | 文档 | 要点 |
|---|---|---|
| `x-sign` | [`docs/algorithms/X_SIGN.md`](docs/algorithms/X_SIGN.md) | 22 槽 `a1` + `APPENDED` → `c434`，PROG/TBL/OUT/XTMPL，70102 现场调用与 `setPreferredUmt` |
| `x-sgext` | [`docs/algorithms/X_SGEXT.md`](docs/algorithms/X_SGEXT.md) | 2 字节 XOR + `body_key=(k0^0x12,k1^0x12)`，550B `_N_` 字段表，三类 fidelity 补丁 |
| `x-mini-wua` | [`docs/algorithms/X_MINI_WUA.md`](docs/algorithms/X_MINI_WUA.md) | 101→209B 长短协议、112B M1g、`key20` 硬件派生、原生 AVMP 消费链 |
| `x-gst` | [`docs/algorithms/FOUR_HEADERS_SPEC.md`](docs/algorithms/FOUR_HEADERS_SPEC.md) §4.4 | 70102 同源 44B raw / 60 字符票据 |
| `x-umt` | [`docs/algorithms/X_UMT.md`](docs/algorithms/X_UMT.md) | `preferredUmt`、22302、SG_NET 服务端 `ck` 采纳链 |

文档总索引见 [`docs/README.md`](docs/README.md)；从零到验收的完整排查复盘见 [`docs/algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md`](docs/algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md)。

## 4. 目录结构

```text
config/
  pure-server-device.json / pure-server-build.prop       # 纯服务端设备画像与系统属性
  pure-server-sgext-fields.json                          # 550B / 23 字段 _N_ 表
  pure-server-sg-inner-data-avmp.bin                     # 在线注册换取的 1620B 设备态加速资产
  login-auth/cookies.txt + auth.json                     # 跨重启持久化登录授权（.gitignore）
native-client/                                           # H3/QUIC 发包客户端 C 源码（Win + Linux CMake）
src/main/java/com/taobao/search/
  sign/                                                  # SignContext / SecurityGuardEngine / Key20Deriver
  jni/                                                   # TaobaoJni 补环境与在线 SG_NET 注册
  service/                                               # LoginService / LoginSession / H3*Client / ImageSearchService
  controller/                                            # /api/login/*、/api/search、/api/image_search*
  resources/static/                                      # login.html / image-search.html
tools/                                                   # 纯服务端发包、A/B 探针、编解码与自检脚本
deploy/                                                  # Dockerfile + k8s 清单（见 deploy/README.md）
docs/
  README.md                                              # 文档总索引
  ARCHITECTURE.md                                        # 系统架构与 API 参考
  RESEARCH_REPORT.md                                     # 学术级研究报告
  algorithms/                                            # 四头规格、各头专项与复盘
  research/                                              # 阶段性研究日志（已脱敏，按主题分类）
```

## 5. 快速开始

### 5.1 本地启动（Windows 开发环境）

需要 JDK 17、Python 3 + Pillow；H3 客户端 `mtop_h3_client.exe` 位于 `target/h3-client-pure-sim/`，由 `tools/build_mtop_h3_client.ps1` 构建。完整启动命令见 [`deploy/README.md`](deploy/README.md)「一、本地手动测试」。

启动后访问网页登录与搜图：**http://127.0.0.1:9090/login.html**

### 5.2 纯服务端脚本验收

```bash
# 1) 构建并生成 classpath
mvn -q -DskipTests test-compile
python -c "import sys;open('target/cp.txt','w').write(';'.join(sys.path))"

# 2) 离线一致性自检（不发包，检查四头产物、零真机参数、编解码往返）
python tools/verify_pure_server_pipeline.py 3 <手机号>

# 3) 纯服务端 SMS 发码对真实网关验收（手机号由第一个参数或 LOGIN_PHONE 环境变量注入）
python tools/pure_server_login_test.py <手机号> C_pure_run1

# 4) H3 拍立淘识图（复用持久化登录授权）
python tools/h3_image_search.py "C:/tmp/tb_img/iphone18-pro.png" C_plt_final_1
```

### 5.3 单元测试与部署

```bash
mvn -o -B test
docker build -f deploy/Dockerfile -t taobao-search-unidbg:1.0.0 .
kubectl kustomize deploy/k8s
```

## 6. 工具清单

| 工具 | 作用 |
|---|---|
| `tools/pure_server_login_test.py` | 纯服务端 H3 发码一键验收（data → build.prop → 70102 四头 → H3） |
| `tools/pure_server_smslogin_confirm.py` | 提交短信验证码完成 `smslogin` 并提取 Cookie |
| `tools/pure_server_full_headers.py` | H3 公共头编码与发包 |
| `tools/h3_image_search.py` | H3 拍立淘识图（209B 长 wua + 持久化授权 + 0-RTT 票据自愈） |
| `tools/h3_ab_probe.py` | 单变量页面上下文 / Cookie / 头 A/B 探针 |
| `tools/seed_login_auth_cache.py` | 将登录成功响应落盘为持久化授权缓存 |
| `tools/build_pure_server_data.py` / `build_pure_server_env.py` / `generate_simulated_device.py` | 数据与设备身份生成 |
| `tools/verify_pure_server_pipeline.py` | 离线多轮一致性自检 + 真机参数泄漏检测 |
| `tools/sgext_codec.py` / `decode_sgext.py` | `x-sgext` 编解码与 TLV 解析 |
| `tools/xsign/` | AVMP 指令级依赖图与 PROG/TBL/OUT/XTMPL 提取链 |

## 7. 已知边界

- `x-umt` 独立本地 32B native UMID token 未从零生成；生产正式依赖 SG_NET 服务端在线签发的 `ck`（与模拟设备身份绑定，不含真机参数）。
- 80B M1g payload 的设备绑定由服务端在线注册资产提供；完全自产伪 payload 虽可原生产 209B，但网关判 `419`。
- 出口 IP、模拟设备画像与业务频控仍会影响网关结果；连续发码可能触发业务侧 `14100`，需冷却后单次验证。
- 官方验证码 / 拼图挑战不绕过、不落盘；仅支持 `challengeCookie` 当次透传短时效 `x5secdata`。
- 持久化授权缓存仅保存在本地 `config/login-auth/` 或 k8s PVC，未纳入版本控制。

## 8. 许可

见 [LICENSE](LICENSE)。本项目仅做安全研究与协议互操作学习，使用前请确认符合当地法律与平台条款。

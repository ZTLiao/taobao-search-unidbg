# taobao-search-unidbg

以开源 **[unidbg-server](https://github.com/cxapython/unidbg-server)**（SpringBoot 运行 unidbg 的经典骨架）为基础开发的独立工程，用于：

1. 直接接口搜索（文本关键词）
2. 传图识别（拍立淘 / 以图搜图）与 App 图片业务链调用
3. 返回结构化响应结果
4. 模拟人类操作请求（UA / 设备指纹 / 请求头 / 时序抖动，会话级稳定 utdid）
5. **自动获取有效签名 token**：标准 H5 握手闭环（`_m_h5_tk` → `MD5(token&t&appKey&data)` → 带 Cookie 重发）
6. 可插拔签名后端：`h5`（默认，自动握手）/ `rpc`（自建真机签名服务）/ `unidbg`（补环境）/ `umid` / `mock`（离线）
7. **纯客户端短信登录**：预登录 → 发码 → 验证码提交 → 自动登录 / Cookie BYO 注入，网页登录页见 `static/login.html`
8. UMID / AMDC 设备态模拟与诊断端点

**识图现状（两条链分开）**：
- **淘宝原生拍立淘**：请求已按 `tb.pft.c → ImageSearchMtopUtil.s/j/h` 重写；有桥接时登录和图片搜索走真机原生 Mtop 栈，登录后图搜返回真实商品（两类图片各 2 页、20 条/页、ID 交集 0）。见 [原生拍立淘迁移](docs/IMAGE_SEARCH_NATIVE.md)。
- **真机桥接是可选的**：`login.transport` / `image.transport` 默认 `auto`，bridge 在线用原生栈，离线自动回落到纯服务端 unidbg。图搜可完全脱离桥接（签名已过真实网关），登录可用浏览器 Cookie 注入；纯服务端短信/扫码仍差 SG 采集完整度（x-sgext/miniWua 显著短于真机）。
- **模拟设备统一配置**：设备身份集中在 `config/simulated-device.json` / `.properties`，默认对齐 Google Pixel 2（walleye / Android 8.1.0 / OPM1.171019.011）；`python tools/generate_simulated_device.py --force` 可轮换。见 [模拟设备配置](docs/DEVICE_PROFILE.md)。
- **本地图库兜底**：`.\tools\start_visual_search.ps1` 可独立运行，返回 181 张淘宝快照图的近似候选，不依赖登录，但不是全站实时结果。见 [本地识图使用说明](docs/LOCAL_VISUAL_SEARCH.md)。

## 文档索引

全部 20 篇文档的分类、状态术语与写作约定见 [`docs/README.md`](docs/README.md)。

| 文档 | 主题 | 性质 |
|---|---|---|
| [`docs/IMAGE_SEARCH_NATIVE.md`](docs/IMAGE_SEARCH_NATIVE.md) | **淘宝原生拍立淘请求契约、服务端实现、分页与在线验收** | 实现 + 在线探测 |
| [`docs/LOCAL_VISUAL_SEARCH.md`](docs/LOCAL_VISUAL_SEARCH.md) | **可运行的本地淘宝快照图库识图、来源校验、启动方式与验收记录** | 实现 + 端到端实测 |
| [`docs/CHAIN_ANALYSIS.md`](docs/CHAIN_ANALYSIS.md) | 首页搜索 / 拍立淘 smali 链路逆向 | 静态分析 |
| [`docs/TOKEN_HANDSHAKE.md`](docs/TOKEN_HANDSHAKE.md) | **有效签名 token 获取、两套签名体系、排错** | 核心结论 |
| [`docs/HOOK_GUIDE.md`](docs/HOOK_GUIDE.md) | unidbg 补环境完整研究日志（§28 为当前结论） | 研究日志 |
| [`docs/UNIDBG_REAL_DEVICE_GAP.md`](docs/UNIDBG_REAL_DEVICE_GAP.md) | **为什么 unidbg 不等于真机、哪些环境可补、如何按证据摸索** | 历史实测 + 操作方法 |
| [`docs/UNIDBG_REAL_DEVICE_HARDENING.md`](docs/UNIDBG_REAL_DEVICE_HARDENING.md) | **可定制 unidbg fork、环境审计与同源属性基线** | 实现记录（2026-12-05） |
| [`docs/LOGIN_CALL_CHAIN.md`](docs/LOGIN_CALL_CHAIN.md) | 短信登录调用链定位与服务端复刻状态 | 静态 + 动态 |
| [`docs/LOGIN_SERVER_PORT.md`](docs/LOGIN_SERVER_PORT.md) | **App 登录迁移服务端的分层方案、代码修正与真机原生栈验收** | 执行记录 |
| [`docs/LOGIN_OBSERVATION.md`](docs/LOGIN_OBSERVATION.md) | 本人真机登录只读观察记录 | 观察记录 |
| [`docs/DEVICE_PROFILE.md`](docs/DEVICE_PROFILE.md) | **模拟设备身份统一配置、生成与优先级** | 实现 + 配置说明 |
| [`docs/XSGEXT_ANALYSIS.md`](docs/XSGEXT_ANALYSIS.md) | **x-sgext 二进制格式、来源分析与追踪计划（2026-12-04）** | 二进制分析 + 追踪方案 |
| [`tools/decode_sgext.py`](tools/decode_sgext.py) | **x-sgext 离线解析工具** | 诊断脚本 |
| [`tools/sync_sg_state.py`](tools/sync_sg_state.py) | **把真机 `app_SGLib` 状态同步到 unidbg rootfs** | 诊断脚本 |
| [`docs/IMAGE_BUSINESS_PROBE.md`](docs/IMAGE_BUSINESS_PROBE.md) | App 图片业务链验证（尚未完成真实商品验收） | 实测记录 |
| [`docs/IMAGE_SEARCH_ROUTES.md`](docs/IMAGE_SEARCH_ROUTES.md) | PC 网页搜图实测、第三方接口与相似款路线取舍（2026-12-03） | 调研 + 实测 |
| [`docs/IMAGE_SEARCH_WEB_RESEARCH.md`](docs/IMAGE_SEARCH_WEB_RESEARCH.md) | 国内外 25 份公开资料、官方淘宝联盟版、GitHub 源码与第三方搜图核验（2026-12-03） | 文档/源码核验 + 网页实测 |
| [`docs/TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md`](docs/TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md) | 原生实时搜图方案判断与落地路径（验收未完成） | 方案决策 |
| [`docs/OVERSEAS_EMAIL_LOGIN.md`](docs/OVERSEAS_EMAIL_LOGIN.md) | 海外版 / 邮箱登录实测（2026-12-02） | 实测记录 |
| [`docs/OVERSEAS_SMS_LOGIN.md`](docs/OVERSEAS_SMS_LOGIN.md) | 海外手机号发码实测（地区未开放） | 实测记录 |
| [`docs/MAINLAND_SMS_LOGIN.md`](docs/MAINLAND_SMS_LOGIN.md) | 中国大陆号码发码与滑块验证实测 | 实测记录 |
| [`docs/TAOBAO_NUMBER_PROVIDERS.md`](docs/TAOBAO_NUMBER_PROVIDERS.md) | 测试号码供应商核验（无免费独占号码） | 调研 |

> 登录状态按各文档的观察时间区分：`LOGIN_OBSERVATION.md` 已记录后续 App 本地会话有效和登录成功回调；真机原生栈扫码登录后的图搜已返回真实商品（两类图片各 2 页、ID 交集 0）。本地图库视觉检索已独立实现并实测，范围见 `LOCAL_VISUAL_SEARCH.md`。

---

## 一、这是什么 / 不是什么

- ❌ 不是「用 unidbg 整体模拟设备跑完图片搜索流程」。图片搜索是 Java 业务层 + 网络层的完整链路，unidbg 只能模拟其中的 native 函数。
- 网关 `RGV587_ERROR`（滑块/设备/账号校验）分类为 `RISK_CONTROL`。
- ✅ unidbg / rpc 的定位：**提供 app 私有 `x-sign` 签名来源**（由你自持的真机或签名服务产生）。
- ✅ H5 网关的**有效 token 由协议握手自动获取**，不是从 APK 里静态抠出来的常量——这是本版本打通链路的关键。
- ✅ 工程把「签名」与「请求编排」解耦：SpringBoot 负责参数组装 / 会话 / HTTP / 解析，签名后端可插拔。

> 两套签名别混用：H5 网关用 `sign = MD5(token&t&appKey&data)`；app 网关 `acs.m.taobao.com/gw/` 用 native `x-sign`。详见 TOKEN_HANDSHAKE.md。

## 二、目录结构

```
taobao-search-unidbg/
├── pom.xml                         # 基于 unidbg-server 改造（unidbg 0.9.8, fastjson, 阿里云仓库）
├── tools/
│   ├── maven/                      # 内置 Maven 3.9.9（免安装）
│   ├── settings.xml                # 阿里云镜像
│   ├── mock_gateway.py             # 本地 MTOP 网关：完整模拟 H5 token 握手 + sign 校验
│   ├── mock_sign_rpc.py            # 模拟 unidbg-server 签名服务（验证 rpc 后端）
│   └── e2e_test.sh                 # 一键端到端验证（网关+签名服务+服务+断言）
├── src/main/java/com/taobao/search/
│   ├── TaobaoSearchApplication.java
│   ├── config/
│   │   ├── TaobaoConstants.java    # 从 smali 逆向的 API/常量 + H5 token 常量
│   │   └── TaobaoSignConfiguration.java  # emulator+VM+加载 SO（对应 DouyinConfiguration）
│   ├── vm/TaobaoVM.java            # 对应 DouyinVM
│   ├── jni/TaobaoJni.java          # SecurityGuard 补环境 JNI（对应 DouyinJniNext）
│   ├── sign/
│   │   ├── MtopSigner.java         # 签名接口（含带 token 的重载）
│   │   ├── MtopTokenManager.java   # ★ Cookie 会话 / _m_h5_tk 解析 / BYO 注入
│   │   ├── H5MtopSigner.java       # ★ 标准 H5 MD5 签名
│   │   ├── RpcMtopSigner.java      # ★ 转发到自建 unidbg-server / 真机签名服务
│   │   ├── UnidbgMtopSigner.java   # 真实 unidbg 签名（对应 DouyinSignService）
│   │   ├── MockMtopSigner.java     # 离线 mock
│   │   └── SignerRouter.java       # h5/rpc/unidbg/mock 路由 + 降级
│   ├── service/
│   │   ├── MtopHttpClient.java     # ★ 请求构造 + token 握手重试闭环 + 响应诊断
│   │   ├── HumanBehaviorSimulator.java
│   │   ├── TextSearchService.java
│   │   ├── ImageSearchService.java
│   │   ├── ImageBusinessClient.java  # App 图片业务链（callback 语义）
│   │   ├── LoginService.java / LoginSession.java
│   │   └── AmdcDispatchClient.java
│   ├── login/                      # LoginPhone / ClientLoginRequest / RealDeviceProfile
│   ├── sign/                       # H5 / Rpc / Unidbg / Umid / Mock 签名器 + Router
│   ├── controller/                 # /api/search, /api/login, /api/token, /api/umid, /api/amdc
│   └── model/                      # DTO（含 token/cookie 注入字段、诊断字段）
├── src/main/resources/
│   ├── application.properties
│   ├── static/login.html           # 纯客户端短信登录页
│   └── native/
│       ├── com.taobao.taobao.apk    # 官方 APK（91M，unidbg 签名）
│       └── arm64-v8a/               # SG so + IDA i64（补充分析用）
├── tools/                          # frida hook、IDA 分析、真机观察、号码/图片探针
└── docs/                           # 见「文档索引」
```

> `target/` 为 Maven 构建输出 + 研究证据目录（已 gitignore）。构建产物可随时重新生成；
> 其中 `target/overseas-login/`、`target/real-device/`、`target/login-observation/` 等为文档引用的实测证据，清理时需保留。

## 三、构建与运行

环境：JDK 8+（`pom.xml` 设 `java.version=1.8`，JDK 8 / 17 均已验证）+ 内置 Maven 3.9.9，无需系统安装 Maven。
将 `JAVA_HOME` 指向本机 JDK 根目录即可（Windows 用 `set JAVA_HOME=...`，macOS/Linux 用 `export`）。

```bash
cd taobao-search-unidbg
# macOS/Linux:
export JAVA_HOME=/path/to/your/jdk
export PATH=$JAVA_HOME/bin:$PATH
# Windows (PowerShell): $env:JAVA_HOME = "C:\path\to\jdk"; $env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

tools/maven/bin/mvn -s tools/settings.xml -DskipTests package     # Windows: tools\maven\bin\mvn.cmd ...
java -jar target/taobao-search-unidbg-1.0.0.jar
```

默认 `search.sign-backend=h5`，启动后首次请求会自动完成 token 握手。

```bash
curl http://127.0.0.1:9090/api/health     # 概览 + token 会话状态
curl -X POST http://127.0.0.1:9090/api/token/handshake   # 主动握手，看轨迹
```

## 四、API 用法

### 1. 文本搜索
```bash
curl -X POST http://127.0.0.1:9090/api/search \
  -H 'Content-Type: application/json' \
  -d '{"q":"连衣裙","page":1,"pageSize":20,"human":true}'
```

### 2. 搜索联想词
```bash
curl 'http://127.0.0.1:9090/api/suggest?q=%E8%BF%9E%E8%A1%A3%E8%A3%99'
```

### 3. 图片搜索（公网 URL / base64 / 本地路径）
```bash
curl -X POST http://127.0.0.1:9090/api/image_search \
  -H 'Content-Type: application/json' -d '{"imageUrl":"https://.../a.jpg"}'

curl -X POST http://127.0.0.1:9090/api/image_search/path \
  -H 'Content-Type: application/json' -d '{"imagePath":"/path/to/shirt.jpg"}'
```

### 4. 注入自持凭据 / 管理 token
```bash
# 请求体内单次注入
curl -X POST http://127.0.0.1:9090/api/search -H 'Content-Type: application/json' \
  -d '{"q":"连衣裙","token":"<你的token>","cookie":"_m_h5_tk=...; ..."}'

curl http://127.0.0.1:9090/api/token                       # 查看状态
curl -X POST http://127.0.0.1:9090/api/token \
  -H 'Content-Type: application/json' -d '{"token":"...","cookie":"..."}'   # 注入
curl -X POST http://127.0.0.1:9090/api/token \
  -H 'Content-Type: application/json' -d '{"refresh":true}'                 # 作废+轮换设备
```

`signBackend` 可用 `"h5"` / `"rpc"` / `"unidbg"` / `"umid"` / `"mock"` 单次覆盖全局配置。

### 5. 纯客户端短信登录（app 网关 + app 私有签名）
浏览器打开 `http://127.0.0.1:9090/login.html`，或直接调用：

```bash
curl http://127.0.0.1:9090/api/login/status
curl -X POST http://127.0.0.1:9090/api/login/prelogin \
  -H 'Content-Type: application/json' -d '{"phone":"138...","phoneCode":"86","countryCode":"CN"}'
curl -X POST http://127.0.0.1:9090/api/login/send-code \
  -H 'Content-Type: application/json' -d '{"phone":"138...","phoneCode":"86","countryCode":"CN"}'
curl -X POST http://127.0.0.1:9090/api/login/confirm \
  -H 'Content-Type: application/json' -d '{"phone":"138...","code":"123456","smsSid":"<网关返回>"}'
curl -X POST http://127.0.0.1:9090/api/login/autologin
curl -X POST http://127.0.0.1:9090/api/login/cookie \
  -H 'Content-Type: application/json' -d '{"cookie":"cookie2=...; unb=...; ..."}'
curl -X POST http://127.0.0.1:9090/api/login/logout
```

`confirm` 的 `sessionVerified` 恒为 `false`，必须由真实业务请求复核；网关 `bxpunish=1` 时返回 `punishUrl` / `bxuuid`，需本人完成滑块后把 Cookie 通过 `/api/login/cookie` 回填。配置见 `application.properties` 的 `login.*`（`login.sign-backend` 默认 `unidbg`，可切 `rpc`）。

> 2026-12-04 实测：桥接在线时 `login.transport=auto` 会走 App 原生 Mtop 栈，
> `POST /api/login/send-code` 可直接成功下发短信；`login.transport=http` + `sign-backend=rpc`
> 已把签名推进到 `FAIL_SYS_USER_VALIDATE`（419，签名通过，进入风控验证）。
> 纯 unidbg 也已进入 `FAIL_SYS_USER_VALIDATE`（419）：签名通过，剩余为风控验证。
> 差异与 sgext 格式见 [XSGEXT_ANALYSIS.md](docs/XSGEXT_ANALYSIS.md)。

### 6. UMID / AMDC 诊断
```bash
curl http://127.0.0.1:9090/api/umid/status
curl -X POST http://127.0.0.1:9090/api/umid/reinit
curl -X POST http://127.0.0.1:9090/api/umid/clear
curl -X POST http://127.0.0.1:9090/api/amdc/dispatch -H 'Content-Type: application/json' -d '{}'
```

### 响应结构（含链路诊断）
```json
{
  "success": true,
  "api": "mtop.taobao.wsearch.appsearch",
  "ret": "SUCCESS::调用成功",
  "signBackend": "h5",
  "requestUrl": "https://h5api.m.taobao.com/h5/...",
  "rawData": { "resultList": ["..."] },
  "items": [ { "itemId": "...", "title": "...", "price": "..." } ],
  "error": null,
  "gatewayRet": "SUCCESS",
  "tokenState": "handshake",
  "attempts": 2,
  "hint": null,
  "handshakeTrail": ["attempt#1 ret=TOKEN_REQUIRED tokenUpdated=true token=present",
                     "attempt#2 ret=SUCCESS tokenUpdated=false token=present"],
  "signMeta": { "_h5_sign": "true", "_token_used": "present" }
}
```

`gatewayRet` 取值：`SUCCESS` / `TOKEN_REQUIRED` / `SIGN_REJECTED` / `RISK_CONTROL` / `LOCAL_ERROR` / `FAIL`；失败时 `hint` 给出可操作建议。排错见 TOKEN_HANDSHAKE.md 第 7 节。

## 五、端到端验证（推荐，一键复现握手闭环）

```bash
bash tools/e2e_test.sh
```

脚本会：启动本地 mock 网关（`_m_h5_tk` 下发 + sign 校验）+ 模拟签名服务 → 启动 SpringBoot → 主动握手 → 依次调用三个接口（h5）与一个 rpc 后端请求 → 断言 `success/gatewayRet/tokenState/items/signBackend`。预期输出：

```
attempt#1 ret=TOKEN_REQUIRED tokenUpdated=true token=present
attempt#2 ret=SUCCESS        tokenUpdated=false token=present
PASS text_search / suggest / image_search / rpc_search    E2E_RESULT=PASS
```

也可手动联调：

```bash
python3 tools/mock_gateway.py 8099 &                     # 终端 1
java -jar target/taobao-search-unidbg-1.0.0.jar \
  --mtop.gateway=http://127.0.0.1:8099/ &               # 终端 2
curl -X POST http://127.0.0.1:9090/api/search \
  -H 'Content-Type: application/json' -d '{"q":"连衣裙","human":false}'   # 终端 3
```

## 六、签名后端切换

| 后端 | 配置 | 说明 |
|---|---|---|
| `h5` | `search.sign-backend=h5` | 默认。自动握手获取 token + 标准 MD5 sign |
| `rpc` | `search.sign-backend=rpc` + `sign.rpc.url=http://.../api/sign` | 对接自建 unidbg-server / 真机 frida-rpc，拿 `x-sign` |
| `unidbg` | `unidbg.enabled=true` + `search.sign-backend=unidbg` | **开箱可用**：官方 APK + SG so/图腾已打包进 jar（`SgPaths` 自动解压到临时目录）。`SecurityGuardEngine` 模拟 SG 启动（init 链 10102/10101/10103/10104 + 70102）出真机四头，天然绕过重打包自签名 1927。可用 `-Dunidbg.apkPath=` / `TAOBAO_APK` 覆盖 APK。详见 [`docs/HOOK_GUIDE.md`](docs/HOOK_GUIDE.md) |
| `umid` | `search.sign-backend=umid` + `umid.sim.*` | UMID 模拟签名（`pinned` 模式可固定 token） |
| `mock` | `search.sign-backend=mock` | 离线占位 / 降级 |

`search.sign-fallback=true` 时，任一后端异常自动降级到 `mock`，并在 `signMeta._fallback_reason` 记录原因。

## 七、验证记录

### 2026-12-04（x-sgext 格式还原 / 登录请求形态修复 / 纯服务端模式）
- **登录请求形态修复**：`x-mini-wua` 只放 form 不发同名 header，`x-pv` header 省略，profile 快照不覆盖当次 `x-sgext`/`x-mini-wua`；登录 `appKey` 固定 `21646297`、`m-pv` 跟随 form `pv`、`loginInfo` 与 Mtop 头身份分离。修复后纯 HTTP rpc 与纯服务端 unidbg 两条路径均从 `ILEGEL_SIGN` 推进到 `USER_VALIDATE`（419），**签名层通过**，剩余为风控验证。见 `LOGIN_SERVER_PORT.md`、`XSGEXT_ANALYSIS.md`。
- **x-sgext 二进制格式还原**：magic `0x24` + 字段数 + 16B nonce + 从 byte 31 起双字节 XOR 的记录表；真机 20 字段含网络 MAC/IP/DNS，unidbg 19 字段且缺 MAC。JNI 追踪证实 70102 主要读 native 缓存（`0a231bd8575dcf72.txt`、`app_SGLib/.sf/.uf_wk`），补 Java DeviceInfo 无效。工具 `tools/decode_sgext.py` 可离线还原。见 `XSGEXT_ANALYSIS.md`。
- **纯服务端模式启动**：app 协议 + unidbg 签名 + `login.transport=http` + **`image.transport=http`**（bridge 在线时必须显式指定，否则图搜自动走原生栈），设备画像使用集中配置；登录态仅驻留 JVM 内存，每次重启都从未登录状态开始，不恢复旧会话。`/api/health` UP（signBackend=unidbg、protocol=app），`/api/image_search/status` 显示 `app-forced + unidbg`。启动参数与 k8s `APP_ARGS` 见 `deploy/README.md`。

### 2026-12-03（原生拍立淘 / 本地识图 / 工程整理）
- **原生拍立淘**：请求链按 `tb.pft.c → ImageSearchMtopUtil.s/j/h` 迁入 Java，acs app 网关接受签名；扫码登录成功后图搜返回真实商品（两类图片各 2 页、20 条/页、ID 交集 0）。当前阻塞为有效登录 Cookie（`USER_VALIDATE`）。见 `IMAGE_SEARCH_NATIVE.md`。
- **本地识图**：181 张淘宝快照图库 + Chinese-CLIP 向量检索已打通至 Java API 与上传页面，端到端实测通过；不覆盖全站实时结果。见 `LOCAL_VISUAL_SEARCH.md`。
- **设备与登录**：模拟设备身份统一到 `config/simulated-device.*`；登录四分支迁移服务端，真机原生栈 transport 记录见 `LOGIN_SERVER_PORT.md`。
- **工程整理**：深度清洗一次性探针/脚本；`.idea/`、`.workbuddy/` 从 Git 移除（本地保留），提交 `11d0b0f` 已推送；`mvn test` 全绿（53 项）。

### 2026-12-02（登录 / 图片业务链实测）
- 已实现纯客户端短信登录全链（prelogin / send-code / confirm / autologin / cookie / logout）与网页登录页，新增 UMID、AMDC 诊断端点。
- 真机实测：中国大陆号码网关发码成功（返回 `smsSid`），但**未取得有效 App 会话**；海外手机号发码返回地区未开放，邮箱注册邮件发送成功但未登录。详见登录实测文档。
- 图片业务链完成 App 内调用与 HTTP 接入（`ImageBusinessClient`），`IMAGE_BUSINESS_PROBE.md` 标记「尚未完成真实商品结果验收」；`callback_timeout` 不能单独推断根因。
- 号码供应商核验：未发现可长期独占且完全免费的来源；未购买新号码。

### 2026-11-25 ~ 11-26（签名源与真机对照）
- 新增 UMID 模拟、SignerRouter `umid` 后端、`umid.sim.*` 配置与回归探针。
- 真机 SG 数据落到 `target/real-device/sg/`，补齐 rootfs 证伪「SG rootfs 可补齐」假设，结论记入 HOOK_GUIDE。
- `target/wua_dynamic/wua_capture_20261126_161828.json` 捕获 6 条动态回调（3 类调用），用于对照 wua 参数。

### 2026-11-23（unidbg 内模拟 SG 启动，自包含打包）
- 用户诉求：把 SG 安全验证代码整体复制进工程、模拟 app 启动做安全验证。**本项目即为此设计，`SecurityGuardEngine` 已实现**，本轮修复了跨机器/打包阻塞。
- 死地址修复：新增 `SgPaths` 统一解析资源（classpath 资源解压 > 系统属性/TAOBAO_APK > 工作区相对路径），替换全部 Java 硬编码 macOS 路径与 shell 脚本死 JAVA_HOME。
- 官方 APK 随包：`src/main/resources/native/com.taobao.taobao.apk`（91M，md5 `db87c9037f57c10e4396d71b70b4660a`），jar 141M。
- **实测（Windows/JDK17/unicorn）**：`SgProbe all unicorn` → `JNI_OnLoad OK`，init 链 ret=0，**70102 返回完整四头 `x-sign`/`x-mini-wua`/`x-sgext`/`x-umt`，无 1927**。从非工作区目录运行（强制 jar 资源解压分支）同样成功。
- 意义：unidbg 路线喂给 SG 官方 APK + 官方图腾，签名身份天然正确，**不受真机重打包 1927 影响**；剩余风险是网关对模拟环境设备态的风控（见风控章节），非签名层。
- `mvn test` 全过。

### 2026-11-22（token 握手打通）
- 新增 6 个类 / 24 个 class，`mvn package` 成功（jar 49M）。
- **本地 mock 网关 E2E**：`E2E_RESULT=PASS`（4 项断言）；握手轨迹 `TOKEN_REQUIRED → SUCCESS`，三个接口 + `rpc` 后端请求均 `success:true` 并解析出商品列表；网关统计 `challenge=1, success=5, sign_reject=0`。`rpc` 后端由 `tools/mock_sign_rpc.py` 模拟 unidbg-server 验证，`signMeta._rpc` 记录签名源。
- **真实网关探测**：`/api/token/handshake` 自动获取有效 `_m_h5_tk`（`source=handshake`，Cookie 含 `_tb_token_/t/cookie2/_m_h5_tk_enc/_m_h5_tk`），第 2 次请求 `SUCCESS` —— **协议层握手在生产环境验证通过**。
- 真实网关业务接口 `search` / `image_search` 返回 `RGV587_ERROR`，被正确分类为 `RISK_CONTROL`（风控层，非签名层）。

### 2026-11-21（初版）
- 完成首页文本搜索 / 拍立淘图片搜索的 smali 链路梳理，搭建 SpringBoot 工程骨架。
- 真实网关测试：请求抵达网关，返回 `FAIL_SYS_TOKEN_EMPTY` / `RGV587_ERROR`（当时缺握手）。
- 本地 mock 网关：成功解析分支验证通过。

---

## 八、仓库维护 / 清理规则

2026-12-03 做过一次深度清洗，只保留关键可用代码与文档：

- **保留**：`src/main/` 全部生产代码、12 个 JUnit 测试（`mvn test` 实际执行）、10 个回归/诊断探针、18 篇文档（2026-12-04 新增 `XSGEXT_ANALYSIS.md` 后为 19 篇）、`tools/` 中文档引用的可运行脚本、`target/visual-search/model`（721MB 运行时模型）及文档引用的实测证据目录。
- **已删除**：11 个一次性探索探针（`Login*Probe`、`Sign*Probe/Verification`、`SmsLoginProbe`、`UmidChainProbe`、`WuaJniTrace` 等）、34 个文档中无引用的一次性研究脚本（capture / hook / trigger / quackr / sms / IDA dump 等）、IDA 分析库与测试 SO、Python 缓存、零字节占位图、可再生构建产物（`classes/`、`test-classes/`、`maven-*`、`jna-tmp/`）。
- 所有删除文件均在 commit `22cc666` 中，可用 `git checkout HEAD -- <path>` 恢复；离线备份与完整清单见工作区外的 `taobao-cleanup-backup-20261203/DELETE_MANIFEST.md`。
- `.idea/` 与 `.workbuddy/` 已在 commit `11d0b0f` 从 Git 移除但本地保留；忽略规则见 `.gitignore`。
- 清洗后 `mvn test` 全绿（10 个测试类、53 项断言），文档内所有本地链接有效。

**文档维护：** 21 篇文档（20 篇主题文档 + `docs/README.md` 索引）的分类、状态术语与写作约定集中在 [`docs/README.md`](docs/README.md)；新增文档须同步加入该索引与本文索引表，并在标题下标注日期与状态。

**维护约定：**

- `target/`、`.idea/`、`*.jar`、`*.class` 已在 `.gitignore`；构建产物随时可重新生成。
- **不可清理**：`target/visual-search/`（模型 + 图库 + 索引，删后需重新下载）、`target/overseas-login/`、`real-device/`、`login-observation/`、`wua_dynamic/`、`image-business/`、`sgdex/`、`rootfs/`、`gradledex/` 及各 log/json，均为文档引用的证据。
- 清理脚本前先确认 `docs/` 中无引用；一次性探针的历史记载保留在文档中，不代表文件仍存在。
- 操作任何真机登录 / 观察脚本前先读对应文档；只做只读观察，不自动发码、不自动过滑块、不使用非本人账号。

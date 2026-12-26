# 系统架构、接口与运维参考

> 版本：2026-12-26 最终生产链路  
> 范围：Spring Boot 服务、unidbg 补环境、SG native 在线注册、H3/QUIC 通道、持久化授权缓存与容器化部署。

## 1. 分层架构

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 浏览器 / HTTP 客户端                                                    │
│   /login.html（登录+搜图） · /image-search.html · /api/*                │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ HTTP/1.1 :9090
┌───────────────────────────────▼─────────────────────────────────────────┐
│ Spring Boot (TaobaoSearchApplication)                                   │
│  ├─ controller/   LoginController · SearchController · HealthController │
│  ├─ service/      LoginService · LoginSession · ImageSearchService      │
│  │                H3LoginReloginClient · H3ImageSearchClient            │
│  ├─ sign/         SignContext · SecurityGuardEngine · Key20Deriver      │
│  └─ jni/          TaobaoJni（unidbg 补环境 + SG_NET 在线注册）          │
└───────────┬───────────────────────────────────────┬─────────────────────┘
            │ 70102 现场四头                         │ Python 桥接
┌───────────▼──────────────┐        ┌───────────────▼─────────────────────┐
│ unidbg ARM64 guest       │        │ tools/*.py                          │
│  libsgmainso-6.8.260901  │        │  pure_server_login_test.py          │
│  + com.taobao.taobao.apk │        │  pure_server_smslogin_confirm.py    │
│  SG_INNER_DATA_AVMP      │        │  h3_image_search.py                 │
│  key20 keyswap @0x118ef0 │        │  h3_ab_probe.py                     │
└───────────┬──────────────┘        └───────────────┬─────────────────────┘
            │ SG_NET HTTPS                          │ 41 头 + data
            │ (ynuf / mum)                          ▼
            │                          ┌───────────────────────────────────┐
            │                          │ native-client/mtop_h3_client      │
            │                          │ xquic + BoringSSL + libevent      │
            │                          │ 4MB 累积接收 / identity 明文      │
            │                          └───────────────┬───────────────────┘
            │                                          │ HTTP/3 :443
            └──────────────────┬───────────────────────┘
                               ▼
                    guide-acs.m.taobao.com
                    （登录 smssend / smslogin、拍立淘 PailitaoRecommend）
```

**核心设计原则**：同源（设备画像、a1、四头、HTTP 头、页面上下文）、单通道（H3/QUIC）、持久化（授权缓存独立于 `target/`）、无挑战绕过（官方验证码/拼图不缓存不绕过）。

## 2. 模块职责

| 包 / 文件 | 职责 |
|---|---|
| `sign/SignContext.java` | 构造 22 槽 `a1`、本次 `data` MD5、`extendParas`（`pageId/pageName`）、`preferredUmt` |
| `sign/SecurityGuardEngine.java` | 配置设备属性、`setPreferredUmt`、`installKey20EeidKeyswap`、三类 fidelity 补丁、调用 70102 产出四头 |
| `sign/Key20Deriver.java` | 按 141B RSA DER + 包名 + 目录 inode 派生 20B key20 |
| `jni/TaobaoJni.java` | unidbg 补环境（cmd 0..147、Build 属性、TIGA）、SG_NET `ck`/`dt` 在线注册、22302 回调 |
| `service/LoginSession.java` | 登录授权状态与跨重启持久化（`config/login-auth/cookies.txt` + `auth.json`），过期重登策略 |
| `service/LoginService.java` | 短信发码 / 确认 / `autoLogin` / 过期重登；H3 模式入口 `sendCodeViaH3` / `confirmViaH3` |
| `service/H3LoginReloginClient.java` | 调用 `tools/pure_server_login_test.py` 与 `pure_server_smslogin_confirm.py`，解析 gzip 响应提取 Cookie/身份 |
| `service/ImageSearchService.java` | 图搜主入口、缓存授权校验、分页与商品字段规范化 |
| `service/H3ImageSearchClient.java` | 调用 `tools/h3_image_search.py`，从 `combos[].insertItems` / `pages` 采集真实商品 |
| `controller/LoginController.java` | `/api/login/*`；`send-code` 在 H3 模式下跳过 HTTP/1.1 prelogin |
| `controller/SearchController.java` | `/api/search`、`/api/suggest`、`/api/image_search`、`/api/image_search/path` |
| `native-client/mtop_h3_client*.c` | xquic HTTP/3 客户端，4MB 响应累积缓冲与落盘 |
| `tools/*.py` | 纯服务端发包、一致性自检、A/B 探针、授权缓存写入 |

## 3. 数据流

### 3.1 短信登录（网页 / H3）

```text
POST /api/login/send-code {"phone","phoneCode","countryCode"}
  → LoginController (h3LoginEnabled) → LoginService.sendCodeViaH3
  → H3LoginReloginClient.sendCode → tools/pure_server_login_test.py
  → 70102 四头（209B 长 wua）+ H3 → smssend → SUCCESS + smsSid
  → session.captureSmsChallenge(international, smsSid)

POST /api/login/confirm {"phone","code","smsSid"}
  → session.resolveSmsSid → LoginService.confirm → confirmViaH3
  → H3LoginReloginClient.confirm → tools/pure_server_smslogin_confirm.py
  → H3 smslogin → gzip 解压 → returnValue.data.cookies → session.acceptLogin
  → 原子写入 config/login-auth/cookies.txt + auth.json
```

### 3.2 过期重登

```text
网关返回 SESSION_EXPIRED / 授权时间过期
  → POST /api/login/cache/clear?mode=expire（保留 autoLoginToken）
  → POST /api/login/relogin
      ├─ 优先 autoLogin() 静默恢复；成功则写回持久化缓存
      └─ 失败则 H3LoginReloginClient.sendCode(缓存手机号) → smsSent=true
          → 等待用户提交 /api/login/confirm（绝不伪造登录成功）
```

### 3.3 拍立淘识图搜索

```text
POST /api/image_search/path {"imagePath"} 或 /api/image_search {"imageBase64"}
  → ImageSearchService.ensureCachedAuth("h3-pure-server")
  → H3ImageSearchClient.search → tools/h3_image_search.py <imagePath> <tag>
  → 设置搜索页 pageId/pageName + Accept-Encoding: identity
  → 检查 miniLen >= 200 → 41 头 H3 → PailitaoRecommend.recommend
  → mtop_h3_client 4MB 累积落盘 → 解析 combos[].insertItems + pages
  → normalizeItem → ApiResponse.ok(items=59)
```

## 4. HTTP API 参考

所有接口前缀 `http://127.0.0.1:9090`，返回 `{"ok":true,"data":...}`，健康检查 `{"status":"UP",...}`。

| 方法 | 路径 | 请求体 / 参数 | 说明 |
|---|---|---|---|
| GET | `/api/health` | — | 服务健康、签名后端、设备画像摘要 |
| GET | `/api/login/status` | — | `loggedIn`、`phone`（脱敏/空）、`cookieKeys`、`authExpired`、`autoLoginToken` 存在性、缓存路径 |
| GET | `/api/login/cache` | — | 持久化授权缓存详情 |
| POST | `/api/login/cache/clear` | `mode=clear\|expire`、`reason` | `expire` 保留 `autoLoginToken` |
| POST | `/api/login/relogin` | `reason`、`phone`（可选） | 过期重登：优先静默恢复，否则发短信验证码 |
| POST | `/api/login/send-code` | `phone`、`phoneCode`、`countryCode` | H3 模式返回 `success`、`ret`、`signBackend=h3-pure-server`、`wuaLen=209`、`smsSid` |
| POST | `/api/login/confirm` | `phone`、`code`、`smsSid` | H3 `smslogin`，成功后写持久化缓存 |
| POST | `/api/login/cookie` | `cookie` | BYO 注入登录 Cookie |
| POST | `/api/login/autologin` | — | 用缓存 `autoLoginToken` 恢复 |
| POST | `/api/login/logout` | — | 先远端注销再清本地缓存 |
| POST | `/api/image_search` | `imageBase64` 或 `imageUrl` | base64 图搜，需登录态 |
| POST | `/api/image_search/path` | `imagePath` | 本地路径图搜（须位于 `image.allowed-dir` 内） |
| GET | `/api/image_search/status` | — | 图搜通道与签名后端状态 |
| POST | `/api/search` | `q`、`page`、`pageSize`、`human` | 文本搜索 |
| GET | `/api/suggest` | `q` | 搜索联想 |

### 商品条目结构

```json
{
  "itemId": "1093209209488",
  "title": "iPhone 18 Pro Max 苹果18promax 6.9寸 原装正品支持爱思官网",
  "price": "6168",
  "picUrl": "https://...",
  "auctionURL": "https://item.taobao.com/item.htm?id=1093209209488",
  "sellerId": null,
  "shopId": null,
  "source": "taobao-native",
  "retrievedAt": 1798265212638
}
```

## 5. 配置与运行参数

两套参数缺一不可，见 `deploy/k8s/01-configmap.yaml`：

1. **JVM `-D` 系统属性（`JAVA_OPTS`）**：`-Ddevice.profile`、`-Dsg.device.profile`、`-Dsg.rootfs=true`、
   `-Dsg.rootfs.dir`、`-Dsg.buildprop`、`-Dsg.real.props`、`-Dsg.sgext.fields.config`、
   `-Dsg.jni.missing=true`、`-Dsg.thread.dispatcher=true`、`-Dsg.umid.adopt-ck=false`、
   `-Dsg.fixed.*`、`-Dsg.app-version=10.69.0`、`-Dlogin.umid-native-init=false`、`-Dsg.dump.sign=true`。
2. **Spring `--key=value`（`APP_ARGS`）**：`--login.transport=h3`、`--image.transport=h3`、
   `--mtop.protocol=app`、`--mtop.gateway=https://acs.m.taobao.com/gw/`、
   `--mtop.app-key=21646297`、`--mtop.ttid=231200@taobao_android_10.69.0`、
   `--search.sign-backend=unidbg`、`--login.sign-backend=unidbg`、`--image.sign-backend=unidbg`、
   `--unidbg.enabled=true`、`--image.allowed-dir=/tmp/tb_img`、
   `--login.cookie-file=...`、`--login.auth-file=...`。

> 裸跑 `java -jar` 会读取 `application.properties` 默认 `transport=http`，导致登录与图搜被网关拒绝。

## 6. 持久化与隐私

- 登录授权缓存默认 `config/login-auth/cookies.txt` + `auth.json`，已加入 `.gitignore`；
  k8s 通过 PVC `taobao-search-auth-state` 挂载 `/app/config/login-auth`。
- 缓存字段：`cookieHeader`、`cookieKeys`、`mtopSid`、`mtopUid`、`autoLoginToken`、`ssoToken`、
  `phone`、`authExpiresAt`、`savedAt`。
- 短时效官方挑战票据（`x5secdata` / `x5step` / `bxuuid`）绝不明文落盘或自动重发；
  仅支持通过 `challengeCookie` 当次透传。
- 项目所有文档、脚本、测试夹具中的手机号均已脱敏为 `<手机号>` 或 `LOGIN_PHONE` 环境变量；
  `config/real-getprop.prop` 中的 `ro.boottime.*` 为纳秒时间戳，非手机号。

## 7. 验证与运维清单

```bash
mvn -o -B test                                  # 79 项全绿
docker build -f deploy/Dockerfile -t taobao-search-unidbg:1.0.0 .
kubectl kustomize deploy/k8s                    # 渲染无警告
kubectl -n taobao-search get pods,pvc
kubectl -n taobao-search logs -f deploy/taobao-search-unidbg
```

上线后按顺序验证：`/api/health` → `/api/login/status` → `POST /api/login/send-code` →
`POST /api/login/confirm` → `POST /api/image_search/path`，期望 `gatewayRet=SUCCESS` 且 `items>0`。

详细故障判据见 [`algorithms/FOUR_HEADERS_SPEC.md`](algorithms/FOUR_HEADERS_SPEC.md) §7；
部署细节见 [`../deploy/README.md`](../deploy/README.md)。

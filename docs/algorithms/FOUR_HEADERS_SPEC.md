# 四头统一算法规格（70102 现场同源链路）

> 版本：2026-12-26 最终生产链路  
> 适用：`mtop.alibaba.havana.login.smssend` / `smslogin`、`mtop.relationrecommend.PailitaoRecommend.recommend`、过期重登与网页登录  
> 唯一验收判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` / 真实商品条目；`419`、`14100`、`FAIL_SYS_ILEGEL_SIGN`、`EXPIRED` 均不算通过。

## 1. 术语与总体架构

「四头」指 MTOP App 网关 70102 命令现场生成的四个安全头 `x-sign`、`x-sgext`、`x-mini-wua`、`x-gst`，外加同源设备会话 token `x-umt`。它们不是彼此独立的算法输出，而是由同一次 `doCommandNative(70102)` 在同一 SG native 设备态下同步产出：

```text
SignContext (a1 / extendParas / preferredUmt)
        │
        ▼
SecurityGuardEngine.sign()
  ├── configureDevice(utdid, pkg, appVersion, androidId)
  ├── setPreferredUmt(ctx.getUmt())                 ← 缺失则 x-sign 周期填充
  ├── installKey20EeidKeyswap()                     ← 0x118ef0 原位 key/IV 切换
  └── doCommand(70103) → doCommand(70102, 12 args)
        │
        ├── x-sign      (102 字符)
        ├── x-sgext     (940 字符 / count=0x14)
        ├── x-mini-wua  (209 字符 / 154B raw)
        ├── x-gst       (60 字符 / 44B raw)
        └── x-umt       (32 hex, SG_NET ck)
```

**设备指纹 A / B 分工**（对齐文章《x-mini-wua，设备指纹 B，SG native 生成的另一种 wua blob，高熵 crypto》）：

| 头 | 角色 | 生成机制 |
|---|---|---|
| `x-sgext` | 设备指纹 A | SG native 采集设备字段 → `_N_` 字段表 → 2 字节 XOR 编码 → base64 |
| `x-mini-wua` | 设备指纹 B | SG native 高熵 crypto blob，AVMP 以 key20 解 128B `cipher128` 消费 M1g，正文 64B→144B |
| `x-sign` | 请求签名 | 以 `c434 = MD5(a1 || APPENDED)` 为输入的 XTMPL/OUT/PROG 模板签名 |
| `x-gst` | 同源设备票据 | 70102 同源产 44B raw / 60 字符 base64 |
| `x-umt` | UMID 会话 token | SG_NET 服务端在线签发 `ck`，经 `preferredUmt` / 22302 注入 |

## 2. 70102 调用契约

`SecurityGuardEngine.sign()` 的现场调用：

```java
doCommand(70103, new ArrayObject(DvmInteger.valueOf(vm, 0))); // bizId
ret = doCommand(70102, new ArrayObject(
    appKey, payload, useWuaArg, 0, api, ctx.buildExtendParas(),
    authCode, null, ctx.getMiniWua(), effectiveRequestId, 0, 0));
```

| 参数位 | 名称 | 生产取值与约束 |
|---|---|---|
| 0 | `appKey` | `21646297`（App 登录/图搜 appKey，不可跟随 H5 的 `12574478`） |
| 1 | `payload` | 本次请求的 `data` 字符串（与 `a1` 槽 4 的 MD5 同源） |
| 2 | `useWua` | `DvmBoolean(false)`；真机空串形态在 unidbg 内触发 `BackendException` |
| 3 | 保留 | `0` |
| 4 | `api` | 如 `mtop.alibaba.havana.login.smssend` / `mtop.relationrecommend.PailitaoRecommend.recommend` |
| 5 | `extendParas` | **第 5 参，由 `pageId/pageName` 组成，必须与业务页面上下文一致**（见 §6） |
| 6 | `authCode` | 为空 |
| 7 | 保留 | `null` |
| 8 | `miniWua` | `null`（由 native 自产；受控探针可注入做 A/B） |
| 9 | `effectiveRequestId` | 与 `x-c-traceid` 同源（8 位串，如 `7i6b2da7`） |
| 10–11 | 保留 | `0, 0` |

`effectiveRequestId` 与 `x-falco-id`、`x-c-traceid` 保持同源。

## 3. `a1` 与 `c434` 摘要耦合

`SignContext.buildInput(appKey, dataMd5, t, api, version)` 按 `&` 拼接 22 槽，前 120 字符形态：

```text
<utdid>&&&21646297&<md5(data)>&<t>&<api>&1.0&&<ttid>&<deviceId>&&&&&&&&
```

| 槽 | 字段 | 同源约束 |
|---|---|---|
| 0 | `utdid` | 与 `x-utdid`、data `loginInfo.utdid` 一致 |
| 1 | `uid` | 游客态空 |
| 2 | `reqbiz-ext` | 空 |
| 3 | `appKey` | `21646297` |
| 4 | `md5(data)` | UTF-8 MD5 小写 hex |
| 5 | `t` | 秒级时间戳，与 `x-t` 一致 |
| 6 | `api` | 本次 MTOP 接口名 |
| 7 | `v` | `1.0` |
| 8 | `sid` | 登录态下与 `x-sid` 一致 |
| 9 | `ttid` | `231200@taobao_android_10.69.0` |
| 10 | `deviceId` | 与 `x-devid`、data `loginInfo.deviceId` 一致 |
| 11–12 | `lat` / `lng` | 登录请求为空，避免 `foreignLocation` |
| 13 | `extdata` | `openappkey=DEFAULT_AUTH` |
| 14 | `x-features` | `27` |
| 15–21 | 保留空位 | 7 个空槽 |

**摘要关系（决定性）**：

```text
APPENDED = '&' + x-mini-wua + '&&' + x-sgext
c434     = MD5(a1 || APPENDED)                 # 16 字节
x-sign   = XTMPL 模板，由 OUT 把 PROG(_transform(c434)) 的结果填入动态位
```

因此 `x-mini-wua` 与 `x-sgext` 不能独立替换；任何一端变化都必须由 70102 现场重算 `x-sign`，否则 `FAIL_SYS_ILEGEL_SIGN`。

## 4. 各头规格明细

### 4.1 `x-sign`（102 字符）

- 输入：`c434`（16B）；底层 PROG 资产 8558 节点，`memld=13`、`unsupported=0`，A/B/C 13/13 闭环（`tools/xsign/pure_xsign_generator.py` 保留研究实现）。
- 生产路径：**不用静态 PROG 资产**，由 70102 现场同源产出；`x-sign` 长度 102，头部形如 `azYBCM007xAAyl1C2uLFwyZi`。
- 健康守卫：`SignerRouter` 检测周期填充/全零 `x-umt` 时直接拒绝发送，不静默降级 mock。
- 关键修复：`SecurityGuardEngine.sign()` 每次 70102 前调用 `TaobaoJni.setPreferredUmt(ctx.getUmt())`；缺失时 `preferredUmtLen=0` 产生 `49 5e 49 5e...` 周期填充与 `GARBAGE_X_SIGN`。

### 4.2 `x-sgext`（940 字符 / 705B raw / count=0x14）

```text
byte0        = 0x24
byte1        = count          # 同构补丁固定 0x14 (20)
k0, k1       = raw[2] ^ 0x23, raw[3] ^ 0x31
pre[i]       = raw[4+i] ^ (k0,k1)[(1+i)%2]                 # 4..30 共 27B
body_key     = (k0 ^ 0x12, k1 ^ 0x12)                       # body 区 0x12 偏移
body[i]      = raw[31+i] ^ body_key[i%2]                    # 31..end
```

- `REAL_PRE12 = c64ff695c17a27016ab9b7ee`；`premidHook` 在 AVMP 执行时修正 `GPR[25]` 的 12 组 pre 中间值（`premidPatchCnt=12`）。
- `_N_` 字段表：550B / 23 字段，由 `config/pure-server-sgext-fields.json` 经 `SgextFieldListBuilder` 以 `Feature.OrderedField` 保序装配，`fieldHook` 在 `so+0x14dc40` 替换（`fieldPatchCnt=1`）；`countHook` 在 `imm=0x13` 固定计数（`countPatchCnt=1`）。
- 编解码往返自检：`tools/sgext_codec.py`（`BODY_KEY_XOR=0x12`）。

### 4.3 `x-mini-wua`（209 字符 / 154B raw）

长度谱：

| 形态 | 字符数 | raw | 结构 |
|---|---|---|---|
| 早期短态 | 101 | 74B | 10B 信封 + 64B（4 AES 块） |
| 真机业务 70102 新抓 | 209 | 154B | 10B 信封 + 144B（9 AES 块） |
| 真机冷/热启动主动 70102 | 241 | 178B | 信封 `ce04a7a55d4b6ab0ae14` |
| 真机 H3 长态 | 293 | 218B | 信封 `900426...` |

所有样本信封 `byte[1] == 0x04` 恒定。

**纯服务端 209B 生成链**：

1. `TaobaoJni.httpBridge()` 在线请求 `cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi` 与 `mum.alibabachengdun.com/repTg.json`，发送 3116B 加密硬件上报，换取服务端 `ck` / `dt`；guest 自行构造 `SG_INNER_DATA_AVMP`（1620B）与 `sdfsd-0`。
2. `Key20Deriver` 按硬件派生 key20：
   ```text
   key20 = SHA1(
     SG_RSA_DER_141(141B)
     + "&com.taobao.taobao&"
     + st_ino("/data/user/0/com.taobao.taobao")
     + "&"
     + st_ino("/data/user/0/com.taobao.taobao/files")
     + "&\0"
   )
   ```
   离线复验值 `cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742`（与真机逐字节一致）。
3. `cipher128 = AES-128-CBC(K=IV=key20[:16])(112B M1g base64 + 16×0x10 PKCS#7)`；112B `M1g...==` 解码为 82B raw = `3358` + 80B payload。
4. `SecurityGuardEngine.installKey20EeidKeyswap()` 仅在 `0x118ef0` 命中合法 128B `M1g` 记录时原位切换 key/IV（此前误用 `SG_SDFSDS_KEY=37871b9b...`），由 `0x118ef0 → 0x118d18 → 0x14dee0/0x14dca0` 原生 AVMP 消费 M1g 并把正文从 64B 扩展到 144B。
5. `-Dsg.rootfs=false`（零真机状态文件）同样产 209B；`config/pure-server-sg-inner-data-avmp.bin` 仅作稳定加速资产。

**证伪结论**：`-Dks.selfcipher=true` 完全自产 `335800 + 79B HMAC-SHA512` 的 M1g 与 `cipher128` 也能原生产 209B，但网关返回 `419`；证明网关校验的是设备绑定的 80B payload 本身，而非仅 209B 结构/熵/原生链路。

### 4.4 `x-gst`（60 字符 / 44B raw）

由 70102 与长 wua 同源产出，不可独立替换或用随机 44B 票据冒充。生产链路固定 60 字符；
早期 `SG_GST` 出现 24 字符非法值时 `SecurityGuardEngine` 会拒绝并回退设备固定票据，
但上游 keyswap 修复后 70102 直接稳定产出 60B 同源值。

### 4.5 `x-umt`（32 hex）

- 不进入 `c434` 的 `APPENDED`（`APPENDED` 只含 `x-mini-wua` 与 `x-sgext`）。
- 生产依赖 = SG_NET 服务端在线签发的 `ck`（`cdn.ynuf.aliapp.org` 响应 `"ck":"<32 hex>"`），
  覆盖 `TaobaoJni.preferredUmt` 并经 22302 回调注入 native；`sg.token.getter.hook=false`
  时 native 直接回显 UTDID，22301 独立生成路径已证伪。
- `SignContext.withUmt(umt)` + `TaobaoJni.setPreferredUmt(ctx.getUmt())` 保证与 HTTP `x-umt` 同源；
  生产实测 `preferredUmtLen=32`。

## 5. 生产实测四头（2026-12-26）

```text
[EX] FOUR signLen=102 sgextLen=940 sgextCount=0x14 miniLen=209 gstLen=60
     fidelity={installed=true, premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1}
[SIGN] health=OK, x-sign.head=azYBCM007xAAyl1C2uLFwyZi, preferredUmtLen=32
```

- 登录发码：`POST /api/login/send-code` → `success=true, ret=SUCCESS, signBackend=h3-pure-server, wuaLen=209, smsSid=sm2_...`
- 图搜：`POST /api/image_search/path` → `success=true, gatewayRet=SUCCESS, items=59`；
  Python 直发 `C_plt_final_1` → `status=200 ret=SUCCESS sret=SUCCESS punish=False`，body 392278B 明文 JSON。

## 6. 页面上下文与 H3 通道绑定

70102 第 5 参 `extendParas`（`pageId/pageName`）必须与业务上下文一致，且与 H3 通道配套：

| 业务 | `pageId` (`x-page-url`) | `pageName` (`x-page-name`) | 通道 |
|---|---|---|---|
| 短信登录 / 过期重登 | `http://m.taobao.com/index.htm` | `com.taobao.tao.welcome.Welcome` | H3/QUIC |
| 拍立淘识图搜索 | `taobao://s.taobao.com/search` | `com.taobao.search.uniform.SearchActivity` | H3/QUIC |

单变量 A/B（`tools/h3_ab_probe.py`）：仅改变这两项，
`mtop.relationrecommend.PailitaoRecommend.recommend` 即从 `419 FAIL_SYS_USER_VALIDATE + jcappuzzle`
变为 `200 SUCCESS punish=False`。HTTP/1.1 直发同一套 41 头与 body 返回
`FAIL_SYS_ILEGEL_SIGN` 或代理/VPN 前置拦截，因此**必须使用 H3**。

H3 客户端接收侧关键修复：`native-client/mtop_h3_client_cb.c` 的 `body_accum` 从 4KB 扩为 4MB
且仅在 `recv_body_len == 0` 时清零；`Accept-Encoding` 默认 `identity` 规避 zstd 字典压缩；
重建 BoringSSL 后旧 `session_ticket` 触发 `CIPHER_MISMATCH_ON_EARLY_DATA` / `-636`，
`tools/h3_image_search.py` 已内置定向清票据重试。

## 7. 典型失败模式与判据

| 现象 | 根因 | 修复 |
|---|---|---|
| `x-sign` 102 字符但 `49 5e 49 5e...` 周期填充 | `preferredUmtLen=0`，`GARBAGE_X_SIGN` | `SecurityGuardEngine.sign()` 补 `setPreferredUmt` |
| 209B 结构正确但网关 `419` | 80B M1g payload 非设备绑定，或 `0x118ef0` 仍用 `SG_SDFSDS_KEY` | `installKey20EeidKeyswap()` + 在线 `repTg/dt` 资产 |
| 图搜 `419 + jcappuzzle` | 70102 `extendParas` 误用登录页 `Welcome` 上下文 | 改为搜索页 `taobao://s.taobao.com/search` + `SearchActivity` |
| 网页登录 `PRELOGIN_REJECTED` | HTTP/1.1 + unidbg `prelogininfo` 被判 `SIGNATURE_REJECTED` | `LoginController.sendCode()` 在 H3 模式走 `sendCodeViaH3` |
| `ret=SUCCESS` 但 `items=1`（"找同款"） | `collectRec` 把 `combos[0].title` 误判为商品并提前返回 | 优先遍历 `combos[].insertItems` 与 `pages`，`isProduct` 要求 title + id |
| body 只有 909B / 二进制 | 4KB 累积缓冲且每回调清零 + `Accept-Encoding: zstd` | 4MB 累积缓冲 + `identity` |
| `status=?`、body 空、`-636` | 重建 BoringSSL 后旧 0-RTT `session_ticket` 密码套件失配 | 清除 `session_ticket/token/transport_params` 重试一次 |

## 8. 复现命令与文件索引

```bash
# 70102 现场四头导出（不发包）
java -cp "target/classes;target/test-classes;$(cat target/cp.txt)" \
  -Dexport.profile=config/pure-server-device.json \
  -Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs/default \
  -Dsg.sgext.fields.config=config/pure-server-sgext-fields.json \
  -Dexport.api=mtop.alibaba.havana.login.smssend \
  com.taobao.search.sign.PureServerSignExport

# H3 图搜（纯服务端 209B 长 wua + 持久化登录授权）
python tools/h3_image_search.py "C:/tmp/tb_img/iphone18-pro.png" C_plt_final_1

# 单变量页面上下文 A/B
python tools/h3_ab_probe.py --api mtop.relationrecommend.PailitaoRecommend.recommend \
  --data-file target/h3-image-search-data.json \
  --page-url "taobao://s.taobao.com/search" \
  --page-name "com.taobao.search.uniform.SearchActivity"
```

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/sign/SignContext.java` | `a1` 22 槽、`extendParas` 页面上下文 |
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | 70102 现场调用、`setPreferredUmt`、`installKey20EeidKeyswap`、三类 fidelity 补丁 |
| `src/main/java/com/taobao/search/sign/Key20Deriver.java` | key20 硬件派生 |
| `src/main/java/com/taobao/search/jni/TaobaoJni.java` | SG_NET `ck`/`dt` 在线注册、22302、设备指纹 |
| `src/main/java/com/taobao/search/service/H3ImageSearchClient.java` | H3 图搜桥与 `combos` 商品采集 |
| `src/main/java/com/taobao/search/service/H3LoginReloginClient.java` | H3 登录发码/确认桥 |
| `native-client/mtop_h3_client_cb.c` | H3 响应体 4MB 累积接收 |
| `tools/h3_image_search.py` / `tools/h3_ab_probe.py` | 发包与单变量 A/B 探针 |
| `config/pure-server-sg-inner-data-avmp.bin` | 在线注册换取的 1620B 设备态资产（加速缓存） |
| `docs/algorithms/X_SIGN.md` / `X_SGEXT.md` / `X_MINI_WUA.md` / `X_UMT.md` | 各头专项推导与研究日志 |

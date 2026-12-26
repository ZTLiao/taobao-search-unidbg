# `x-mini-wua` 算法与生成链路

> 状态（2026-12-26 最终收敛）：**纯服务端自产 209 字符长 `x-mini-wua` 已闭合**，零真机运行态文件/回放，
> 在线 `repTg/dt` 注册 → 1620B `SG_INNER_DATA_AVMP` → `Key20Deriver` 硬件派生 key20 →
> `0x118ef0 → 0x118d18 → 0x14dee0/0x14dca0` 原生 AVMP 自行完成 64B→144B 正文加密；
> 登录、过期重登、拍立淘识图全部统一走 H3 通道并通过真实网关验收（见 §0、§5.22–§5.27）。
> `x-mini-wua` 与 `x-sgext` 共同参与 `c434 = MD5(a1 || '&' + x-mini-wua + '&&' + x-sgext)`，不能独立替换。

## 0. 最终生产链路总览（2026-12-26）

| 维度 | 最终值 / 机制 |
|---|---|
| 70102 现场四头 | `x-sign` 102、`x-sgext` 940（count=0x14、`pre12=c64ff695c17a27016ab9b7ee`、`fidelity={premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1}`）、`x-mini-wua` 209、`x-gst` 60、`x-umt` 32 hex（SG_NET ck） |
| 长短 wua 定量关系 | 短态 101 字符 = `'a'` + 100 base64 = 74B raw = 10B 信封 + 64B（4 AES 块）；生产长态 209 字符 = 154B raw = 10B 信封 + 144B（9 AES 块）；所有样本 `byte[1] == 0x04` |
| 80B M1g eeid 协议 | 112B `M1g...==` base64 解出 82B raw = `3358` + 80B payload；`cipher128 = AES-128-CBC(K=IV=key20[:16])(112B M1g base64 + 16×0x10 PKCS#7)` |
| `key20` 硬件派生 | `SHA1(SG_RSA_DER_141(141B) + "&com.taobao.taobao&" + st_ino("/data/user/0/com.taobao.taobao") + "&" + st_ino("/data/user/0/com.taobao.taobao/files") + "&\0")` |
| 决定性修正 | 非 AVMP 字节码变体缺失；纯服务端 AVMP 误用 `SG_SDFSDS_KEY=37871b9b...` 解同一条 128B 密文。`SecurityGuardEngine.installKey20EeidKeyswap()` 仅在 `0x118ef0` 原位切换 key/IV |
| 零真机状态文件 | `TaobaoJni.httpBridge()` 在线请求 `cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi` 与 `mum.alibabachengdun.com/repTg.json`（3116B 加密硬件上报）换 `ck`/`dt`，guest 自行构造 `SG_INNER_DATA_AVMP`/`sdfsd-0`；`-Dsg.rootfs=false` 同样产 209B |
| 70102 `extendParas` 页面上下文 | 登录页 `http://m.taobao.com/index.htm` + `com.taobao.tao.welcome.Welcome`；拍立淘搜索页 `taobao://s.taobao.com/search` + `com.taobao.search.uniform.SearchActivity`。混用导致 `419 FAIL_SYS_USER_VALIDATE + jcappuzzle` |
| 通道形态 | 登录（发码/确认/过期重登）与图搜统一 H3/QUIC；HTTP/1.1 直发同一套头返回 `FAIL_SYS_ILEGEL_SIGN` 或代理/VPN 前置拦截 |
| 持久化授权缓存 | `config/login-auth/cookies.txt` + `auth.json`（k8s 挂 PVC `/app/config/login-auth`），含 `cookieHeader/cookieKeys/mtopSid/mtopUid/autoLoginToken/authExpiresAt/savedAt`；过期走 `/api/login/relogin` |
| 验收 | `<手机号>` 登录授权 `cookieKeys=27`、`POST /api/login/send-code` → `SUCCESS + smsSid`、`POST /api/image_search/path` → `gatewayRet=SUCCESS, items=59`（真实商品）；`mvn -o -B test` 79 项全绿 |

详细推导与 A/B 证据链见 §5.16–§5.27；四头统一规格见 [`FOUR_HEADERS_SPEC.md`](FOUR_HEADERS_SPEC.md)。

## 1. 生成入口

`SecurityGuardEngine.sign()` 在 `doCommandNative(70102)` 内同步产出 `x-mini-wua` 与 `x-sign / x-sgext / x-gst / x-umt`：

- 上层客户端对齐 `getSecurityBodyDataEx(style=8)` 调用链
- 70102 参数 2 `useWua`：固定 `DvmBoolean(false)`（真机 dump 的空串形态在 unidbg 内会触发 native `BackendException`，不可用）
- 70102 参数 8 `miniWua`：默认 `null`（由 native 自产），受控探针可注入真机值做 A/B
- 生产产出长度 **209 字符**（base64 形态，10B 信封 + 144B 正文 = 9 AES 块）；101 字符为早期短态历史基线，已不作为生产形态

## 2. 与设备态的耦合

`x-mini-wua` 的 native 采集与 `TaobaoJni` 的 Build 指纹、`SecurityGuardEngine` 注入的系统属性同源：

- Build 常量：`Google / google / Pixel 2 / walleye / 8.1.0 / OPM1.171019.011`
- 纯服务端模式加载 `config/pure-server-build.prop`（196 键，无真机 serialno/model/fingerprint）
- `TaobaoJni.deviceInfoString()` 覆盖 cmd 0..147；`prctl(PR_GET_NAME=16)` 返回 `SG_Worker`；TIGA `TigaJniBridge` 补环境已就位
- `utdid / deviceId / umt` 由 `SignContext` 与 HTTP 头、data 严格同源

## 3. 与 `data.riskControlInfo.wua` 的关键区分（踩坑记录）

`x-mini-wua` HTTP 头与 `data` 内的 `riskControlInfo.wua` 是**两个不同字段**：

- 真机 `riskControlInfo.wua` 是 285 字符的长 wua token
- 纯服务端模拟设备没有该历史 token，**必须留空 `""`**
- 曾把上一轮 101B 的 `x-mini-wua` 填入 `riskControlInfo.wua`，业务侧判为异形 wua，稳定返回 `14100 FAIL_BIZ_IV_BIZ_ERROR::验证码发送次数过多`
- 清空 `data.wua=""` 后，同一套纯服务端身份与出口立即 `SUCCESS + smsSid`

该结论已固化在 `tools/build_pure_server_data.py` 与 `tools/pure_server_login_test.py` 中。

## 4. 293B 长 wua 同源态与剩余边界

### 4.1 已打通（2026-12-25）

`tools/long_wua_state.py` 从同一次真机 H3 会话（`target/real-h3-capture2.log` +
`target/diag-real-body.json`，同源判据 `x-t == floor(riskControlInfo.t/1000)`）固化
`config/long-wua-state.json`：

| 字段 | 长度 | 说明 |
|---|---|---|
| `xMiniWua` | 293 字符 / raw 219B | 经 70102 第 8 参 `ctx.withMiniWua()` 透传，native 现场重算 |
| `riskWua` | 285 字符 / raw 212B | 注入 `data.riskControlInfo.wua` |
| `xGst` | 60 字符 / raw 44B | `33 3f ... 4d 40` 设备态信封，与长 wua 同源 |
| `xUmt` | 32 字符 / raw 24B | 与 `data.riskControlInfo.umidToken` 及 `x-umt` 头同源 |

- `SecurityGuardEngine.normalizeGst()` 在 `-Dsg.long-wua-state=<path>` 时强制使用同源 `x-gst`，
  摆脱固定 `REAL_DEVICE_XGST`；`x-sign` / `x-sgext` 仍由 70102 现场按
  `c434 = MD5(a1 & x-mini-wua && x-sgext)` 重算，不套用抓包成品。
- `PureServerSignExport` 通过 `-Dexport.long-wua-state=config/long-wua-state.json` 打通；
  `tools/pure_server_login_test.py` 与 `tools/pure_server_smslogin_confirm.py` 由
  `PURE_LONG_WUA_STATE=config/long-wua-state.json` 启用。
- 验收（`C_pure_43569_longwua1`）：`miniLen=293 gstLen=60 fieldPatchCnt=1`，
  `200 / x-retcode=SUCCESS / x-aserver-sret=SUCCESS / smsSid=sm2_cz6axfj7xorektlg34dk2wwhm2wuixlh`，
  此前恒定的业务侧 `14100` 消失。

### 4.2 历史开放边界（已于 §5.22–§5.24 关闭）

- 293B 长 wua 同源态回放阶段曾遗留「从零生成 `M1g` eeid / 解析 `SGSAFETOKEN_IN` 二级解密 key」缺口；
  后续通过在线 `repTg/dt` 注册 + `Key20Deriver` 硬件派生 key20 + `0x118ef0` 原位 keyswap
  让原生 AVMP 自行消费 112B M1g 并产出 209B 长 wua，彻底取消真机状态文件回放。全过程见 §5.16–§5.24。

### 4.3 阶段相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | 70102 现场生成、系统属性注入 |
| `src/main/java/com/taobao/search/jni/TaobaoJni.java` | Build 指纹、DeviceInfo cmd、TIGA 补环境 |
| `config/pure-server-build.prop` | 纯服务端 Pixel 2 系统属性（196 键） |
| `tools/build_pure_server_env.py` | 生成纯服务端 build.prop |
| `docs/research/XSGEXT_ANALYSIS.md` | 与 `x-sgext` 同源采集的研究日志 |

## 5. 纯服务端「设备指纹 B」自产（2026-12-25）

按文章定性，`x-mini-wua` 是 SG native 生成的设备指纹 B —— 高熵 crypto blob，与 `x-sgext`（设备指纹 A）不同源。已落地 `tools/pure_long_wua_state.py`：

- 输入仅模拟设备画像（`config/pure-server-device.json` / `config/simulated-device.json`）与本地固化常量（`K=0x7658a4b8`、`ecf295`、`37871b9b...`、`e1cabae7...`），**不读真机抓包、rootfs、eeid、长 wua**；
- 确定性派生 133B `a_11_201_M1g...==_0_uc1-0-0-0` eeid、40B `derive_state40`、128B `sdfsd-0`/`x1`（`AES-CBC_DECRYPT(sdfsd-0)==x1` 自检通过）、293 字符 `x-mini-wua`（`'a'` + 218B = 10B 信封 + 13 AES 块）、285 字符 `riskWua`（`'FKr2_'` + 208B = 13 AES 块）、60 字符 `x-gst`（`33 3f ... 4d 40`）、32 字符 `x-umt`，熵均 ≈7.0；
- `LongWuaState.java` 新增 `eeid/sdfsd0/x1/state40` 访问器与 `isPureServerGenerated()`；`build_pure_server_data.py` 默认 `PURE_SELF_LONG_WUA=1` 自动生成本次模拟画像同源态。

### 5.1 真实网关 A/B（同号码 `<手机号>`、同出口、同分钟）

| 长 wua 来源 | 结果 |
|---|---|
| `config/pure-long-wua-state.json`（纯服务端自产结构同形高熵 blob） | `419 FAIL_SYS_USER_VALIDATE` |
| `config/long-wua-state.json`（真机同源长 wua 对照） | `200 SUCCESS + smsSid=sm2_u5hxl1knx9bv0vumxlroz69vhkt5x7mw` |

结论：网关对 293B 长 wua 做**密码学校验**，仅结构/长度/熵同形不足以通过；必须由 SG native 使用服务端认可的设备 B 密钥态真正加密产出。

### 5.2 Native 注入实验（`PureLongWuaNativeProbe.java`）

- guest 内存中替换 21 处 ASCII `009&...sdfsd-0` 为纯服务端自产密文后，`x-mini-wua` 头随输入变化（`asAStj24...` → `aNgQXkTe...`），证明 native 70102 确实消费该输入；
- 但产物仍为 101 字符短分支，且 `sdfsd-0` 128B 二进制密文在 guest 中未命中历史首字节 `131d911e784cf3f4`；
- 同时确认纯服务端 native 已自动向 `cdn.ynuf.aliapp.org/u6vr/g9m6/...` 与 `mum.alibabachengdun.com/repTg.json` 上报 3116B 加密设备面并拿到 `ck`/`dt`，说明硬件上报链路在服务端可达，剩余缺口是 `dt` → `.4jjd` eeid 缓存 → 长 wua 密钥索引的 AVMP 消费分支。

### 5.3 收敛下一步

1. 用 `-Dsg.trace.net=true` 的 `[SG_NET_CALLER]` 定位 `dt` 响应消费 PC，补齐 `dt → .4jjd` 缓存写入；
2. 或在 unidbg 确定性重放上沿 `x1 → x2 → 101B wua` 抽 AVMP PROG，把 `eeid` 作为显式输入扩展到 293B 长 wua。


### 5.4 续十：.4jjd 缓存物理格式与 dt 消费时序定界（2026-12-25 18:00）

**A. guest 内部 `009&2d0916bf` 态清点（`PureLongWuaDtProbe.scanInnerTokens`）**

`target/pure-long-wua-dt-probe4.log` 共命中 299 处，收敛为 3 种不同密文：

| 长度 | 密文体 | 位置/数量 | 备注 |
|---|---|---|---|
| 184 字符（base64 128B） | `009&2d0916bfWzz+Np6sme8Z+...` | `0x40669480..0x4066be80` ×23 | unidbg 重建的 SG_INNER_DATA 态，AES-CBC(K=37871b9b...) 解密非明文 |
| 76 字符（base64 48B） | `009&2d0916bf/9KHvMIk/Km1WhreNLOruVR57xPzfoApUNZ6QdVh1qG4JQJICVB74R81cJCevZJo` | `0x40c3a050..0x40c3a690` ×5 | 紧邻 `dt#0` 明文 `0x40c3b270` |
| 76 字符（base64 48B） | `009&2d0916bfYrK+LexysLgT2ywBm6wyW7GbLk4qjnIRR/DSX+NWCRv91nxoOHjwbHW1t6Fk3GXL` | `0x40c3a230..0x40c3a5f0` ×3 | 同上 |

两枚 48B 内部态与 `dt#0`（64 字符 / 48B raw）同处 `0x40c3a000..0x40c3b300` 页面，但 AES-CBC(K=37871b9b..., dt0/key/ck 派生密钥) 均不能建立等价关系。

**B. `dt` 消费时序（`PureLongWuaDtConsumerProbe.java` + `SecurityGuardEngine.probeDoCommand`）**

- `SG_NET_RESP_PROBE` 触发瞬间，响应尚未落入 guest（dt ascii/raw hits=0）；`dt#0` / `dt#1` 明文是在 JNI 返回后由 native 拷贝入 `0x40c3b270` / `0x41342cb3` / `0x41342f2f`；
- 在已落地地址挂 `ReadHook` 并复跑 `10101`：`ret=0`、未产生新硬件上报、无 `[DT_READ]`，说明 10101 在 native 侧幂等，`dt` 消费发生在**冷启动首次 init 窗口**，而非 70102 或 10101 重放窗口；
- 新增 `SecurityGuardEngine.probeDoCommand(cmd, DvmObject<?>[])` 与 `probeVm()` 仅供离线探针复跑命令，生产路径不调用。

**C. 真机 `.4jjd` 缓存物理格式（首次实测，`research/tools/frida_4jjd_dump.js` + `frida_eeid_attach.js`）**

冷启动 spawn 与运行中 attach 共取得 12 份 4096B 映射转储（`target/real-4jjd-attach/`、`target/real-4jjd-dumps/`）。`500b8afdc35b6609` 在本轮为空，真正有数据的是 `e323d605c54cd5dc` / `58f7ccda45595f8e` / `277f430ffd034a54`。记录格式已完全对齐：

```
magic(4B LE) | keyLen(4B LE) | dataLen(4B LE) | flags(4B LE) | key[keyLen] | data[dataLen]
```

- 解析出的 33 条唯一记录全部 `flags=0`、`keyLen ∈ {16,32,48}`、`dataLen ∈ {16,32,48,80,128,1488}`，字节偏移严格闭合（如 `e323...` 0x0/0x30/0x60/0x90/0xc0/0x120/0x720/0x750...）；
- 相同 `(magic, key)` 跨记录、跨进程重复（如 `0b232dda`↔`4de8380a...`、`7c74f77f`↔`ff2eb780...`、`44e47347`↔`18c662ee...`），说明 `magic` 是绑定 `key+data` 的确定性标签/校验，而非随机 ID；
- `.lock` 文件头部为索引/计数结构（如 `00000000 09000000 e0070000 6b71aeb5 08000000 b0070000 ...`）；
- 用已知 SG 密钥（`37871b9b...`、`e1cabae7...`、`F72kj&%8932dUE23`、FKr2/HHnB UUID、记录内 key 作 IV/密钥/被包裹密钥）解密 33 条记录未出现 `M1g`/`a_11_201`/`009&` 明文；运行中进程全内存 `a_11_201_M1g` 扫描 `eeidHits=0`，说明 eeid 仅在 70102 窗口临时解密到栈/寄存器，不常驻明文。

**D. 纯服务端 `.4jjd` 注入阴性对照**

把纯服务端自产 133B eeid ASCII 写入 `target/rootfs-pure-eeid/.../.4jjd/` 五个文件偏移 0，以 `-Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs-pure-eeid` 启动：`[SG_IO]` 确认 5 个文件均被 `oflags=655426` (O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC) 打开，但 guest 全内存 `eeid guest hits=0 / M1g guest hits=0`，`miniLen=101` 不变。结合 C 节可判定：**`.4jjd` 是结构化加密记录，不是明文 eeid 文件；此前按明文注入的假设错误**。

**E. 长短 wua 结构定量关系**

- 短 wua：101 字符 = `'a'` + 100 字符 base64 → 74B = 10B 信封（`??04??????????`，byte1 恒 `0x04`）+ 64B（4 AES 块）；
- 长 wua：293 字符 = `'a'` + 292 字符 base64 → 218B = 10B 信封（`900426...`）+ 208B（13 AES 块）；
- 差值 9 AES 块 = 144B，恰等于 133B `M1g` eeid + 11B PKCS#7 填充，与文章「**短 wua 算法 + eeid = 长 wua**」吻合。因此纯服务端只需让 native 在冷启动期获得正确格式的 `.4jjd` 加密 eeid 记录（或用自身 `dt` 派生同构记录），即可由现有 70102 直接产出 293B 长 wua，而不必重写整套 AVMP 加密。

**F. 下一步（收敛到唯一缺口）**

1. 在真机 70102 触发窗口用 Frida `MemoryAccessMonitor` 监控 `.4jjd` 映射读/写，抓 `M1g` 明文临时出现点与 `magic` 校验算法；
2. 由纯服务端自身 `dt#0`/`dt#1`（服务端对模拟硬件 3116B 上报的签发响应）按同格式生成 `.4jjd` 记录，回填 unidbg rootfs；
3. 验收 `miniLen=293` + `riskWua=285` + `x-gst=60` 由 native 同源产出，再用 `<手机号>` 发码（`SUCCESS + smsSid`）与登录态回归。


### 5.5 续十一：SGSAFETOKEN_IN 全字段对照与冷启动锁定定界（2026-12-25 19:20）

**A. 真机 `SGSAFETOKEN_IN` JSON 首次完整取得**

`research/tools/frida_70102_token_dump.js` 在真机 Java 层 `JNICLibrary.doCommandNative(70102, ...)` 返回瞬间扫 `"stid45-0"` 并 dump 4096B 上下文，落盘 `target/real-sgtoken.json`（8 字段）：

| 字段 | 真机长度/raw | 纯服务端 guest 长度/raw | 一致性 |
|---|---|---|---|
| `rck` | 76 / 48B | 76 / 48B | **完全一致**（`YrK+Lexy...`） |
| `mv` | 36 / 16B | 36 / 16B | **完全一致**（`knxJjHsx...`） |
| `tpkg` | 56 / 32B | 56 / 32B | **完全一致**（`OaOoScjv...`） |
| `probe` | 56 / 32B (`0nLfuy5v...`) | 56 / 32B (`56KgHYcg...`) | 不同 |
| `stid45-0` | 76 / 48B (`IkNJ1PEV...`) | 76 / 48B (`/9KHvMIk...`) | 不同（umt 绑定） |
| `sdfsd-0` | 184 / 128B (`v+RXLqL9...`) | 184 / 128B (`Wzz+Np6s...`) | 不同（eeid 绑定） |
| `rt_cdn_url0` | 76 / 48B，前缀 `009&2d0916bf` | 76 / 48B，前缀 `009&2d09cfcf` | 不同（密钥组标识） |
| `f3d46` / `56039_2` | 484 / 352B | 460 / 340B | 字段名与长度均不同 |

`AES-CBC_DECRYPT(K=IV=37871b9b91212f977bc064eb7dc297fb, sdfsd-0[12:])` 得 128B `x1=a2642e4f...`，其中无 `M1g` / `a_11_201` 明文；与 `SG_CFG_KEY` / `SG_SDFSDS_KEY` / `F72kj&%8932dUE23` 循环 XOR、以及与 582 个 token/`.4jjd` 128B 片段两两 XOR 均未还原明文，说明 `x2 = XOR(x1)` 是 AVMP 字节码内的自定义变换而非简单双缓冲异或。

**B. `.4jjd` 访问 PC 定界（只读、4 次）**

`research/tools/frida_70102_jjd_access.js` 用 `MemoryAccessMonitor` 监控真机 10 个 `rw-s` `.4jjd` 映射（5 组 `.bin` + `.lock`），70102 全程仅 4 次读、**0 次写**：

- `libsgmainso-6.8.260901.so+0x18d6b0` 读 `.lock` 偏移 0（`277f...` / `58f7...`）；
- `so+0x18bd04` 读 `277f430ffd034a54` 偏移 `0x50`；
- `so+0x17c584` 读 `58f7ccda45595f8e` 偏移 `0x949`（落在 magic=`44e47347`、kl=16、dl=128 的 128B 记录 data 内）；
- libc `memcpy`/`memmove`/`write`/`pwrite64` 对 `.4jjd` 命中 0。

`.lock` 头为 `(count, offset, size, crc32)` 索引结构，例如 `58f7...lock`: `00000000 1d000000 400a0000 72a6591d 1c000000 f0090000 208ec2d1`。`analyze_4jjd_magic.py` 对 44 条唯一 `(key,data)`、16 个唯一 key 检验 CRC32/Adler32/MD5/SHA256 等 15 种候选，**magic 与 key 一一对应但均不匹配常规哈希**，应为带 SG 内部盐的标签。

**C. 三项阴性对照 → 长/短分支在冷启动首次 init 锁定**

| 实验 | 操作 | `miniLen` |
|---|---|---|
| 真机 `.4jjd` 缓存回填 | `target/rootfs-jjd-real` 覆盖 5 组 4096B 真机 `.bin`/`.lock`，`[SG_IO]` 确认 4 组被 native 打开 | 101 |
| 70102 热替换 `sdfsd-0` | 24 处 184 字符 `009&2d0916bf...` 等长换为真机 `sdfsd-0` | 101 |
| 70102 热替换完整等长字段 | 4 个 `SGSAFETOKEN_IN` JSON 块 × 7 字段 = 28 处全量替换 `rck/mv/probe/sdfsd-0/tpkg/stid45-0/rt_cdn_url0` | 101 |
| 明文 eeid 注入 | 纯服务端 133B eeid ASCII 写入 `.4jjd` 偏移 0；guest 内 `a_11_201_` / `M1g` 命中 0 | 101 |

结论：70102 阶段只**消费**冷启动已锁定的分支态，热替换内存 JSON、`.4jjd` 文件或明文 eeid 均不能切换分支。

**D. eeid 明文零出现与硬件上报响应定界**

- `frida_70102_sdfsd.js` 在 70102 返回瞬间扫描 2025 个 ranges（含全部匿名堆/栈）得 `sdfsd` 命中 8、`eeidPre` 命中 0；
- `frida_70102_eeid_flow.js` hook libc `memcpy`/`memmove`，检查 32B–1024B 源/目标中的 `a_11_201_` 模式，70102 全程 `hits=0`；
- `PureLongWuaDtProbe` 加 `-Dprobe.dump.netresp=true` 完整 dump 服务端响应：`cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi` 返回 `{"ec":200,"ck":"<32hex>","dt":"<64字符/48B>"}`，`mum.alibabachengdun.com/repTg.json` 返回 `ck` + 492 字符 / 368B `dt`；响应内**不含** eeid / sdfsd / stid45 字段，eeid 由 native 用 `ck`/`dt` 本地派生。

**E. 收敛后的唯一工程缺口**

纯服务端已具备与真机同版本 `libsgmainso-6.8.260901.so`、完整 10101/70102 执行链、服务端真实签发的 `ck`/`dt#0`(48B)/`dt#1`(368B)、以及 `SGSAFETOKEN_IN` 同构 JSON（`rck`/`mv`/`tpkg` 已逐字节相同）。剩余缺口是：

> 冷启动首次 init 窗口内，把纯服务端 `ck`/`dt` 经 AVMP 白盒变换转成 `stid45-0` + `sdfsd-0` 的合法长态，使 native 直接产出 293B `x-mini-wua`、285B `riskWua`、44B `x-gst`、24B `x-umt`。

因此后续研究应集中在 **init 窗口的 `dt → stid45-0/sdfsd-0` AVMP 归约**，而非 70102 阶段内存 patch 或 `.4jjd` 文件替换。新增探针与工具：`research/tools/frida_70102_jjd_access.js`、`frida_70102_sdfsd.js`、`frida_70102_token_dump.js`、`frida_70102_eeid_flow.js`、`analyze_4jjd_magic.py`，以及 `PureLongWuaNativeProbe` 的 `-Dprobe.jjd.pc=true` / `-Dprobe.dump.token=true` / `-Dprobe.inject.real-token=<json>` 与 `PureLongWuaDtProbe` 的 `-Dprobe.dump.netresp=true`。


### 5.6 续十二：init 窗口 PC 定界与 .4jjd 只读/只写分界（2026-12-25 21:00）

**A. `PureLongWuaInitWindowProbe` 初化窗口 PC 直方图**

在 `SG_NET_RESP_PROBE` 收到 `repTg.json` 响应后开启指令窗口，按 `so+0x17d420 / 0x1827c0 / 0x182300 / 0x1827e0 / 0x182320 / 0x17d440` 热点范围统计（`target/pure-long-wua-init-window.log`）：

| PC | 命中次数 | 反汇编/调用者判定 |
|---|---|---|
| `so+0x17d420..0x17d440` | 25067 / 10737 | 通用小内存拷贝/校验，`lr=so+0x187608` |
| `so+0x1827c0..0x1827e0` | 22162 / 15828 | 通用缓冲工具，`lr=so+0x1867e4` |
| `so+0x182300..0x182320` | 18296 / 15221 | 同上 |
| `so+0x11b7c8 / 0x11b888 / 0x11ba74` | 0 | 文章标记 `x1` 消费区在 init 窗口未执行，仅 70102 阶段活跃 |
| `so+0x1518f0..0x151a1c`, `so+0x1ba770..0x1ba91c` | 响应瞬间命中 | HTTP 响应 JSON 解析/拷贝（x0=`0x405f5000` 含 `200|{"ec":200,"ck":...,"dt":...}`） |
| `so+0x1ba910 → so+0x468148` | 4 次读 | `memcpy` 内部字节拷贝；`SG_buffer_append(so+0x14dc40)` 逐 8B 读 `dt#1` raw 区（`lr=so+0x14dca4`） |

反汇编确认 `so+0x14dc40` 为 `SG_buffer_append(buf, src, len)`：`bl 0x14dcc0`（扩容）→ `bl 0x1ba910`（memcpy）→ `str [x20,#8]` 更新长度；其主要调用者为 `so+0x161be0`（设备面 zlib 解压数据追加）、`so+0x14e2d0`、`so+0x58edc`、`so+0x14df18`、`so+0x14e338`。响应后 6000 次热点回调内 `SG_buffer_append` 为 0 次调用，说明 `dt#1` 解析走独立栈/堆路径而非该 append 函数。

**B. `.4jjd` 写入分界（纯服务端只读 vs 真机冷启动写 `.lock`）**

- `SecurityGuardEngine.InodeSimpleFileIO` 新增 `-Dsg.trace.4jjd.write=true` 诊断（覆盖 `write(byte[])`）：`PureLongWuaNativeProbe` 以 `-Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs-jjd-real` 运行时，`[SG_IO] ROOTFS HIT` 确认 5 组 `.bin` + `.lock` 全部被 native 打开，但 `[JJD_WRITE]` **0 条** → 纯服务端 10101/70102 全程**只读不写 `.4jjd`**；
- 真机冷启动（force-stop + `frida_cold_4jjd_writer.py` spawn 70s）期间 `277f...lock` / `500b...lock` / `e323...lock` 的 mtime 更新至 20:58，但 libc `openat`/`write`/`pwrite64`/`memcpy`/`memmove` hook 命中 0 → 真机 SG 通过**直 syscall（`svc #0`）**绕过 libc 写 `.lock`，后续需 syscall 层或内核侧观测；
- 新增 `research/tools/frida_cold_4jjd_writer.js` / `.py`。

**C. 两项排除性 A/B**

| 变量 | 对照 | `rt_cdn_url0` 前缀 | `miniLen` |
|---|---|---|---|
| `SG_FAST_CONFIG` | 真机 `adb su base64` 253B vs 本地 rootfs 253B | 逐字节一致 | 排除 |
| `-Dsg.umid.adopt-ck=false` | 保留 24B 纯服务端 `profile.umt`（不采纳 16B `ck`） | 仍 `009&2d09cfcf` | 101（排除 umt 长度假设） |

真机 `009&2d0916bf` 与纯服务端 `009&2d09cfcf` 的 4 字节密钥组差异不由 `SG_FAST_CONFIG` 或 `umt` 长度决定，应来自冷启动期直 syscall 写入的 `.4jjd`/`.lock` 与 AVMP 状态共同派生的密钥索引。

**D. 下一步（唯一可执行路径）**

在 `DeterministicARM64SyscallHandler` / unidbg syscall 层记录 `.4jjd` 的 open+write 调用并比对真机直 syscall 写 `.lock` 的内容；或在真机用 Frida Stalker/instruction-level syscall hook 捕获 `.lock` 写入源缓冲，还原 `dt → .lock 索引 → 密钥组 16bf → 长 wua` 链路。

### 5.7 续十三：冷启动分支锁定的进一步排除与 <手机号> 复验（2026-12-25 22:00）

**A. 字段级 / 标签级 / 文件级黄金对照（均未切换 101→293）**

新增 `PureLongWuaRtCdnProbe.java`，在纯服务端 unidbg 冷启动完成后定位 guest `SGSAFETOKEN_IN` JSON 并做等长/插字段黄金对照：

| 对照 | 做法 | `miniLen` |
|---|---|---|
| baseline | `config/pure-server-device.json` 纯服务端设备态 | 101 |
| `-Dprobe.inject.real-rtcdn=target/real-sgtoken.json` | 把 guest 全部 22 处 `rt_cdn_url0`（76B）替换为真机 76B 值 | 101 |
| `-Dprobe.inject.real-f3d46=target/real-sgtoken.json` | 向 guest JSON 插入真机 484B `f3d46` 字段（23 处命中） | 101 |
| `-Dprobe.tag.swap=true` | guest 全内存 46 处 `009&2d09cfcf` → `009&2d0916bf` | 101 |
| `-Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs-avmp-real` | rootfs `SG_INNER_DATA_AVMP` 替换为真机 1620B 现行文件 | 101 |

其中 `PureLongWuaTokenOriginProbe.java` 挂钩 `SG_buffer_append(so+0x14dc40)` 与 `memcpy_leaf(so+0x1ba910)` 确认：`rt_cdn_url0`（76B）与 1740B 内层 JSON（含 `ut-uf-factors` / `move_count` / `swipe` / `yKey`）统一由 `so+0x14ef14 → so+0x14e2d0 → so+0x14dca4 → so+0x14df18` 链复制；`cfcf` 是**全局密钥组标签症状**，不是分支开关本身。

**B. 真机 `.4jjd` 写入观测**

- `research/tools/frida_all_svc_jjd.js`：全模块（`libsgmainso` / `libmain.so` / `libc.so` / `libmtop`）扫描 `svc #0` 并按 `x8` 过滤 openat/write/pwrite64/ftruncate/utimensat；实测 125s 冷启动期间 `.4jjd` 数据文件无写入，`500b...lock` 偶发 mtime 更新但无法稳定复现写入窗口；
- `research/tools/frida_svc_write_scan.js`：1098 处 libsgmainso `svc #0` + libc `write/pwrite64/ftruncate64`，180s 内 120 条 libc 写全部来自 `libjavacore.so`/`libc.so`（日志与资源），`libsgmainso` svc 写 0 条；
- `analyze_4jjd_magic.py` 追加 GF(2) 线性求解：`magic` 不满足 `crc32(key||salt4)` 或 `crc32(salt4||key)`（16 组方程无解），且与已知 SG 常量盐的 CRC32/MD5/SHA256 候选 0 匹配。

**C. <手机号> 真实网关 A/B 复验（同出口、同号码、同秒级窗口）**

| 标签 | 长 wua 来源 | HTTP | 结果 |
|---|---|---|---|
| `C_pure_selfb2` | `config/pure-long-wua-state.json`（纯服务端自产 293B） | 419 | `FAIL_SYS_USER_VALIDATE`，无 `smsSid` |
| `C_pure_refb2` | `config/long-wua-state.json`（真机同源态 293B） | 200 | `SUCCESS` + `smsSid=sm2_bfq9hnpvm7tbcaudxrgzm4deucnypvfx` |

结论进一步收敛：网关校验长 wua 密文本身与服务端已登记的 eeid 密钥态是否匹配，结构/长度/熵/信封/密钥组标签/字段集合层面的同形均不足以通过。纯服务端自产要闭环，必须让服务端模拟设备获得服务端签发的 eeid（或等价密钥态），这由冷启动 `dt → eeid` 归约与硬件登记态决定，而非 70102 阶段的任何可热替换字段。

### 5.8 续十四：全量真机文件态 / inode / 属性 / 实参回放仍为 101（2026-12-25 22:10）

为判定「冷启动锁定」究竟落在哪个输入层，构建逐层递增的黄金对照 rootfs 与实参，在 unidbg 中完整冷启动并复跑 70102：

| 层级 | 注入内容 | `miniLen` |
|---|---|---|
| L1 | 真机 `SG_INNER_DATA_AVMP` 1620B（native 成功解密并重写为 `75bd&TSSRyQJ7...`，解出完整真机 8 字段 token JSON，含 `f3d46` 与 `rt_cdn_url0=009&2d0916bf...`） | 101 |
| L2 | 真机 `app_SGLib` 6 个状态文件全量（`.c49493b420` 23960B、`SG_USER_DATA` 1676B、`.mwua` 101B、`SG_FAST_CONFIG` 253B、`.cd78eccde0` 1580B、`SG_INNER_DATA_AVMP` 1620B） | 101 |
| L3 | L2 + 真机 `.4jjd` 16 个文件全量（含 16384B `277f430ffd034a54`）+ `config/sglib-inodes-jjd.json` 34 条真机 inode（`[SG_IO] ROOTFS HIT` 确认 `.4jjd` 以真机 inode 6521291/6521824/6521825/6521827 等打开） | 101 |
| L4 | L3 + 真机 70102 原始实参（`target/70102-real-input.json`，`extendParas=openappkey=DEFAULT_AUTH`，`t=1798190900`，`requestId=7i6b2e2e`） | 101 |
| L5 | L4 + 真机 `getprop` 全量 1246 条系统属性（`config/real-getprop.prop`，`ro.boot.serialno=cb76b262`、`ro.build.fingerprint=google/tdgsi_arm64_ab/...`、`ro.product.model=TrebleDroid vanilla`） | 101 |

补充排除：70102 `arg2 useWua=true`（`-Dsg.use-wua-true=true`）仍为 101；真机 `doCommandNative` 70102 触发窗口无其它前置命令（仅 1 次 cmd=70102）。

**收敛结论**：长/短分支不由 `app_SGLib` 文件态、`.4jjd` 缓存、文件 inode、系统属性、70102 入参或 70102 阶段任何可热替换字段决定。真实分支判据位于 unidbg 未模拟的**硬件/内核/TEE 证明面**（或服务端对该硬件已签发的 eeid 密钥态）；因此纯服务端自产 293B 高熵 blob 结构虽完全同形，网关仍按已登记 eeid 校验返回 419。下一步若要继续突破，需从 SG 冷启动 syscall/硬件证明读取点（`/dev/block`、`/sys`、keymaster/keystore）定位分支判据，或让服务端模拟设备通过硬件登记拿到服务端签发的 eeid。

### 5.9 续十五：真机冷启动 `openat` 全集与 `/proc` 镜像排除（2026-12-25 22:15）

`research/tools/frida_cold_open_paths.js` 在真机冷启动 spawn 后挂钩 libsgmainso 1098 处 `svc #0`，按 x8=56/437 记录全部真机 SG native `openat`（唯一 trampoline `so+0x1a7380`），共 27 条：

- `/dev/urandom` ×2
- `.4jjd/28009282652775325187/8ddc58e4de928338` + `.lock`（`flags=0xa0042`，O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC）
- `.secshot_runtime/secshot_executor_v8.dex` ×3、`files/sp.lock` ×4
- `/proc/<pid>/maps`、`/proc/<pid>/status`、`/proc/<pid>/task/<tid>/status` ×12、`/proc/net/unix`
- `/apex/com.android.art/lib64/libart.so`

Luanch 窗口没有任何 `/dev/block`、`/sys`、keymaster/keystore 或 TEE 设备节点打开；环境判定集中在 `/proc/*` 与 `libart.so`。

新增 `-Dsg.proc.mirror=<dir>`（`SecurityGuardEngine`），把真机 `/proc/self/maps`、`/proc/self/status`、`/proc/self/task/self/status`、`/proc/net/unix` 镜像喂给 unidbg；与 L5 全量真机文件态/inode/属性/70102 实参叠加后（L6），`[SG_IO] PROC MIRROR HIT` 确认命中，`miniLen` 仍为 **101**。

**最终定界**：unidbg 内即使具备真机全量 `app_SGLib` + `.4jjd` + 真机 inode + 1246 条真机系统属性 + 真机 70102 原始入参 + 真机 `/proc` 镜像，仍只产出 101B 短 wua。长/短分支由 unidbg 未模拟的 native/运行时态（或服务端已登记 eeid 密钥态）决定，而非任何可回放文件、环境变量或 70102 入参。纯服务端结构同形自产（`config/pure-long-wua-state.json`）能生成 293B 高熵 blob，但网关按已登记 eeid 校验返回 `419 FAIL_SYS_USER_VALIDATE`。

### 5.10 续十六：字段级隔离与「x-mini-wua 独立服务端令牌」定性（2026-12-25 22:20）

此前 `C_pure_selfb2`（纯服务端自产长态 + 纯服务端画像）419 与 `C_pure_refb2`（真机长态 + 真机画像）200 之间同时变化了「长 wua 密文」与「设备身份」，无法单独归因。本轮以 `<手机号>` 同出口做严格单变量交叉 A/B，全部沿用 `config/pure-server-device.json` 模板、`PureServerSignExport` 现场重算 `x-sign`/`x-sgext`（`fieldPatchCnt=1`，`signLen=102 sgextLen=940 miniLen=293 gstLen=60`）：

| 标签 | 设备身份 | `x-mini-wua` | `riskWua` | `x-gst` | 结果 |
|---|---|---|---|---|---|
| `C_mix_selfwua_loginid` | 已通过网关的 `login-device` 身份 | 纯服务端自产 | 纯服务端自产 | 纯服务端自产 | 419 `FAIL_SYS_USER_VALIDATE` |
| `C_mix_realwua_loginid` | 同一 `login-device` 身份 | 真机 293B | 真机 285B | 真机 44B | **200 SUCCESS + smsSid** |
| `C_iso_A_realmini_realrisk_puregst` | 同一身份 | 真机 | 真机 | **纯服务端自产** | **200 SUCCESS + smsSid** |
| `C_iso_B_realmini_purerisk_realgst` | 同一身份 | 真机 | **纯服务端自产** | 真机 | **200 SUCCESS + smsSid** |
| `C_iso_C_puremini_realrisk_realgst` | 同一身份 | **纯服务端自产** | 真机 | 真机 | 419 `FAIL_SYS_USER_VALIDATE` |
| `C_mix_pureid_realmini` | **全新纯服务端随机身份**（`utdid/deviceId/umt` 全随机） | 真机 293B | 真机 285B | 真机 44B | **200 SUCCESS + smsSid** |

三条硬结论：

1. **唯一密码学校验点是 `x-mini-wua` 本体**：`x-gst` 与 `data.riskControlInfo.wua` 换成纯服务端自产（`tools/pure_long_wua_state.py` 的 `make_x_gst` / `make_risk_wua`）均 200 通过；只有替换 `x-mini-wua` 为人造密文才 419。
2. **`x-mini-wua` 是服务端签发的独立设备令牌，不与 `utdid/deviceId/umt` 绑定**：换全新纯服务端随机身份仍能带着真机 293B 长 wua 通过网关；且该令牌跨 6 小时（x-t `1798186558` → `1798208394`）复用仍有效，是持久化 eeid 加密 blob，而非一次性时间戳签名。
3. **纯服务端自产要闭环，等价于让 SG native 通过服务端硬件登记获得合法 eeid（或等价长 wua 密文）**，而不是伪造结构同形高熵 blob；`x-gst` / `riskWua` 侧已无剩余缺口。

同步修正：`tools/pure_server_login_test.py` 新增 `PURE_FRESH=0`，保留 `config/simulated-device.json` 当前画像用于受控单变量 A/B；新增交叉诊断态 `config/pure-crossmix-*.json` 仅作归因，不作为最终运行依赖。

### 5.11 续十七：硬件上报双向 AES 链、`dt` 配置定性与 repTd BCU 补环境缺口（2026-12-25 23:20）

**1. `SG_NET_REQ_OVERRIDE` 接线与受控发包**

`TaobaoJni.httpBridge()` 在 `SG_NET_REQ_PROBE` 之后、真实 POST 之前应用 `SG_NET_REQ_OVERRIDE`（要求等长替换，默认 null 零开销）；新增 `PureLongWuaHwBodyOverrideProbe` 与 `tools/gen_hw_report_variant.py`（等长改明文 → `zlib.compress(6)` → PKCS#7 → `AES-CBC(K=IV=48c2dce0af8d070aa7223587327c4d15)` → base64 3116B，逐字节回验）。

四组单变量/组合 A/B（`mum.alibabachengdun.com/repTg.json` 响应 `dt` 原始长度）：

| 变体 | `ck` | `dt` raw | `miniLen` |
|---|---|---|---|
| baseline（未替换） | `cb3aa0207892c79476c028bb42d2441f` | 368B | 101 |
| `model=Pixel 7 XL` | `fb70c4db42ff4cc348edffb0c6534dd8` | 368B | 101 |
| `e1011=400018` | `e9b9adb2154307a68cc113f5528eec28` | 736B (+368) | 101 |
| `bp=234008` | `3ecf2ba0d79e822fe3b0f95c323387c3` | 464B (+96) | 101 |
| 三者组合 | `81853411a212a2b266e2dc46ef7681a7` | 816B (+448) | 101 |

**2. `dt` 定性：服务端加密配置包，不是设备令牌**

`dt` 与硬件上报体**使用同一把双向 AES 密钥** `48c2dce0af8d070aa7223587327c4d15`（K=IV，CBC），解密后 100% 可打印 JSON：

- `ynuf` 48B `dt` → `{"cfgExt":{"dly":0,"intl":0,"upd":1}}`
- `mum` 368B `dt` → `{"bcu":[{...,"url":"http://cdn.ynuf.aliapp.org/b57i/pf0q/pbl3/uCkJ/25383_WSv657pEZ9_20261210012817.jpg","md5":"D80DA8512451CEB9A409414A6DA292B8"}],"cdnScriptUrl":".../u6vr/g9m6/1gkepoi","tiga":{"a":[],"b":[]}}`
- `mum` 736B `dt` 额外含 `cfg.e1011`（`v=400021`），其 `type1` 正是 guest 内存中的因子表 `{"k":"123e","s":"cecf"},{"k":"72da","s":"9e38"},…`；464B/816B 额外含 `cfg.bp`（`v=234004`）。

即 **`cecf` 因子表来自服务端全局 `e1011 v400021` 配置**。`e1011` 版本扫描（`000000/400000/400022/400030/400099/999999`）始终只签回 `400021` 或空，`cs` 12 个开关位（`grey/dsh/fse/mua/cp/dyn_upd/bcupdate/chc/apm_sample/utcb/Asdl/Asfl` 0→1）均令 `cfg` 变空；BCU 资源 `target/bcu-config.bin`（279172B，MD5 与 `dt` 一致）解压后为 485120B 字节码，不含 `16bf/cecf/e1011/M1g`。因此 `dt` 配置服务不签发 eeid，也不会改变 70102 的 `miniLen`。

**3. `repTd.json?e=2055` 与 libandroid.so 补环境缺口**

`PureLongWuaHwCipherProbe` 捕获到 `https://umdc.alibabachengdun.com/repTd.json?...&e=2055`，472B base64 体用同一把 `48c2...` 解密 + zlib 得 500B 明文：

```json
{"bcu":{"failed_tasks":[{"biz_id":"3c0dd530424f13ecb4a21a96f59485fe","biz_ver":201,"error":4003,"error_msg":"ALooper_acquire"}]}, "bi":{...}, "ct":{...}}
```

根因是 unidbg `AndroidResolver(23)` 无 `libandroid.so`，SG BCU 脚本 `dlopen`/`dlsym` 失败。新增 `tools/build_libandroid_shim.py`（手写 ARM64 ELF64 shim）验证 `jelf` 可解析符号，但 unidbg 的 `dlsym` 仍失败；改用 `VirtualModule` + `Arm64Svc` 注册（`SecurityGuardEngine`，`-Dsg.libandroid.virtual=true` 默认关闭）后成功消除缺失，并沿 `failed_tasks.error_msg` 逐级暴露出真实的 NDK 符号依赖链：

`ALooper_acquire` → `ASensorEventQueue_disableSensor` → `enableSensor` → `getEvents` → `setEventRate` → `ASensorManager_createEventQueue` → `destroyEventQueue` → `ASensorManager_getDefaultSensor`

当前稳定集合（19 个 `ALooper_*`/`AInputQueue_*`/`ASensorEventQueue_*`/`ASensorManager_*` 桩符号）可把 `repTd` 报错推进到 `ASensorManager_getDefaultSensor`；补上该符号后（无论返回 0 还是非空 dummy sensor 指针）BCU 线程进入阻塞/循环，探针超时，故保持 opt-in 且不含该符号。生产链路默认不受影响，`mvn -q -o test` 全通过。

**4. 仍缺 eeid 签发源**

`target/inner-default.log` 证实纯服务端 guest 内 `SG_INNER_DATA_AVMP` 已构造出 `009&2d0916bf...`（`sdfsd-0`/`stid45-0`/`rck`/`mv`/`probe`/`56039_2`）、`SGTMAGIC`、`SGSAFETOKEN_IN`，且 `{"api_max":33,"switch":{...,"sgkveeid":1,"ubw_on":1,"wuamod":1,...}}` 开关已开，但 `M1g=0`（真机为 133B `M1g` eeid）。因此长 wua 缺的是**服务端/AVMP 签发的 `M1g` eeid**，而非 `16bf` 因子表、BCU 配置或硬件上报加密链。

### 5.12 续十八：M1g eeid 签发源直接实验与「端点字符串未解析」定界（2026-12-26 05:20）

上一轮收敛到「AVMP 的 UMID/eeid 签发分支」。本轮用五组直接实验把 `M1g` 缺口从「字段/开关/配置」彻底排除到「签发分支根本未进入」。

**1. 完整硬件字段变体（`tools/gen_hw_report_eeid_variant.py`）**

`tools/gen_hw_report_eeid_variant.py` 在 `target/pure-hw-report-plain.json`（5064B）的 `ct` 中注入文章给出的 20 个四位哈希硬件字段（`403e/aaca/b07c/2b23/2b09/f471/b8c8/f31c/0048/1090/79c0/aaa0/a2c2/1462/f02e/fd52/8fdc/1cdb/3b0a/0864/a506`），生成 `target/hw-var-eeid.b64`（3500B，明文 5642B，roundtrip OK）。`TaobaoJni.SG_NET_REQ_OVERRIDE` 长度限制放宽为 `> 0`，`PureLongWuaHwBodyOverrideProbe` 去掉等长断言后发包：

- `ynuf` 响应 `ck=e8cf1aa0fec14bde358195a46e099809`，`dt` 122B → `{"cfgExt":{"dly":0,"intl":0,"upd":1}}`
- `mum` 响应 `dt` 550B → `{"bcu":[...],"cdnScriptUrl":".../u6vr/g9m6/1gkepoi","tiga":{"a":[],"b":[]}}`
- `miniLen=101`，无任何新端点、无 eeid/rmdata/token 字段。

将 `cs.gs_uri` 从 `0` 改为 `400001`（`target/hw-var-gsuri.b64`）后结果同构：`ck=edc1d2b96132e472484fb63277d142d0`，`miniLen=101`。即硬件面上报不签发 eeid。

**2. `10502` 动态存储注入无效（`PureLongWuaEeidInjectProbe`）**

用 `engine.putDynamicString(key, value)`（`doCommand(10502, {5,"LString",false,key,value})`）向 7 个候选键 `sdfsd / sdfsd-0 / eeid_0 / eeid_1 / eeid / rt_undef_key0 / stid45-0` 注入真机 133B `a_11_201_M1g...` eeid 及其 112B 内层 base64：全部 `ret=1`，`miniLen=101`，注入后全内存 `M1g=0`。说明 `10502` 写入的动态数据_store 不是 70102 读取的 `SG_INNER_DATA` 容器。

**3. 本地开关表全量翻转（`PureLongWuaSwitchPatchProbe`）**

定位 guest 内完整本地开关 JSON：
`{"api_max":33,"switch":{"ctv":1,"r_1_1":0,"fdaop":0,"pni":1,"reidm":0,"ush":1,"uti":1,"wuamod":1,"rc":1,"r_8_7":1,"sgkveeid":1,"ubw_on":1,"r_10_5":0,"r_36_1":35,"r_1_16":0,"r_66_2":1,"ur":1,"r_66_3":1,"sg029_1":1,"gtdaop":0,"sg029_0":1,"gpsd":0}}`

21 个开关逐一 0↔1 翻转后重跑 70102，`miniLen` 恒为 101。唯一新增行为是 `reidm=1 + r_1_1=1 + r_10_5=1` 组合触发 `https://umdc.alibabachengdun.com/sg/data.json?evt=9000`（2816B~2860B 体），服务端先返 400 再回落静态配置 `{"app":"wb_sc_int_res_k1","payload":"...","timestamp":1528871433295}`，与 eeid 无关。

**4. UMID 初始化链（`PureLongWuaUmidInitProbe`）**

调用 `engine.initUmidAndGetToken(0, "acs.m.taobao.com")`（`22303` + `22301` + `22302` SVC 截获）得到 32 字符 `ck` 派生 token，但 `M1g=0`、`miniLen=101`、未触发 `us-ummt` / `repEd`。

**5. 端点字符串「已解密但从未被解析」定界（`PureLongWuaUmmtWatchProbe`）**

冷启动解密后的运行时字符串池确实包含 `us-ummt.alibaba.com`（`0x41b42f85`）、`repEd`（`0x41b41c17`）、`rmdata`（`0x41b43311`）、`eeid_%d`（`0x4102fff9`）、`gs_uri`（`0x4150d935`）——对应 UMID/eeid 签发端点簇；但：

- 对这 7 个字符串地址挂 `ReadHook` 后重跑 70102：`us-ummt.alibaba.com` / `repEd` / `rmdata` / `gs_uri` **0 次读取**，仅 `eeid_%d` 有 2 次 libc 字符串操作读取；
- 全内存扫描指向 `0x41b42f85` 的 8 字节指针 = **0 处**，端点字符串从未被装填进活跃字符串指针表；
- `PureLongWuaUmmtWatchProbe -Dummt.cmds=10000-10110` 批量命令探测也未触发任何 `us-ummt` 读取。

**结论**：纯服务端 guest 的 `M1g` 缺口不是配置、硬件字段、开关、动态存储或 `dt` 下发问题，而是 **UMID/eeid 签发端点分支在整个冷启动 + 70102 生命周期内从未被激活**；`eeid_%d` 只在 70102 被用作读缓存键，缓存为空故走 64B 短正文。要闭环纯服务端长 wua，必须找到激活该签发分支的 native 入口（使其向 `us-ummt.alibaba.com` / `repEd` 完成一次真实 UMID/eeid 握手），或等价复现服务端签发的 `M1g` 凭据；仅靠结构同形高熵 blob 已由 `C_pure_selfb2` 证伪（419）。

新增探针/工具：`tools/gen_hw_report_eeid_variant.py`（扩展 `--set path=value` / `--no-hw`）、`PureLongWuaEeidInjectProbe`、`PureLongWuaSwitchPatchProbe`、`PureLongWuaUmmtWatchProbe`、`PureLongWuaUmidInitProbe`；`mvn -q -o test-compile` 通过。

### 5.13 续十九：SG 插件 DEX 命令号全表反编译与 eeid 分支未加载定界（2026-12-26 05:40）

**1. 插件 DEX 反编译（`research/tools/dex_umid_cmd.py`）**

自行实现 DEX `class_data_item` + Dalvik 指令长度表解析，直接从 `target/classes/native/arm64-v8a/libsgmain.so` 内 `classes.dex` 反编译出 SG 完整 `doCommand` 命令号表（`research/dex-umid-calls.log`，共 62 个五位命令号）。`DeviceSecuritySDKImpl` 四个 UMID 命令的精确语义：

| 命令 | Java 方法 | 入参 | 语义 |
|---|---|---|---|
| `22303` | `setOnlineHostNative` | `[host]` | 设置 token 下发 host，`OnlineHost.GENERAL=ynuf.aliapp.org` |
| `22301` | `initUMIDNative` | `[env]` | initUMID，native 生成/从服务端拉 token |
| `22302` | `getSecurityTokenNative` | `[env, flag]` | 读 token（32/24 位） |
| `22304` | `resetClientDataNative` | `[env]` | **重置客户端数据，不可用于签发** |

其余命令号按段：`10401/10501-10503/10601-10605/10901/11601/11901/12101-12102/12801/13204/13426/13501/13701/13801-13823`；`20101-20113/20401/20801-20803/21361`；`70101-70103/70501-70507/70602-70603/70902/71101/71501`。

**2. 命令号全表探测（`PureLongWuaCmdCatalogProbe`）**

对上述 62 个命令逐一 `probeDoCommand` 并挂 `ReadHook` 监控 `us-ummt.alibaba.com` / `repEd` / `rmdata` / `eeid_%d`，同时全内存计数 `M1g`：全部 `dUmmt=0 dRepEd=0 dRmdata=0 dEeidKey=0 M1g=0`，无一命中 eeid 签发分支。

**3. 修正 `22303` OnlineHost 复验（`PureLongWuaUmidInitProbe`）**

改用文档确认的 `OnlineHost.GENERAL=ynuf.aliapp.org`（含 `https://` 与 `mum.m.taobao.com` 变体）重跑 `22303 → 22301 → 22302`：均返回 32 字符服务端 `ck` 派生 token，`M1g=0`、`miniLen=101`，端点字符串 0 次读取。

**4. 决定性定界：AVMP 字节码未加载 eeid 分支**

运行时字符串数据段基址固定 `0x41b40000`，`us-ummt.alibaba.com` 固定偏移 `0x2f85`、`repEd` `0x1c17`、`rmdata` `0x3311`。全 guest 内存（0x40000000–0x42400000）扫描这四个 32-bit LE 偏移 immediate：

- `0x2f85`（us-ummt）：**0 处**
- `0x1c17`（repEd）：**0 处**
- `0x3311`（rmdata）：8 处均为随机数据巧合

即**不是「分支条件为假」，而是引用 eeid 签发端点的 AVMP 字节码在纯服务端 guest 中根本未被解密/加载**；字符串常量池已解密，但对应指令流不在当前加载的 AVMP 段中。这解释了为何先前 L1–L6 全量真机文件/inode/属性/实参回放、硬件字段注入、开关翻转、命令号全表探测都无法把 `miniLen` 从 101 切到 293。

**结论与下一步**：纯服务端自产长 wua 的剩余缺口是「加载/激活包含 `us-ummt`/`repEd` 偏移的 AVMP 字节码段」——需定位该字节码段的解密与加载入口（或其在真机冷启动期由哪条命令/配置文件触发加载）。在此之前，任何本地伪造的高熵 293B blob 都会被网关判 `419`。

新增：`research/tools/dex_umid_cmd.py`、`research/dex-umid-calls.log`、`PureLongWuaCmdCatalogProbe`、`PureLongWuaSwitchPatchProbe`、`PureLongWuaUmmtWatchProbe`（扩展 `-Dummt.scan.off=true`）、`PureLongWuaUmidInitProbe`（扩展 `-Dumid.host`）；`mvn -q -o test-compile` 通过。

### 5.14 续二十：AVMP 字节码字符串偏移引用谱与 eeid 分支未加载实证（2026-12-26 06:25）

**1. 字符串段与字节码区结构**

`0x41b40000` 为运行期解密的 AVMP 数据段（每次运行基址固定，内部字符串偏移固定）：`0x0..0xb3b` 为 AVMP 字节码/表头，明文字符串自 `0xb3c` 起。关键字符串偏移：

| 字符串 | 段内偏移 |
|---|---|
| `cs`（活跃引用对照） | `0xb3c` |
| `repEd` | `0x1c17` / `0x2f7f` |
| `gs_uri` | `0x2f67` |
| `eeid_%d` | `0x2f77` |
| `us-ummt.alibaba.com` | `0x2f85` |
| `rmdata` / `e1011` | `0x3311` / `0x3320` |

已识别两段已加载 AVMP 字节码区：`0x40c21000..0x40c23000`、`0x4101f000..0x41021000`（两区在 `0x40c21538` / `0x4101f538` 处均出现 `3c0b0000` = `0x0b3c`/`0x0b40` 与 `400b0000` = `0x0b40` 等字符串偏移 immediate 指令流）。

**2. 引用谱实证（`PureLongWuaAvmpLoadProbe`）**

- 全 guest（0x40000000–0x42400000）按「字符串起始偏移」（`seg[v-1]==0 && seg[v]!=0`）过滤统计 4-byte LE immediate：共 **477 个不同字符串偏移被已加载代码引用**；`0x2f85`（us-ummt）、`0x1c17`/`0x2f7f`（repEd）、`0x2f67`（gs_uri）、`0x2f77`（eeid_%d）、`0x3320`（e1011）均**不在引用谱内**。
- 在两段已加载 AVMP 字节码区精确计数：对照 `0xb3c` 各 1 次；`0x2f85 / 0x1c17 / 0x2f67 / 0x2f7f / 0x3311 / 0x3320` **全部 0 次**。

结合 §5.13 的 62 命令号全表探测（全 0 命中），结论从「分支未进入」进一步收紧为：**当前纯服务端 guest 加载的是不含 UMID/eeid 签发指令的 AVMP 字节码变体**；字符串常量池虽已整体解密，但签发端点偏移从未被任何已加载指令引用。

**3. 字节码段写入链**

`-Davmp.trace.write=true` 追踪 `0x40c21000/0x4101f000/0x41b40000` 的冷启动写入：初始化清零来自 libc `memset`（`lr=so+0x114ca4 / so+0x114d14`，该段为强混淆的自修改/常量解密函数）；后续数据段构造全部由 AVMP 解释器 `so+0x17xxxx–so+0x18xxxx` 完成，`lr=0x40038740`（`so+0x38740` 为 32-bit 数对数据表，属控制流扁平化的伪装返回地址，不能按常规 LR 回溯调用者）。

**4. 下一步方向**

需定位的是「**选择哪份 AVMP 字节码变体加载**」的分发点：即 `dt`/本地配置中决定加载含 `0x2f85`/`0x1c17` 偏移的字节码段的开关，或真机冷启动期由哪条外部命令/配置把该变体解密进 guest。在此之前，任何本地伪造 293B 高熵 blob 均无法通过网关（`419`）。

新增/扩展：`PureLongWuaAvmpLoadProbe`（`-Davmp.trace.write=true` 可选）、`target/avmpld5.log`；`mvn -q -o test-compile` 通过。

### 5.15 续二十一：Frida 17 Java 桥修复、真机冷启动协议与 eeid 存在性重新定界（2026-12-26 07:45）

**1. Frida 17 Java 桥修复（观察工具链）**

Frida 17.16.4 Python 绑定不再自动注入 `Java` 全局，导致此前所有 Java 层 hook 报 `ReferenceError: 'Java' is not defined`。解决：`npm install frida-java-bridge@7.0.1 buffer` + esbuild 打包为 IIFE（`research/frida-bridge/java-bridge.js`，464KB，末尾赋值 `globalThis.Java`），`research/tools/run_reped_native.py` 在检测到 `Java.` 时前置拼接到同一脚本。验证 `typeof Java=object`、`Java.perform OK`、`MtopRequest` 可加载。

**2. 真机冷启动 `mtop.alibaba.cro.umid.reped` 未调用**

`research/tools/frida_umid_reped.js` hook `MtopRequest.setApiName/setData` 90s：仅 10 个常规 MTOP API，无 `umid.reped`。因此 `repEd` MTOP 不是本版本 Android 10.69.0 的 eeid 签发通道；此前 `mum.alibabachengdun.net/repEd.json?` 仅存在于 SO 字符串池，非本真机冷启动激活端点。

**3. 真机冷启动网络/命令序列实证**

- `research/tools/frida_reped_java_full.js` 捕获 URL 序列：`cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi`、`mum-init.alibabachengdun.com/repTg.json?...&sv=142`、`umdc.alibabachengdun.com/repTd.json?e=2040`、`umdc.../repTd.json?...&e=2052`、多个 `cdn.ynuf.aliapp.org/u6vr/59vz/*` 配置。
- `research/tools/frida_cold_ssl_both.js` / `frida_cold_ssl_all_read.js` 重组 chunked + gzip 响应：`target/cold-muminit-plain.bin`（25938B JSON `ck/dt/ec`），`dt` 用 `48c2dce0af8d070aa7223587327c4d15` CBC 解出 19404B 配置（`target/cold-muminit-dt-plain.json`）：`bcu(full_8, bizver=87, deployid=374, bizid=00bb9e159cdb77cfb59b600a92febf41)`、`cdnScriptUrl`、`cfg`（含 `RConfig` 21 开关、`sgkveeid=1`）、`tiga`。无 `M1g`/`eeid`/`rmdata`/`repEd`。
- `research/tools/frida_cmd_cold.js` 捕获 60 条 `doCommandNative`：关键 `11153`（外部开关 116/127/128/130）、`13701`（HTTP 响应回报）、`22301/22302`（UMID init，32 字符 umt）、`11154`（16B token）、`20102`（wua 生成）、`70102`。`target/real-cmd11153.json` 为完整 11153 配置。

**4. 纯服务端逐项回放全部阴性**

- `PureLongWuaCmd11153Probe`：11153 FULL/116/127/128/130/116+127 均 `ret=true`、`miniLen=101`、`M1g=0`。
- `PureLongWuaColdCmdProbe`：按真机序列回放 10103/13702/10602/13805/11153/11155/11154/10107/10401/13204/20102/22301/22302/13701，`miniLen=101`、`M1g=0`。
- `TaobaoJni.SG_NET_RESP_OVERRIDE`（新接口）+ `PureLongWuaDtFullProbe`：把完整 19KB `dt` 配置包喂给纯服务端 native，`miniLen=101`、`M1g=0`。
- 硬件明文全字段 diff（真机 2156B 密文 vs 纯服务端 3116B）：`bi.sv` 142 vs 144、`ct.asv/rls/umt/utdid/model/manufacturer`、`cs` 5 键、`bcu.local_tasks` 配置版本集不同；把纯服务端 `bi.sv` 改 142 后 `repTg.json` 仍只回 `{"cdnScriptUrl":...}` 64B 配置，说明服务端按设备身份而非 `sv` 决定配置粒度。

**5. eeid 存在性重新定界（关键修正）**

- `research/tools/frida_trigger_70102.js` + `frida_find_eeid2.js`：真机**冷启动（清空 app_SGLib）**即可从零产出 **241 字符** `x-mini-wua`（`a`+240 base64，178B raw），全程无 `repEd.json` 调用；热启动同样 241 字符。触发 70102 时对 4812 个可读内存段扫描 `a_11_201_M1g` / `M1g` / `eeid_` 明文，**0 命中**；`AES_cbc_encrypt` hook 0 命中（SG 使用自带白盒 AES）。
- 因此 §5.12–§5.14 中「必须从 `repEd` 获取 `M1g` eeid 才能产长 wua」的假设需要修正为真机 10.69.0 上有**另一条不暴露 `M1g` 明文的本地/服务端态增长路径**（101 → 209 → 241 字符，对应冷启动 `mum-init` 到 `repTd e=2052` 期间的状态累积）；293 字符 H3 样本对应更完整态。纯服务端的核心缺口仍是这段代码/状态，而非简单缺少 `repEd` 请求。
- `PureLongWuaAvmpRefProbe`（`target/avmpref.log`）修正 §5.14 引用谱细节：`us-ummt(0x2f85)`、`repEd(0x1c17/0x2f7f)`、`gs_uri(0x2f67)`、`eeid_%d(0x2f77)`、`e1011(0x3320)` 全 guest 4-byte immediate 引用 **0 次**；但 `rmdata(0x3311)` 8 次、`0x3318/0x331a/0x331c` 24/24/10 次，说明部分 eeid 消费侧字符串偏移已被加载指令引用，签发侧偏移未被引用。

**6. 下一步（收敛）**

不再追 `repEd`/`M1g` 明文；改为直接对比真机 241 字符 wua 与纯服务端 101 字符 wua 的 **AES 加密前明文结构**（hook SG 白盒 AES 入口或 AVMP 解释器 `so+0x11b888/0x11ba74` 消费点），定位冷启动 `mum-init → repTd` 期间被写入的额外 104B 状态属于哪个字段，再在纯服务端自产该状态。

新增/扩展：`research/frida-bridge/java-bridge.js`、`research/tools/run_reped_native.py`、`frida_umid_reped.js`、`frida_reped_java_full.js`、`frida_cold_ssl_both.js`、`frida_cold_ssl_all_read.js`、`frida_cmd_cold.js`、`frida_trigger_70102.js`、`frida_find_eeid2.js`、`frida_aes_plaintext.js`、`PureLongWuaCmd11153Probe`、`PureLongWuaColdCmdProbe`、`PureLongWuaDtFullProbe`、`PureLongWua20102Probe`、`PureLongWuaAvmpRefProbe`、`TaobaoJni.SG_NET_RESP_OVERRIDE`；`mvn -q -o test-compile` 通过。

---

## §5.16 wua 明文增长点定位与 gzip/dT 闭环修正（2026-12-26）

**1. 白盒 AES 关键函数定界（纯服务端 Unicorn 反汇编 + 挂钩实证）**

- `so+0x11b7c8` 并非用户数据加密函数，而是 **白盒 AES T-table 初始化**：入口 `x1=0x40667780` 为 16B 种子 `e1cabae7949f129ba6e79faddebc8ce5`，`so+0x11b808..0x11b82c` 生成 GF(2^8) S-box（多项式 `0x1b`），`so+0x11b888` 生成 T-table，`so+0x11ba74` 做 4 路列变换；`0x2fdd00` 为一次性初始化标志。
- `so+0x1193b8` 是 **白盒分组加密/派生封装**（`x0=out, x1=in, w2=len`，`bl 0x11b7c8` 懒初始化）。`PureLongWuaCipherInProbe`（`target/cipin.log`，164 次命中）实测其输入全为密钥/配置串的 16B 块：
  - `1fcfe8c58319e2b91e02f7ee532b93ab`（70 次，主白盒密钥）
  - ASCII `86e101cb117e3c55`（38 次）、`37871b9b91212f977bc064eb7dc297fb`（28 次）、`48c2dce0af8d070aa7223587327c4d15`（4 次）、`6ed874de9e481032`（4 次）、`F72kj&%8932dUE23`（2 次）、`e1cabae7949f129ba6e79faddebc8ce5`（2 次）。
  - 结论：SG whitebox 对部分密钥使用 **ASCII 十六进制串（32B / 16B）** 而非 `bytes.fromhex` 原始 16B，这与 `tools/pure_long_wua_state.py` 的假设不同。

**2. 101B wua base64 写出链定位**

- `PureLongWuaBase64SrcProbe`（`target/b64src3.log`）与 `PureLongWuaB64WriteProbe`（`target/b64w2.log`）：`so+0x14dca0` 与 `so+0x14ef10` 是 SG 字符串缓冲追加的 `memcpy` 调用点，`x1` 即长度为 101 的 base64 wua 源缓冲；随后由 `so+0x468148..0x4682bc` 8B 拷贝链写入 HashMap 值缓冲。
- `PureLongWuaStrbHistProbe`（`target/strbh.log`）：单字节 base64 写 PC 直方图 distinct=32，最高 `so+0x141c9c`(16692)、`0x18e060`(4165)、`0x13efa0`(1548)、`0x11b614`(1176，集中在 `0x415b8013..0x415b8459` 的 0x446B 窄区)，为 AVMP 解释器写点而非独立 base64 编码器。
- 在 `0x14dca0` 命中瞬间扫描 `x1 ±0x4000` 页与 `sp..sp+0x800` 栈指针，均未找到 74B 原始密文连续块（`RAW_AT` 0 命中）：原始密文是栈内短生命期或经 AVMP 直接流式编码，写 base64 时已不可见。
- 用 `target/sg-aes-keys.txt` + ASCII/raw 16/32B 全组合对 101B(64B 正文)、241B(178B/168B)、293B(218B/208B) 做 AES-CBC/ECB 解密，均无明文命中 → 长度/熵同形方案 `419` 的根因得到进一步解释：网关校验的是白盒密钥派生后的真实密文。

**3. `TaobaoJni.httpBridge` gzip 响应解码缺陷修复（重要）**

- 真机 `repTg.json` 响应为 chunked+gzip，Java 层 `sendReportBridge` 返回解压后的 JSON 字符串（25938B）。原 `httpBridge` 直接 `new String(out.toByteArray(), UTF_8)`，把 gzip 二进制破坏为 U+FFFD，导致 SG native 永远拿不到完整 `dt`。
- 已修复：检测 `1f 8b` magic 时用 `GZIPInputStream` 解压后再转 UTF-8，并记录 `gzip 响应已解压 X -> Y bytes`。
- 新增 `TaobaoJni.SG_NET_HEADER_PROBE` / `SG_NET_HEADER_OVERRIDE` 与 `PureLongWuaRepTgHeaderProbe`（`target/rth-*.log`），把真机 `repTg.json` 头/体提取到 `target/real-reptg-headers.json` / `target/real-reptg-body.txt` 做 A/B：
  - `none`：纯服务端 101B wua 头 + 纯服务端体 → 550B 响应（最小 `dt`）；
  - `headers`：真机头（含 293B wua）+ 纯服务端体 → 550B；
  - `both`：真机头 + 真机 2200B 体 → **19680B gzip → 25938B JSON**，与真机 `target/cold-muminit-plain.bin` 逐字节同长。
- 即使纯服务端拿到完整 25938B `dt`，`miniLen` 仍为 **101**：完整 `dt` 不是长 wua 分支的充分条件。

**4. `SG_INNER_DATA_AVMP` 变体定界**

- 真机 `SG_INNER_DATA_AVMP` 为 JSON `{"SGTMAGIC":32B, "SGSAFETOKEN_IN":...}`；真机 1620B 文件解出 `SGSAFETOKEN_IN` 1155B，纯服务端稳定产出 1580B 文件 / `SGSAFETOKEN_IN` 1123B（相差 32B，且纯服务端两次运行完全一致，真机每次不同）。
- 用 `-Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs-real1620` 注入真机 1620B `SG_INNER_DATA_AVMP`（`target/rth-avmp1620.log`，`ROOTFS HIT` 命中且 inode=6521758）后 `miniLen` 仍 **101** → AVMP 文件本身也不是长 wua 分支开关。

**5. 当前定界与下一步**

完整 `dt`、完整头/体、1620B 真机 AVMP、11153 开关、冷启动命令序列、`.4jjd`/rootfs/`/proc` 回放均无法把纯服务端 101B 推到 241/293B。剩余未对齐的只有 **70102 的 12 个 Java 实参（尤其 arg5 extendParas / arg6 authCode / arg8 miniWua）** 与 **native 内部白盒密钥/状态派生链**。下一步用 `research/tools/frida_70102_args.js` 抓真机 70102 全实参做逐参差异，再在纯服务端以同样实参驱动 `doCommandNative(70102)`。

新增/修改：`PureLongWuaCipherInProbe`、`PureLongWuaBase64SrcProbe`、`PureLongWuaB64WriteProbe`、`PureLongWuaStrbHistProbe`、`PureLongWuaRepTgHeaderProbe`、`TaobaoJni`（gzip 解压 + header probe/override）、`research/tools/frida_wua_plain.js`、`frida_wua_memcpy.js`、`frida_70102_args.js`；`mvn -q -o test` 全量通过。

### §5.16 补充：真机 70102 全实参对齐与长度变体谱

`research/tools/frida_70102_args.js` + `research/logs/arg70102.log` 抓到真机 6 次业务 70102 调用全部 12 个实参：

- `[0]=21646297`、`[1]=payload`、`[2]=false`、`[3]=0`、`[4]=api`、`[5]="pageId=...&pageName=..."`、`[6]=null`、`[7]=null`、`[8]=null`、`[9]=r_N`、`[10]=0`、`[11]=0`。
- 与纯服务端 `SecurityGuardEngine.sign()`（第 1013–1025 行）逐参同构，排除 Java 实参差异作为长 wua 分支开关。
- 长度变体谱：同一真机同一会话内 70102 产出 **209 字符 / 154B raw（10B 信封 + 144B = 9 AES 块）**；此前冷/热启动主动触发样本 **241 字符 / 178B**；H3 登录样本 **293 字符 / 218B（10B 信封 + 208B = 13 AES 块）**；纯服务端短态 **101 字符 / 74B（10B 信封 + 64B = 4 AES 块）**。全部样本信封 `byte[1] == 0x04` 恒定，其余 9B 随机。
- 因此 101 → 209 的明文增长量恰为 **80B = 5 个 AES 块**，209 → 293 再增 **64B = 4 个 AES 块**；纯服务端须在白盒密钥/状态派生链上补齐这 5 个块，而不是改动 Java 实参或外部响应。

### §5.16 补充 2：真机 memcpy / 白盒入口实测（Frida 17 兼容修复）

- Frida 17 下 `Interceptor` onEnter 的 `args[i]` 可能为 JS number 而非 NativePointer，需 `toNum(v)` / `toPtr(v)` 兼容；`readByteArray` 返回 ArrayBuffer，需 `new Uint8Array(b)` 索引。`research/tools/frida_wua_memcpy.js` 与 `frida_wb_plain.js` 已修复并稳定捕获 22 条真机 209/241 字符 wua（`research/logs/wua-mem-real2.log`、`wbplain2.log`）。
- 真机 `so+0x1193b8` 的 `w2` 直方图 `{"16":138,"24":4,"32":2}`，与纯服务端 `PureLongWuaCipherInProbe` 完全一致（仅派生 16/24/32B 密钥块），**不承载 144B wua 正文加密**。
- 真机 `libc.so!memcpy` 长度直方图未出现 144/154/160/168/178/208/218B 的 wua 原始密文拷贝；长 wua 的 base64 由 SG 自定义 AVMP 流式编码器直接生成，明文/密文不经 libc memcpy。
- 因此下阶段突破口应从 `so+0x1193b8` 的 16B 派生输出差异入手：逐次对比真机与纯服务端在 10101 初始化期由 `1fcfe8c58319e2b91e02f7ee532b93ab` 派生的全部 16B 块集合，定位真机多出的白盒轮密钥组（对应 101→209 的 +5 AES 块）。

### §5.17 决定性差分：M1g 明文注入链 = 101 → 209 的 80B 缺口

本轮通过真机 Frida 与纯服务端 Unicorn 同偏移对照，把长 wua 分支收敛到单一可观测缺口。

**1. 白盒 AES 循环定界修正（`0x118a60` / `0x1188b4` / `0x118f74`）**

- `0x118a60..0x118abc` 是 AES-CBC 加密循环（`bl #0x119cd8` 单块加密，返回点 `0x118a84`：`[x21-0x10]=明文`、`[sp+0x30]=CBC prev`、`[x20]=密文`）。
- `0x1188b4` 是 AES-ECB 循环（`bl #0x119cd8`，返回点 `0x1188cc`）。
- `0x118f74..0x1190a0` 是 AES-CBC **解密**+XOR 路径（末块出现 `07 07 ...` PKCS#7 与 ASCII 明文）。
- `0x1193b8` 是 16B 内两两字节交换/白盒输入输出变换（`IN=00308189... → OUT=89813000...`），不是 AES 加密本身。
- **对照实测**：纯服务端 `PureLongWuaAesBlockProbe` 在 70102 期间 `0x118a84`/`0x1188cc` 共命中 **296 次**，但最终 101B wua 的 64B 密文 0 块匹配；真机 `research/tools/frida_aes_cbc_real.js` 在 70102 期间命中 **0 次**（`research/logs/aes-cbc-real.log`）。因此这些白盒循环处理的是配置/`dt` 解密，不是 wua 本体加密。

**2. 调用链与 AVMP 分发点一致**

- 真机 `libc memcpy` 命中 209/241B wua 时精确回溯栈（`research/tools/frida_wua_thread.js`、`research/logs/wua-thread2.log`）：
  `so+0x14dca4 → 0x161be0 → 0x162e24 → 0x160c64 → 0x1626d4 → 0x161ad8 → 0x16fa94 → 0x18f778 → 0x17282c → 0x1708f4 → 0x15b778 → 0x15ba34 → 0x160560 → 0x1b0968 → 0x1b0c84`。
- `0x14dca0` 是 `0x14dc80` 字符串追加函数内的 `memcpy`；`0x161bdc blr x19` 是 AVMP opcode 分发点，`x19` 指向 `0x1aae24 / 0x1ac160 / 0x1ac184 / 0x1ac1b4` 等 handler。
- `PureLongWuaStackDiffProbe` 在纯服务端逐一核对上述 15 个地址：全部命中（19986 ~ 836204 次），`0x14dca0` 命中 5178 次并产出 101B wua。**差异不在代码路径选择或 AVMP 字节码变体，而在输入态。**

**3. 决定性缺口：真机追加 112B `M1g` 明文，纯服务端 0 次**

- 真机 `research/tools/frida_m1g_stack.js` / `frida_plain_memcpy.js` 抓到 `0x14dca0` 追加 112B 明文：
  `M1gA3JJ9/VZ6jOQRrb/617z0a7u8V7/KSgFSzO1d128kgffoZljb003E1hy37sm71SiGI32tjgx9iNP5yBL966Juan8RgM7vfJ3n8m5V5irFIg==`
  解码 **82B raw** = `3358`（"M1gA" 头）+ **80B 高熵 payload**（`target/real-m1g-b64.txt`）。
- 该 M1g memcpy 的回溯栈与 209/241B wua 的回溯栈**逐帧完全相同**，说明 M1g 明文与 wua 在同一 AVMP 字符串拼接流程中先后进入缓冲。
- 纯服务端 `PureLongWuaM1gProbe` 在 `0x14dca0` 捕获 4859 次追加：`m1gHits=0`，长度直方图无 `112`，只产出 101B wua。
- **定量闭合**：`M1g` 的 80B payload 恰等于 101B（10B 信封 + 64B）→ 209B（10B 信封 + 144B）的 **80B 差值 = 5 个 AES 块**。这与文章「短 wua + eeid = 长 wua」吻合，`x-mini-wua` 即设备指纹 B 的高熵 crypto blob。

**4. M1g 来源排除**

- 全 `/data/user/0/com.taobao.taobao` 搜索 `M1gA3JJ9` 与 82B raw hex `335800dc927dfd56`：**0 命中**（不落盘）。
- `target/cold-muminit-dt-plain.json` / `cold-muminit-plain.bin` / `cold-muminit-chunks.bin` / `cold-muminit-respB.bin` 搜索 `M1g` / `a_11_201_` / 82B raw：**0 命中**（不来自 `repTg.json` 的 `dt`）。
- `research/logs/cold-ssl-all.log` 无 `M1g` 明文响应。
- 真机启动早期 `0x118a84` CBC 加密流 536 块（`research/logs/m1g-cbc.log`）中无 80B payload；首次 M1g 出现于 `cbcSeq=0`，早于任何 CBC 加密块。
- `libc memcpy` / `memmove` 无 `len=82 && 3358` 拷贝；M1g 112B 字符串源 `0x72464e0e98` 周边呈 Java String 对象布局（`0x85`/`0x78` 长度字段 + `0x10` 对齐填充），但 `JNICLibrary.doCommandNative` 的全部 Java 入参中不含 `M1g`（`research/tools/frida_m1g_java.js`、`m1g-java2.log`）。
- 同步真机当前 `SG_INNER_DATA_AVMP`(1620B) / `SG_USER_DATA`(1208B) / `SG_FAST_CONFIG`(253B) 到 `target/rootfs/default/.../app_SGLib` 并以 `-Dsg.rootfs=true` 运行 `PureLongWuaM1gProbe`（`target/pm1g-rootfs.log`）：`m1gHits=0`、`miniLen=101`。随后已恢复 `target/rootfs-backup-20261226` 基线。

**5. 下一步收敛**

缺口已从「整个白盒 AES / 全量环境态」收敛为 **82B M1g（3358 + 80B 高熵）的本地派生/签发算法与注入入口**。下一步：
1. 在真机 native 侧定位 M1g 82B raw 的构造点（`0x119cd8` 之外的白盒/`SG_INNER_DATA` 二级解密消费点，或 `sub_10B554` 同类的 Java getter 回调），dump 其明文输入 80B 与密钥；
2. 在纯服务端按同一派生链自产 82B M1g，并经同一 AVMP 字符串池注入，使 `0x14dca0` 出现 112B M1g 追加且 wua 从 101 增长到 209/241；
3. 用 `<手机号>` 验证 `mtop.alibaba.havana.login.smssend` 是否从 `419` 转为 `SUCCESS`。

新增探针：`PureLongWuaAesBlockProbe`（CBC/ECB 双点）、`PureLongWuaBlockCovProbe`、`PureLongWuaStackDiffProbe`、`PureLongWuaBrX19Probe`、`PureLongWuaM1gProbe`；`research/tools/frida_aes_cbc_real.js`、`frida_stalker_70102.js`、`frida_wua_thread.js`、`frida_br_x19.js`、`frida_plain_memcpy.js`、`frida_m1g_stack.js`、`frida_m1g_cbc.js`、`frida_m1g_raw.js`、`frida_m1g_java.js`。

### §5.18 M1g eeid 的 Java 构造链与前缀实证（a_10_193_ vs a_11_201_）

**1. Java 层构造栈（真机实证）**

`research/tools/frida_java_eeid.js` + `research/logs/jee-m1g4.log` 抓到 Java 层逐字符构造 URL 编码 eeid：

```text
java.lang.StringBuilder.toString(Native Method)
java.lang.StringBuilder.append(Native Method)
java.net.URLEncoder.encode(URLEncoder.java:236)
java.net.URLEncoder.encode(URLEncoder.java:196)
com.alibaba.wireless.security.framework.utils.UserTrackMethodJniBridge.a(Taobao:2)
com.alibaba.wireless.security.framework.utils.UserTrackMethodJniBridge.addUtRecordWithPage(Taobao:262)
```

原始串为 `a_10_193_M1gA3JJ9/VZ6jOQRrb/617z0a7u8V7/KSgFSzO1d128kgffoZljb003E1hy37sm71SiGI32tjgx9iNP5yBL966Juan8RgM7vfJ3n8m5V5irFIg==`（`/`→`%2F`、`=`→`%3D`），其中 112B base64 与 §5.17 `0x14dca0` 追加的 M1g 明文逐字节一致。`addUtRecordWithPage` 是 native→Java 的 UT 埋点回调，证明 **M1g 82B raw 由 SG native 内部持有并同时送往 UT 埋点与 AVMP wua 拼接**。

**2. 前缀差异与受控 A/B**

- 真机 209B 分支 eeid 前缀为 **`a_10_193_`**；纯服务端 `tools/pure_long_wua_state.py` 原自产前缀为 **`a_11_201_`**（H3 293B 分支标签）。
- `tools/pure_long_wua_state.py` 新增 `--eeid-prefix`（支持 `a_11_201_` / `a_10_193_`，默认不变），生成 `config/pure-long-wua-state-10193.json`；`selfcheck` 通过（`xMiniWua=293/218, riskWua=285/208, entropy=6.962/7.033`）。
- 网关 A/B（`PURE_FRESH=0`，`<手机号>`，`C_eeid_10193`）：`a_10_193_` 自产态仍返回 **`419 FAIL_SYS_USER_VALIDATE`**，与 `a_11_201_` 一致 → **前缀不是唯一决定因素，80B payload 真伪才是关键**。

**3. 来源进一步排除**

- `libart.so` 无 `NewStringUTF` 导出符号；通过 `Java.vm.getEnv().handle.readPointer()` 取得 JNI 函数表（`0x72d8c0c8a0`），hook `NewString`(idx 161, UTF-16) 与 `NewStringUTF`(idx 165, UTF-8)，46,322 次调用中 **0 次**含 `M1g`/`a_11_201_` → eeid 的 Java String 不由 JNI 字符串创建函数生成。
- 真机当前 `SG_INNER_DATA_AVMP` inode `6521758` 与 `config/sglib-inodes.json` 一致（size 1620），`SG_USER_DATA` inode `6521867` 一致但 size 动态变化（1208→1656）；同步真机当前 3 个状态文件并 `-Dsg.rootfs=true` 仍 `m1gHits=0`。
- `research/logs/cold-ssl-all.log` 的全部 31 条 `SSL_read` 与 3 个冷启动端点（`repTd.json?e=2040`、`repTd.json?e=2052`、`repTg.json`）响应中均无 `M1gA3JJ9` 或 82B raw `335800dc927dfd56`。

**4. 闭环结论与下一步**

纯服务端已具备与真机 **完全一致的 AVMP 调用链、inode 表、rootfs 解密路径和 293B 结构同形能力**；唯一缺口是 **服务端签发的 80B M1g payload**（`3358` 头之后 5 个 AES 块）。该 payload 由 UT/UMID 设备指纹体系按设备签发，真机缓存于 inode+型号绑定的 `SG_INNER_DATA` 二级解密态，伪造 HMAC 流无法通过网关校验。

下一步二选一推进：
1. 在备份并恢复 `app_SGLib` 的前提下，抓真机首次激活（清空状态）时的签发接口请求/响应，定位 80B payload 的签发通道与参数；
2. 逆向 `SG_INNER_DATA` 二级解密密钥中的型号/inode 分量，并在纯服务端复现签发密钥派生。

工具修复：`research/tools/run_reped_native.py` 在 `session.detach()` 后增加 `os._exit(0)` 避免 Frida 17 会话挂起；`jstack()` 修正为 `Java.use('java.lang.Throwable').$new().getStackTrace()` 并逐元素转 JS 数组。

### §5.19 决定性突破：112B M1g base64 的 AES-128-CBC 加密记录与 `0x118ef0` 缺口

本轮通过 `so+0x1ba910` 内部 memcpy 首次写入回溯、以及 `so+0x118ef0` 解密入口定点抓包，闭合了 M1g 的**精确生产点与加密格式**，并定位纯服务端 `m1gHits=0` 的唯一 native 调用级差异。

**1. 首次出现点（`research/logs/m1g-origin2.log`、`m1g-src.log`）**

`0x1ba910` 首次把 112B `M1gA3JJ9/...==` 写入堆时回溯为：
`so+0x117694 → so+0x118d1c → ext:libart.so+0x208f48 → ext:libart.so+0x209338`。
`0x118d18` 调用 `0x1175fc`（PKCS#7 去填充长度校验 + `0x117694` 拷贝到输出），其上游 `so+0x118cc4 bl #0x118ef0` 才是真正的解密 producing 点。M1g112 在内存中以 **128B = 112B base64 + 16B `0x10` PKCS#7** 形态存在。

**2. `0x118ef0` 完整协议与真机实测（`research/logs/ef-real2.log`、`cmd-m1g.log`、`eeid-dump.log`）**

```
so+0x118ef0(x0=key20, x1=20, x2=key20, x3=16, x4=cipher128, x5=128, x6=out128)
  -> AES-128-CBC(K = IV = key20[0:16]) 解密 128B 密文
  -> out128 = b"M1gA3JJ9/...==" (112B) + b"\x10"*16 (PKCS#7)
so+0x118d18 -> 0x1175fc 去填充 -> 112B M1g base64
```

真机实测（三次冷启动完全一致）：
- `key20 = cd09135f5abc19a05c7d62bfeefc7b8b b2e6e742`（20B，前 16B 为 AES key/IV）
- `cipher128 = a51a9bb4a0d43c5553ca0f92bf1c3d1b...ea405f`
- Python 离线复验：`AES.new(key20[:16], CBC, key20[:16]).decrypt(cipher128)` 逐字节得到 `112B M1g base64 + 16×0x10`，再 `base64.b64decode` 得 `82B raw = 3358 + 80B payload`；反向加密完全还原 128B 密文。

**3. 纯服务端同偏移对照（`PureLongWua118Ef0Probe.java`、`target/ep-pure.log`）**

纯服务端 70102 期间 `0x118ef0` 命中 136 次，但 **`x1=20, x5=128, key=cd09135f...` 的 M1g eeid 解密调用 0 次**（真机 1 次）。这就是 `m1gHits=0` / `miniLen=101` 的直接调用级原因，而非 AVMP 代码路径、Java 实参、rootfs 或配置差异。

**4. 密文/密钥载体排除**

- 全内存扫描（`frida_scan_eeid.js`）：`key20` 5 处、`cipher128` 1 处，全部位于 `[anon:scudo:primary]` 堆与 `[anon:stack_and_tls]` 线程栈，**无任何文件映射副本**。
- 真机 `app_SGLib` 62 文件 + `files/.4jjd` 19 文件全量二进制扫描，以及工作区全部抓包/响应文件扫描，均无 `cd09135f` / `a51a9bb4` / `pRqbtK`（密文 base64，见 §5.20 修正）。
- 纯服务端注入真机 1620B `SG_INNER_DATA_AVMP` + inode 6521758 后，解出的 1184B `BVDy...` 存储态与真机 **1184B 逐字节一致**（`target/pmr-avmp1620.log`），但该内态解密后仅为配置 key 列表（含 `m_delay`/`ubw_alpy`/`e1012` 等），不含 `key20`/`cipher128`。→ key20 与 cipher128 由运行时硬件/线程栈派生，不在持久态文件中。

**5. 纯服务端自产器**

新增 `tools/pure_m1g_eeid.py`：以纯服务端设备种子 + 40B 内态 SHA-1 派生 20B key、HMAC-SHA512 派生 82B `3358`+80B raw、AES-128-CBC(K=IV=key20[:16]) 加密为 128B 密文记录并产出 133B `a_10_193_<M1g>_0_uc1-0-0-0` eeid；`--verify-real` 离线复验真机算法一致性；`config/pure-m1g-eeid.json` 为零真机数据自产样本。

**6. 剩余缺口**

`0x118ef0` 的 `key20` 与 `cipher128` 在真机由硬件/TEE 绑定的运行时输入生成（线程栈可见 64-bit 硬件派生值），纯服务端尚未复现这一派生；且 `PureLongWuaM1gAppendProbe` 已证明仅把 80B payload 明文拼到 74B wua raw 尾部即使拿到真机 M1g80 仍 `419`（`C_m1g_append_p80`）。下一步必须在纯服务端让 `0x118ef0 → 0x118d18 → 0x14dee0/0x14dca0` 这条原生链路真正收到 112B M1g，由 AVMP 自己完成 64B→144B 的长 wua 正文生成，而不是外部拼装。

### §5.20 `0x118b90` 通用加解密分发器与 `key20` 存储密钥定界（2026-12-26 续）

通过 IDA 无头线性反汇编（`research/logs/ida-range2.txt`、`ida-xrefs.txt`、`ida-1192.txt`）与 Frida 定点抓包（`research/logs/disp-m1g4.log`、`x119.log`、`me.log`、`mj.log`），把 §5.19 的 `0x118ef0` 单点上溯到完整的 native 请求构造与分发链路。

**1. `so+0x118b90` 分发器请求结构体（`0x118b78 BR X11` 混淆跳转目标，`0x118b90` 为真实入口）**

```
[X0+0x00] = version (15..18；0x118b94..0x118ba4: SUB W8,W8,#0x13; CMN W8,#4; B.LS -> 失败，仅 ver∈[15..18] 进入 0x118c80)
[X0+0x04] = mode (1 -> 0x118560；2 -> 0x118b0c -> 0x118ef0)
[X0+0x08] = key ptr      -> x0
[X0+0x10] = key len      -> x1
[X0+0x18] = iv ptr       -> x2
[X0+0x20] = iv len       -> x3
[X0+0x28] = in ptr       -> x4
[X0+0x30] = in len       -> x5 / outLen / W7
[X0+0x38] = method/vtable ptr (non-null)
```
`0x118ca4..0x118cc4` 逐字段加载并 `BL sub_118EF0`；`0x118c80` 按 `[X19+4]` 分派 mode 1/2。构造点为 `0x1192dc BL sub_118B0C`（返回地址 `0x1192e0`），所有分发器调用的 FUZZY 回溯首帧固定为 `so+0x1192e0`。

**2. `key20` 是 20B 存储解密密钥，不是 M1g 专用密钥（`research/logs/me.log`、`x119.log`）**

真机冷启动期间 `key20 = cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742` 被反复用于 `0x118b90` 解密多条记录：

| 调用 | keyLen | ivLen | inLen | 输入前 16B | 路径 |
|---|---|---|---|---|---|
| #20/#55/#80/#143 | 20 | 16 | 48 | `6437ca45...` / `daa1669d...` / `62b2be2d...` | `so+0x1192e0 → ext:libart.so+0x20f184/0x208f48/0x209338`、`so+0x1708f4`、`so+0x14e1dc`、`so+0x113718` |
| #24/#145 | 20 | 16 | 32 | `d272dfbb...` | 同上 |
| #104 | 20 | 16 | **128** | `a51a9bb4...` | `so+0x1192e0 → libart.so+0x20f184/0x208f48/0x208f9338` |

即 `key20` 属于 SG 的持久化 KV 存储加密密钥组，M1g 的 128B 密文只是其中一条记录；另两条 20B key（`1bdde00f...`、`719a77ee...`、`9f9c0f4c...`）分别对应 AVMP opcode `0x472`（BT 含 `so+0x161344 → 0x8ed04 → 0x8e718 → 0x161cd0 → 0x162e4c → 0x162e24 → 0x1617cc → 0x161ad8 → 0x18f31c`，标志 `e711` = `0x31313765`）和 RSA/DER 处理。

**3. 172B 密文 base64 与 M1g 112B 的精确时序（`research/logs/x119.log`）**

```
t=4898  BUILDER #105  x=["0x472","0x756f05754c","0x756f05754c","0x716f0980c8","0x480","0x73eceaa622","0x17","0x31313765"]
t=4935  CIPHER_B64    pRqbtKDUPFVTyg+Svxw9GzM+...+qQF8=   (172B = cipher128 的 base64，0x14dc40 追加)
t=4936  M1G_DISP #106 key=cd09135f... ol=128 IN=a51a9bb4...ea405f
t=4949  BUILDER #106  X1 ASC=M1gA3JJ9/VZ6jOQR (112B 明文结果)
```
`pRqbtKDUPFVTyg+...` 是 `cipher128` 的标准 base64（此前 §5.19 记录为 `pRqbtQ` 系笔误，实际前缀 `pRqbtK`）。全机 `/data/user/0/com.taobao.taobao/` 与 `/data/user_de/0/...` 递归 grep 均无 `pRqbt` / `zQkTX1`（key20 base64）/ `M1gA3JJ`，且 `.4jjd` 64 条记录用 `key20` 离线 AES-CBC 解密无命中 → 172B 密文 base64 与 `key20` 都是运行时构造，不落明文盘。

**4. M1g 与 key20 的确定性（`research/logs/cls-m1g.log`、`act-m1g.log`、`x119.log`）**

多次冷启动以及清空 `app_SGLib` 后，`M1gA3JJ9/...==`（112B）、`key20`、`cipher128` 均**逐字节一致**，说明 80B payload 并非服务端按会话随机签发，而是由设备硬件态 + 本地固定算法确定性派生；因此纯服务端理论上可复现，不依赖服务端重新签发。

**5. 结论与下一步**

- 已闭合调用链：`0x1192e0(BUILDER) → 0x118b90(DISPATCH) → 0x118ef0(AES-128-CBC K=IV=key20[:16]) → 0x118d18(unpad) → 0x117694 → libart.so NewStringUTF → Java UT 埋点`，同时同一 112B M1g 经 `0x14dee0/0x14dca0` 进入 AVMP 字符串追加链生成 144B 长 wua 正文。
- 纯服务端缺口精确收敛为两项确定性派生：`key20`（20B，前 16B 为 AES K=IV）与 82B `3358`+80B M1g payload；`cipher128` 只是后者的 AES-CBC 封装。
- 下一步：`research/tools/frida_cmd_m1g_tid.js` 按线程 ID 关联 `JNICLibrary.doCommandNative` 命令号与 `0x118b90` 的 `ol=128` 调用，定位向 `0x1192e0` 提供 `key20`/`172B cipher b64` 的 JNI 命令及其参数；随后在纯服务端复现该派生并让 `0x118ef0` 原生消费 M1g。

### §5.21 纯服务端原生链路首次真正产出 112B M1g（`0x118b90 → 0x118ef0 → 0x118d18`）

**目标**：不伪造 209B wua 密文，而是让纯服务端 guest 的原生加解密链路真正收到 `key20`/`cipher128` 并原生解出 112B M1g 明文，再交给 `0x14dee0/0x14dca0` 消费。

**关键修正：`0x118b90` 版本校验的真实语义**

IDA `0x118b94..0x118ba4`：`LDR W8,[X0]; SUB W8,W8,#0x13; CMN W8,#4; B.LS loc_118C30`。
`CMN W8,#4` 后 `B.LS`（C=0 或 Z=1）跳转失败，因此只有 `(ver-19)+4` 产生无符号进位才通过，即 **`ver ∈ [15..18]`**（真机/纯服务端实测为 16/17）。此前试填 `ver=17` 是正确的，而对校验方向的误读一度导致把条件写成 `ver∈[19..23]`，使注入从未触发。

**决定性探针 `PureLongWuaM1gNativeInjectProbe`（日志 `target/ni-probe10.log`）**

借用纯服务端首次合法 `0x118b90` 分发调用（实测 `ver=17, mode=2, keyLen=20, ivLen=24, inLen=720`），在不改 PC、不重入栈帧的前提下把请求 struct 的 `+0x00..+0x38` 临时替换为：

```
ver=17, mode=2, key=guestKey20(20B), iv=guestKey20(16B),
in=guestCipher128(128B), out=guestOut128
```

并在 `0x118c34` 公共收尾处写回完整 0x48B 原 struct，保证 SG 初始化与 70102 正常完成。实测输出：

```
[NI] DISPATCH_INJECT st=0x4167c450 origVer=17 origKeyLen=20 origInLen=720 -> native 0x118b90(key20,cipher128)
[NI] AES_ENTRY 0x118ef0 key=cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742
               iv=cd09135f5abc19a05c7d62bfeefc7b8b ivLen=16
               inHead=a51a9bb4a0d43c5553ca0f92bf1c3d1b inLen=128 out=0x4167bf68 w7=128
[NI] AES_RET w0=128
[NI] NATIVE_UNPAD M1g len=112 raw82=82 asc=M1gA3JJ9/VZ6jOQRrb/617z0a7u8V7/KSgFSzO1d
                 rawHead=335800dc927dfd56
[NI] DISPATCH_RESTORE st=0x4167c450 m1gNative=true
[NI] RESULT miniLen=101 dispInjected=1 unpadHits=140 state=3
```

即纯服务端 guest 的 `0x118b90 → 0x118ef0(AES-128-CBC K=IV=key20[:16]) → 0x118d18(sub_1175FC 去 PKCS#7)` **首次原生解出 112B `M1gA3JJ9/...==` 与 82B raw(`3358`+80B)**，与真机逐字节一致；SG 正常完成 sign，无挂起。

**Stage B 边界：非破坏性注入 112B/82B 到 `0x14dee0` 的 141B RSA 槽**

在 `0x14dee0` 完整复制原字符串对象头（0x48B），仅替换 `[+0]=buf, [+8]=len` 为 M1g112 / raw82，分别测 `inj.slot=1..4`（日志 `target/ni-slot1.log`、`ni-slot3.log`、`ni-slot4.log`）：

```
[NI] CLONE_INJECT M1g112 slot=N obj=... lr=0x161cd0
[NI] APPEND len=112 head=4d316741334a4a392f565a366a4f515272622f3631377a30 asc=M1gA3JJ9/VZ6jOQRrb/617z0a7u8V7/K
[NI] CLONE_INJECT raw82 slot=N+1
[NI] RESULT miniLen=101 ... m1gAppendHits=4
```

`0x14dca0/0x14dc40` 追加点确实出现了真机同款 112B M1g 明文（4 次），但 wua 仍为 101B。结合真机 clone 长度谱（112B=15、82B=13、141B=10，且 112/82 与 141 在不同操作数槽位并行出现）可知：**141B RSA 槽不是 M1g 的 AVMP 操作数槽**；M1g 必须由 AVMP 脚本自身从 `key20`/`cipher128` 记录解出并压入对应操作数栈，外部替换 RSA 对象只能让字符串走过追加点，不能触发 64B→144B 正文加密。

**`key20` 写入链（`research/logs/ks.log`、`c2.log`）**

低开销 libc 拷贝过滤器（`returnAddress` 限定 `libsgmain.so`）定位到精确写入链：

```
WRITE #3917 caller=so+0x14e028 dst=0x735ce25088 src=0x72fce4cfe0 n=20
          srcHex=cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742
KEY   #3925 caller=so+0x14dca4 dst=0x72fce4d730 src=0x735ce25088 n=20
```

`0x14e028` 是 `sub_14DFC0`（字符串构建器 append bytes）内 `BL memcpy` 的返回地址；`key20` 以 20B raw 形式被追加进一个含 ASCII 标签的缓冲（紧邻前缀 `2d0916bf`，即 `SG_USER_DATA` 中 `009&2d0916bf` 的 8 位十六进制设备因子标签）。`c2.log` 中同区间命中的 `n=141` DER RSA 拷贝是重叠误报，需按 `op` 地址与 128B 精确匹配过滤。

**下一步**：用 `research/tools/frida_key20_ring.js` 定点回溯 `0x14e028`/`0x14dca4` 的拷贝环形记录，还原 `key20` 与 `009&<8hex>` 标签、`SG_USER_DATA` 因子之间的确定性派生；然后在纯服务端把 `key20`/`cipher128` 的生成移到 guest 内部对应 KV 记录，使 70102 AVMP 自行解出并消费 M1g，而非外部 struct 借用。

### §5.22 `key20` 硬件派生链完全还原（纯服务端零真机密钥自产）

**决定性抓包**：在 `libsgmain.so` 内部 SHA-1 封装 `sub_E4C48(data, len, out20, minLen=0x14)` 上挂钩（`research/tools/frida_so_sha1.js` → `research/logs/sh.log`），首次命中即产出 `key20`：

```
[SH] #1 out=cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742 ret=0x14 n=177 min=20 <<< MATCH
[SH]   IN=00308189028181008406125f369fde2720f7264923a63dc48e1243c1d9783ed44d8c276602d2d570073d92c155b81d58...
[SH]   BT=so+0xe4df4 | so+0x1135f8 | so+0x14e1c4 | so+0x57060 | so+0x57168 | so+0x149258 | so+0xc5788 | ...
```

177B 输入精确分解为 **141B 固定 RSA 公钥 DER + 36B 后缀**：

```
DER(141B) = 00308189028181008406125f369fde2720f7264923a63dc48e1243c1d9783ed44d8c276602d2d570073d92c155b81d58
            ... 0216b718b658eed9d165023f24c6ddaec0af6f47ada8306ad0c4f0fcd80d9b69110203010001
suffix(36B) = &com.taobao.taobao&6521468&6520921&\x00
```

`6521468` = `st_ino("/data/user/0/com.taobao.taobao")`，`6520921` = `st_ino("/data/user/0/com.taobao.taobao/files")`（真机 `ls -id` 实测）。两个目录 inode 在清空 `app_SGLib` 后仍稳定，且 141B RSA DER 与纯服务端 guest 克隆的 141B DER 逐字节一致（`target/cl-pure3.log` `SEQ #113 len=141 head=00308189028181008406125f`），因此：

```
key20 = SHA1( SG_RSA_DER_141 + "&com.taobao.taobao&" + ino(app_data_dir) + "&" + ino(files_dir) + "&\0" )
```

Python 离线复验：`hashlib.sha1(der141 + suffix).hexdigest() == cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742`（MATCH）。

**排除项闭合**：
- `libcrypto.so!SHA1`、`libtb_crypto.so!tb_SHA1` 在启动期均未被调用（`research/logs/sha1.log`、`tbh5.log`）；SG 使用 `0xe4c48` 自实现 SHA-1（常量区 `0x25600` IV，压缩函数 `0xe47e0`）。
- 全部 148 次 `0x118ef0` 调用输出中无 `key20`（`research/logs/kd.log`）；`0x118d60` 加密入口 0 次命中（`me2.log`）；`key20` 首次出现在 20B 堆对象 `0x72463989f0`（`[obj-0x38]=0x14`），非任何 20B memcpy 的目标（`kf.log`），即 SHA-1 直接写出。

**纯服务端交付**：
- `tools/pure_key20.py`（`--verify-real` 通过）与 `config/pure-key20.json`；
- `src/main/java/com/taobao/search/sign/Key20Deriver.java`（`deriveFromProperties()`，系统属性 `-Dsg.key20.ino.data=...`、`-Dsg.key20.ino.files=...`）；
- `PureLongWuaM1gNativeInjectProbe` 已移除硬编码 `REAL_KEY20`，改由 `Key20Deriver` 派生后驱动原生 `0x118b90 → 0x118ef0 → 0x118d18`：`target/ni-derived.log` 实测 `DERIVED_KEY20=cd09135f...` → `NATIVE_UNPAD M1g len=112 raw82=82 asc=M1gA3JJ9/... rawHead=335800dc927dfd56`，`mvn -q -o test` 全量回归通过。

**剩余唯一缺口：`cipher128` / AVMP 字节码变体**

`research/logs/c184.log` 定位 184B 常量 `009&2d0916bf` + `pRqbtK...`（172B base64 of `cipher128`）首次由 `so+0x14ef14`（`0x14f074` 字符串构建器）从 512KB anon 堆 `0x737cd8b000` 拷贝，回溯 `so+0x14ef14 | 0x14f074 | so+0xbe2e4 | so+0xbddf8 | so+0xbe79c | so+0xbbd0c | so+0xbd830 | so+0xbb450 | so+0x57168` — 属 AVMP 解释器从字节码常量池取值。纯服务端 guest 的 AVMP 字符串池中无 `pRqbtK`（`target/` 全量日志 0 命中），与 §5.14/§5.16 的「纯服务端加载的 AVMP 字节码变体不含 UMID/eeid 签发指令」一致。

因此纯服务端自产长 wua 的最后一步为：定位加载含 `009&2d0916bf + pRqbtK...` 常量的 AVMP 字节码变体来源（`dt` 下发或 `.ab394a9964`/`SG_INNER_DATA_AVMP` 解密配置），在纯服务端装载同一变体后，由 `Key20Deriver` 派生的 `key20` 原生解密 `cipher128` 并经 `0x14dee0/0x14dca0` 进入 64B→144B 正文加密。

### §5.23 决定性闭合：纯服务端原生 AVMP 产出 209B 长 wua + 60B 同源 x-gst，网关 200 SUCCESS

**推翻 §5.22 末尾的「AVMP 字节码变体缺失」假设**：纯服务端 guest 的 AVMP 字节码本来就包含完整的 M1g 签发/消费指令，也确实在 70102 中对 `cipher128=a51a9bb4...` 发起了 `0x118ef0(x1=20, x5=128)` 解密；唯一错误是**解密密钥**。

1. **A/B 定位触发文件**（`target/ep-now.log` / `target/ep-pure.log` / `target/rootfs/ab-*`）：
   - `PureLongWua118Ef0Probe` 在 `-Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs/now` 下 144 次 `0x118ef0` 中出现 8 次 `x1=20, x5=128, KEY=37871b9b91212f977bc064eb7dc297fb, CIPHER=a51a9bb4...`；基线 `0` 次。
   - 三分量 A/B：`SG_INNER_DATA_AVMP`(1620B) → 8 次；`SG_USER_DATA` → 0；`SG_FAST_CONFIG` → 0。即 `cipher128` 唯一来自 `SG_INNER_DATA_AVMP`（其内 `SGSAFETOKEN_IN` 密文解出 `sdfsd-0 = 009&2d0916bf<172B base64>`）。
   - 512KB anon 堆中的 184B `009&2d0916bf+pRqbtK...`（`research/logs/avmp-real-seg.bin`，`delta=0x36170`）只是 `std::string::append` 的运行时源缓冲，不是 AVMP 字节码常量池。
2. **密钥差异**：真机用 `key20=cd09135f...`（§5.22 派生），纯服务端 AVMP 误用 `SG_SDFSDS_KEY=37871b9b...` 解同一条 128B 密文 → 乱码 → 短 wua 101B。`PureLongWuaGuestSha1Probe` 证实 guest 内 `0xe4c48` 从未以 141B RSA DER 调用（seq=0），即 guest 从未派生/装载 `key20`。
3. **生产修复 `SecurityGuardEngine.installKey20EeidKeyswap()`**：
   - 用 `Key20Deriver.deriveFromProperties()` 纯服务端派生 key20（无硬编码真机密钥）。
   - Hook guest `0x118ef0`：仅当 `W1=20 && W5=128 && 当前 key/IV == SG_SDFSDS_KEY && AES-128-CBC(K=IV=key20[:16]) 解密输入为合法 PKCS#7 + 112B "M1g" 明文` 时，将 `X0/X2/W1/W3` 切到派生 key20 缓冲；不改 PC、不重入栈帧、不注入明文。
   - `target/mvn-test-keyswap.log`：`[SG_KEYSWAP] 0x118ef0 使用纯服务端派生 key20 解密 128B M1g eeid (swaps=1)`。
4. **端到端验收**：
   - `PureLongWuaKeySwapProbe`（`target/ks-run.log`）→ `miniLen=209 xGstLen=60 xSignLen=102`；`<手机号>` 网关 `C_ks_native209` → `status=200 ret=SUCCESS sret=SUCCESS smsSid=sm2_1vof3wmsgpoczou6nl3zm49kwjvv6ey5`。
   - 生产链路 `tools/pure_server_login_test.py`（`PURE_SELF_LONG_WUA=0`，`-Dsg.rootfs=true`）→ `PureServerSignExport` `FOUR signLen=102 sgextLen=940(count=0x14) miniLen=209 gstLen=60` → `C_final_native209` → `200 SUCCESS + smsSid=sm2_vv6aepczaxrjegsz4xf4mln0krnagly4`。
   - `mvn -o test`：`Tests run: 79, Failures: 0, Errors: 0, BUILD SUCCESS`（WMIC 安全策略提示为非阻断噪声）。
5. **80B payload 真伪 A/B（`-Dks.selfcipher=true`）**：完全自产 `335800 + 79B HMAC-SHA512` 的 M1g 与 `cipher128`（零真机密文）也能让原生 AVMP 产 209B，但网关 `C_ks_selfcipher209` → `419 FAIL_SYS_USER_VALIDATE`。证明网关校验的是**设备绑定的 80B M1g payload 本身**，而非仅 209B 结构/熵/原生链路。
6. **剩余边界**：`SG_INNER_DATA_AVMP`(1620B，`config/pure-server-sg-inner-data-avmp.bin`) 是服务端为该设备身份签发的设备态凭据（内含 `sdfsd-0` 密文记录）；纯服务端签名阶段不再依赖真机运行态、不再回放真机 wua 或明文 M1g。若要连该设备态凭据也由纯服务端在线获取，需要走纯服务端 `repTg`/`dt` 注册换取 `SG_INNER_DATA_AVMP`，而非本地穷举 79B payload。

### §5.24 纯服务端 repTg/dt 在线注册自产 SG_INNER_DATA_AVMP（零真机状态文件）

§5.23 末尾保留的 `SG_INNER_DATA_AVMP`(1620B) 并非必须落盘/导入的真机快照：`TaobaoJni.httpBridge()` 已经在纯服务端 guest 初始化期发起真实在线注册，SG native 据响应在 guest 内自行构造 `SG_INNER_DATA_AVMP` 与 `sdfsd-0`。

1. **在线注册现场**（`target/nettrace.log`，`-Dsg.trace.net=true`）：
   - `http://cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi?pn=com.taobao.taobao&pv=10.69.0&pt=1&nv=3.0&os=0&os2=a&sv=144` → `200`，3116B 加密硬件上报请求体，响应 `{"ec":200,"ck":"<32hex>","dt":"<72B b64>"}`（UMID 初始化）；
   - `https://mum.alibabachengdun.com/repTg.json?...&e=&lt=<t>` → `200`，同 3116B 请求体，响应 `{"ck":"<同 32hex>","dt":"<396B b64>","ec":200}`（550B JSON，`dt` 随会话轮换）。
   - `repTg` 的 `dt` 经 guest AVMP 解密后进入 `SGSAFETOKEN_IN` / `sdfsd-0`，在 `0x118ef0` 产生与真机同源的 `a51a9bb4...` 128B `cipher128` 解密调用。
2. **零 rootfs 决定性 A/B**：`PureLongWuaKeySwapProbe` 与 `PureServerSignExport` 在 `-Dsg.rootfs=false`（完全不映射任何真机 SG 状态文件）下：
   - `[SG_KEYSWAP] 0x118ef0 使用纯服务端派生 key20 解密 128B M1g eeid (swaps=1)`；
   - `FOUR signLen=102 sgextLen=940(sgextCount=0x14) miniLen=209 gstLen=60`；
   - `target/rootfs/default/.../SG_INNER_DATA_AVMP` 已恢复 1580B 历史基线，证明不依赖 1620B 文件。
3. **网关连续两次验收（<手机号>）**：
   - `C_norootfs_native209` → `200 SUCCESS smsSid=sm2_nudhrytpode5tczbzpr8lvvwsftjoowg`；
   - 默认链路 `C_online_reg_1` → `200 SUCCESS smsSid=sm2_uscnkdmmbjdc6znsimcowk05yviixy7s`。
4. **生产默认**：`tools/pure_server_login_test.py` 默认 `-Dsg.rootfs=false`（可用 `SG_ROOTFS=true` 开启旧 A/B 对照），`PURE_SELF_LONG_WUA=0`；`mvn -o test` 回归 `Tests run: 79, Failures: 0, Errors: 0, BUILD SUCCESS`。

至此纯服务端长 `x-mini-wua` 全链路闭合：在线 `repTg/dt` 注册 → guest 自产 `SG_INNER_DATA_AVMP`/`sdfsd-0` → `Key20Deriver` 纯服务端派生 key20 → `0x118ef0→0x118d18→0x14dee0/0x14dca0` 原生 AVMP 产 209B 长 wua 与 60B 同源 x-gst → 网关 200 SUCCESS，全程零真机文件/回放。

### §5.25 跨重启持久化登录授权 + H3 图搜 / H3 过期重登闭环（<手机号>）

1. **持久化授权缓存**：`LoginSession` 默认缓存路径从 `target/smslogin-cookies.txt` 迁至 `config/login-auth/cookies.txt` + `config/login-auth/auth.json`（已加入 `.gitignore`），保存 `cookieHeader / cookieKeys / mtopSid / mtopUid / autoLoginToken / ssoToken / phone / authExpiresAt / savedAt`。启动时 `@PostConstruct restoreCachedCookie()` 自动恢复；仅在启用持久化时兼容迁移历史 `target/smslogin-cookies.txt`（冷启动测试显式 `login.cookie-file=` 时绝不读取历史文件）。实测 9090 多次重启后 `/api/login/status` 保持 `loggedIn=true, cookieKeys=27, phone=188****3569, authExpiresAt=1798447925, hasAutoLoginToken=true`。
2. **过期重登双模式**：
   - `POST /api/login/cache/clear`（`mode=clear`）：`invalidateAuth()` 清空内存与磁盘缓存，保留 `phone/mtopUid`；
   - `POST /api/login/cache/clear`（`mode=expire`）：`expireAuthKeepingAutoLogin()` 仅让 Cookie 授权过期、保留 `autoLoginToken` 供 `autoLogin()` 静默刷新；
   - `POST /api/login/relogin`：优先 `autoLoginToken` 静默恢复，失败则重发短信验证码，返回 `smsSent=true` 与 `smsSid`，等待 `/api/login/confirm` 提交验证码，绝不伪造登录成功。
3. **Spring 签名健康修复**：`SecurityGuardEngine.sign()` 补齐 `TaobaoJni.setPreferredUmt(ctx.getUmt())`（此前 Spring 路径 `preferredUmtLen=0` 导致 `x-sign` 出现 `49 5e 49 5e...` 周期填充、`GARBAGE_X_SIGN`）。修复后 `SIGN health=OK, miniLen=209, preferredUmtLen=32`。
4. **H3 图搜桥接**：`H3ImageSearchClient` + `ImageSearchService` 的 `image.transport=h3` 分支，调用 `tools/h3_image_search.py`，复用持久化 Cookie 与 209B 原生 AVMP 长 wua（发包前断言 `miniLen>=200`）。HTTP/1.1 分支仍被网关前置 `FAIL_SYS_USER_VALIDATE::亲,访问被拒绝了哦!请检查是否使用了代理软件或VPN哦~` 拦截；H3 分支已进入实际业务风控校验，返回 `419 FAIL_SYS_USER_VALIDATE + bxpunish=1 + x5secdata + jcappuzzle + x5step=2`，提供 `punishUrl` 供官方验证，短时效 `x5secdata` 仅支持 `challengeCookie` 当次透传、不落盘不绕过。
5. **H3 过期重登桥**：Spring HTTP/1.1 的 `prelogininfo / autologin` 返回 `FAIL_SYS_ILEGEL_SIGN`，因此新增 `H3LoginReloginClient`，在 `image.transport=h3` 下把重登发码与验证码提交接到已验签通过的 H3 登录链（`PURE_FRESH=0`、`SG_ROOTFS=true`、1620B 资产、不换画像）。实测 `/api/login/relogin` → `FOUR miniLen=209 gstLen=60` → `200 SUCCESS + smsSid=sm2_fusfb8v1pgfqrcykcddxt7diorpjnxgw`（33.8s），`smsSent=true`。
6. **回归**：`mvn -o -B test` → `Tests run: 79, Failures: 0, Errors: 0, Skipped: 1, BUILD SUCCESS`（WMIC.exe 安全策略提示为非阻断噪声）。

### §5.26 图搜 419 同源根因（页面上下文）+ 明文商品解析闭环

用户反馈“识图搜索应该是代码问题，跟之前登录一样的问题”，单变量 A/B 证实与登录同源：**70102 第 5 参 `extendParas` 的 `pageId/pageName` 错误复用登录页上下文**。

1. **根因定位**（`tools/h3_ab_probe.py`）：图搜脚本 `tools/h3_image_search.py` 默认沿用登录页 `pageId=http://m.taobao.com/index.htm`、`pageName=com.taobao.tao.welcome.Welcome`，拍立淘属于搜索页业务，网关 bx 判 `419 FAIL_SYS_USER_VALIDATE + jcappuzzle`。仅把两项改成 `taobao://s.taobao.com/search` + `com.taobao.search.uniform.SearchActivity`（A/B `T_plt_searchpage`）即 `status=200 ret=SUCCESS punish=False`；HTTP/1.1 直发同一套 41 头仍为 `FAIL_SYS_ILEGEL_SIGN`，证明必须走 H3。
2. **响应体完整接收**：`native-client/mtop_h3_client_cb.c` 原 `body_accum[4096]` 且每次回调 `body_accum_len=0` 导致响应只落盘最后分片；改为 4MB 累积缓冲且仅在 `recv_body_len == 0` 时清零。`tools/h3_image_search.py` 默认 `Accept-Encoding: identity` 避开 zstd 字典压缩。用 CMake 重建 BoringSSL(`-DOPENSSL_NO_ASM=ON`)、libevent、xquic-static 并同步 `mtop_h3_client.exe`。
3. **重建后 0-RTT 票据失配**：新客户端首次报 `CIPHER_MISMATCH_ON_EARLY_DATA` / `packet process err, ret: -636`（旧 `session_ticket` 的早期数据密码套件与新库不匹配）。清除 `session_ticket/token/transport_params` 后 `C_plt_fixed_2` → `status=200 ret=SUCCESS sret=SUCCESS punish=False`，落盘 **393204B** 明文 JSON（`70` 个 `itemId`）。`tools/h3_image_search.py` 增加仅针对该特定错误的清票据重试一次。
4. **Spring 商品采集修复**：`H3ImageSearchClient.collectRec()` 原仅凭 `title` 判商品，把 `data.combos[0]`（自身带 `"title":"找同款"`）误判为商品并 `return`，漏掉全部真实商品，导致 `/api/image_search/path` 只回 1 条“找同款”装饰项。改为优先遍历 `data.combos[].insertItems` 与 `pages`，且 `isProduct()` 须同时具备 `title` 与 `nid/itemId/auctionId`。
5. **端到端验收**：`<手机号>` 持久化登录授权（`cookieKeys=27, authExpired=false`）+ `209B miniLen / 60B gstLen / 102B signLen`，`POST /api/image_search/path`（`iphone18-pro.png`）→ `success=true, gatewayRet=SUCCESS, items=59`，首条 `1093209209488 / iPhone 18 Pro Max 苹果18promax 6.9寸 原装正品支持爱思官网 / ¥6168`。复跑 `C_plt_final_1` 稳定 `200 SUCCESS`，`mvn -o -B test` 79 项全绿（WMIC.exe 安全策略提示为非阻断噪声）。

### §5.27 网页登录 PRELOGIN_REJECTED 修复（统一走 H3 纯服务端通道）

`login.html` 的「获取验证码」此前调用 `/api/login/send-code` → `LoginService.prelogin()`（HTTP/1.1 + unidbg 签名），网关对 `mtop.alibaba.havana.loginService.prelogininfo` 返回 `SIGNATURE_REJECTED`，网页显示 `PRELOGIN_REJECTED::前置检查未成功，短信发送已阻止`（签名源 `unidbg`）。与图搜 419 同源：HTTP/1.1 形态不被网关认可，必须走已验签通过的 H3 通道。

1. `LoginService.h3LoginEnabled()`：`login.transport=h3` 或 `image.transport=h3` 时启用（`reloginIfExpired` 共用）。
2. `LoginService.sendCodeViaH3()`：跳过 HTTP/1.1 prelogin，复用 `H3LoginReloginClient.sendCode()`（`PURE_FRESH=0 / SG_ROOTFS=true` + 1620B AVMP 资产 + 209B 原生长 wua），并把 `smsSid` 通过 `session.captureSmsChallenge()` 注册，保证 `/api/login/confirm` 的 `resolveSmsSid` 与 `confirmViaH3` 正常闭环。
3. `LoginController.sendCode()`：H3 模式下返回 `prelogin.category=BUSINESS_SUCCESS`、`signBackend=h3-pure-server`、`wuaLen=209`，网页无需改动即可显示「预检：成功」。
4. 实测：`POST /api/login/send-code {"phone":"<手机号>","phoneCode":"86","countryCode":"CN"}` → `success=true, ret=SUCCESS, http=200, signBackend=h3-pure-server, wuaLen=209, smsSid=sm2_7fykg4lb1jdtpboxjdtxrzollklmudel`；`mvn -o -B test` 79 项全绿。

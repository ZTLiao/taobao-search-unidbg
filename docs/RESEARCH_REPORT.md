# 纯服务端 MTOP 客户端签名、短信登录与拍立淘识图搜索闭环研究

**技术研究报告（学术归档版）**

| 项目 | 内容 |
|---|---|
| 报告编号 | TR-2026-1226-01 |
| 版本 | 1.0（最终收敛） |
| 日期 | 2026-12-26 |
| 研究对象 | 淘宝 Android 客户端 MTOP App 网关协议、`libsgmainso-6.8.260901.so` 安全守卫（SG native）、H3/QUIC 传输 |
| 实现载体 | `taobao-search-unidbg`（Spring Boot + unidbg ARM64 + xquic 原生客户端） |
| 验收口径 | `x-retcode=SUCCESS` ∧ `x-aserver-sret=SUCCESS` ∧ 真实 `smsSid` / 真实商品条目 ∧ 有效会话 |

---

## 摘要

本文记录并分析了一个**纯服务端**复现移动端安全协议栈的完整工程与科研过程。目标是在不依赖真机运行态文件、不回放真机抓包凭据、不绕过官方验证码/拼图挑战的前提下，由服务端自行生成 MTOP App 网关认可的长形态 `x-mini-wua`（209 字符）及同源四头（`x-sign` / `x-sgext` / `x-mini-wua` / `x-gst`，附 `x-umt`），并以此完成短信登录、授权过期重登与拍立淘识图搜索闭环。

研究采用**单变量 A/B 实验 + 原生指令级追踪 + 形式化关系建模**相结合的方法，逐步证伪了「IP 频控」「AVMP 字节码变体缺失」「401/419 等价于签名通过」「仅替换长 wua 即可」等十余个假说。核心发现包括：（1）四头并非独立算法，而是同一次 `doCommandNative(70102)` 现场的同源输出，通过 `c434 = MD5(a1 || '&' + x-mini-wua + '&&' + x-sgext)` 强耦合；（2）长短 `x-mini-wua` 的定量差为 64B→144B 正文，对应 112B `M1g` eeid 记录的原生 AVMP 消费；（3）决定性故障并非字节码变体缺失，而是纯服务端 AVMP 误用 `SG_SDFSDS_KEY` 解密同一条 128B 密文，需在 `0x118ef0` 原位切换为由硬件属性派生的 `key20`；（4）登录与图搜的 419/`PRELOGIN_REJECTED` 与签名形态、70102 第 5 参 `extendParas` 页面上下文及 HTTP/1.1 传输形态同源，须统一收敛到 H3/QUIC 通道。

最终系统在纯服务端零真机运行态文件条件下稳定产出 `signLen=102 / sgextLen=940(count=0x14) / miniLen=209 / gstLen=60 / preferredUmtLen=32`，登录发码返回 `SUCCESS + smsSid`，识图搜索返回 `gatewayRet=SUCCESS` 与 59 条真实商品（393,204B 明文 JSON），79 项单元测试全绿。论文同时给出形式化推导、实验矩阵、失败模式分类与方法论反思，并明确剩余边界。

**关键词**：MTOP 协议；设备指纹；AVMP 虚拟机；`x-mini-wua`；`key20` 硬件派生；HTTP/3；unidbg；单变量 A/B 实验

---

## 1. 引言

### 1.1 问题背景

移动电商客户端的请求安全通常依赖多层设备指纹与请求签名：一次业务请求不仅携带用户会话 Cookie，还须在网关层通过设备态校验。对研究者而言，在服务端复现这类链路的困难并不在于单个哈希或加密算法，而在于**多个同源约束同时成立**：

1. 设备身份（UTDID、DeviceID、Build 属性、inode、UMID token）必须在 native 补环境、协议 `data` 字段与 HTTP 头之间逐字节一致；
2. 签名头之间不是独立拼装关系，而是共享摘要输入；
3. 传输层形态（HTTP/1.1 vs HTTP/3/QUIC）本身参与风控判定；
4. 业务上下文（登录页 vs 搜索页）参与 70102 参数构造。

任何单一维度的「对齐」都不足以通过网关，这导致研究过程极易陷入「换 IP / 换设备 / 换票据」的低效试错。

### 1.2 研究问题

本报告围绕四个可证伪的研究问题展开：

- **RQ1**：纯服务端能否零真机运行态文件自产网关认可的 209B 长 `x-mini-wua`？
- **RQ2**：长 wua 的关键缺口是 80B 密文负载本身，还是 64B→144B 的结构/熵？
- **RQ3**：登录与拍立淘识图返回 `419 FAIL_SYS_USER_VALIDATE` / `PRELOGIN_REJECTED` 的真实归因是什么？
- **RQ4**：如何使登录授权跨服务重启持久化，并在过期时安全重登而不伪造成功？

### 1.3 主要贡献

1. 给出四头统一形式化规格与 70102 调用契约（[`FOUR_HEADERS_SPEC.md`](algorithms/FOUR_HEADERS_SPEC.md)），纠正了历史文档中「四头可独立替换」「419 表示签名已通过」等错误口径。
2. 完整还原 `key20` 硬件派生链，定位并修复纯服务端 AVMP 的密钥误用（`0x118ef0` 原位 keyswap），使原生 AVMP 自行消费 112B M1g 并产出 209B 长 wua；证明在线 `repTg/dt` 注册可替代全部真机状态文件。
3. 通过单变量 A/B 锁定 419 根因是 70102 第 5 参 `extendParas` 页面上下文错误复用登录页，并修复 H3 客户端 4KB 响应截断与 zstd 字典压缩问题。
4. 建立跨重启持久化登录授权与过期重登闭环，并给出可渲染、可复现的 Docker / Kubernetes 部署方案（Linux 原生 H3 客户端多阶段构建 + PVC）。

---

## 2. 背景与相关工作

### 2.1 MTOP App 网关与安全守卫

MTOP（Mobile Taobao Open Platform）App 网关要求请求头携带 `x-sign`、`x-sgext`、`x-mini-wua`、`x-gst`、`x-umt`、`x-t`、`x-appkey`、`x-utdid`、`x-devid` 等字段。SG native（`libsgmain.so`）通过 `doCommandNative` 命令号对外提供能力，其中：

- **70103**：业务 bizId 配置；
- **70102**：现场产出四头与 `x-gst`；
- **22301 / 22302 / 22303**：UMID / AMDC 设备 token 链；
- **20102**：WUA 采集（与 `x-mini-wua` 属不同字段，见 §2.3）。

### 2.2 AVMP 虚拟机与补环境

AVMP（Alibaba Virtual Machine Protection）将设备采集与加密逻辑编译为字节码，由 `libsgmain.so` 内解释器执行。unidbg 以 ARM64 用户态模拟执行 APK/SO，需补齐 JNI、系统调用、`/proc`、Build 属性、线程调度等环境。本文使用定制 unidbg fork，并以 `config/pure-server-build.prop` 提供纯服务端模拟设备属性。

### 2.3 术语澄清：`x-mini-wua` 与 `data.riskControlInfo.wua`

早期研究极易混淆两者：`x-mini-wua` 由 70102 产出、参与 `c434` 摘要；`data.riskControlInfo.wua` 属 WUA 20102 体系。严格单变量 A/B 表明，仅替换 `x-mini-wua` 即决定网关 419/SUCCESS，而 `data.riskControlInfo.wua` 在受控条件下可由纯服务端自产并通过，二者必须分别建模。

### 2.4 HTTP/3 与本文的传输约束

H3/QUIC 通道使用 xquic + BoringSSL + libevent 实现的原生 C 客户端 `mtop_h3_client`。HTTP/1.1 直发同一套 41 头与 body 返回 `FAIL_SYS_ILEGEL_SIGN` 或代理/VPN 前置拦截，因此传输形态是协议模型的一部分，而非可替换的传输细节。

---

## 3. 研究方法

### 3.1 验收判据（可证伪性）

定义通过谓词：

```text
PASS(r) ⟺ x-retcode = SUCCESS ∧ x-aserver-sret = SUCCESS
           ∧ (smsSid ≠ ∅ ∨ |items| > 0) ∧ ValidSession
```

明确排除：`EXPIRED`、`419 FAIL_SYS_USER_VALIDATE`、`14100`、`FAIL_SYS_ILEGEL_SIGN`、`PRELOGIN_REJECTED`、`GARBAGE_X_SIGN`。此判据杜绝了「结构像真机」「熵够高」「本地 AVMP 成功」等代理指标造成的假阳性。

### 3.2 单变量 A/B 协议

对每个假说 $H$，构造实验对 $(C_A, C_B)$ 满足：

$$\forall f \in \mathcal{F}\setminus\{v\}: f(C_A) = f(C_B),\quad v(C_A) \neq v(C_B)$$

其中 $\mathcal{F}$ 为设备身份、出口 IP、时间戳、请求体、头集合、页面上下文等因子集合，$v$ 为唯一变化因子。仅当 $PASS(C_A) \neq PASS(C_B)$ 时才接受 $v$ 为因果因子。主要工具为 `tools/h3_ab_probe.py` 与 `tools/h3_image_search_http.py`。

### 3.3 观测与取证手段

| 层次 | 手段 | 典型产物 |
|---|---|---|
| Java / JNI | unidbg hook、`-Dsg.dump.sign=true`、70102 入参/出参日志 | `target/h3-verify-*.log`、`PureServerSignExport` |
| Native 指令 | Frida 17 / Stalker、地址断点（`0x118b90` / `0x118ef0` / `0x14dee0`） | `target/ni-derived.log`、`research/avmp-*` |
| 网络 | H3 客户端 `[receive report]`、`clog.log` QUIC 帧/错误码 | `target/h3-verify-*-body.json` |
| 编解码 | `tools/sgext_codec.py` 往返 EXACT 自检 | `x-sgext` TLV 结构 |
| 回归 | `mvn -o -B test`、离线一致性自检 | 79 项全绿、3/3 PASS |

### 3.4 伦理与隐私约束

- 不使用真机运行态文件、真机 Cookie、真机 QUIC ticket/token 或真机抓包头作为生产输入；
- 不绕过官方短信验证码或拼图挑战；官方挑战票据仅允许 `challengeCookie` 当次透传，绝不落盘；
- 项目内手机号统一脱敏为 `<手机号>` 或 `LOGIN_PHONE` 环境变量；研究夹具无真实身份泄漏（`leaks=0`）。

---

## 4. 系统架构与形式化模型

### 4.1 四头同源模型

设一次 70102 调用的输出为元组：

$$\mathcal{O}_{70102} = (\sigma, \varepsilon, \mu, \gamma, \upsilon)$$

分别对应 `x-sign`、`x-sgext`、`x-mini-wua`、`x-gst`、`x-umt`。令 $a_1$ 为 22 槽请求摘要输入，$\tau$ 为设备态（含在线注册的 `ck`/`dt` 与硬件派生 key20），$\pi$ 为业务页面上下文（`pageId/pageName`），则：

$$\mathcal{O}_{70102} = \mathrm{SG}_{70102}(a_1, \mathrm{data}, \pi, \tau, \mathrm{ctx})$$

**耦合定理**：$\sigma$ 并非 $a_1$ 的独立函数，而是

$$\sigma = \mathrm{XTMPL}\big(\mathrm{PROG}(\mathrm{Transform}(c_{434}))\big),\qquad
c_{434} = \mathrm{MD5}\big(a_1 \mathbin{\|} \texttt{'\&'} \mathbin{\|} \mu \mathbin{\|} \texttt{'\&\&'} \mathbin{\|} \varepsilon\big)$$

推论：任意替换 $\mu$ 或 $\varepsilon$ 而不重算 $\sigma$，必然导致 `FAIL_SYS_ILEGEL_SIGN`。这一关系解释了为何「单独自产长 wua 再拼装旧四头」始终失败，也解释了为何修复 `preferredUmt` 后 `x-sign` 才从周期填充恢复为有效值。

### 4.2 70102 参数与页面上下文

第 5 参 `extendParas` 由 `pageId/pageName` 组成，构成 $\pi$：

| 业务 | $\pi$ |
|---|---|
| 短信登录 / 过期重登 | `http://m.taobao.com/index.htm` + `com.taobao.tao.welcome.Welcome` |
| 拍立淘识图 | `taobao://s.taobao.com/search` + `com.taobao.search.uniform.SearchActivity` |

### 4.3 传输层契约

定义通道 $T \in \{\mathrm{HTTP/1.1}, \mathrm{H3}\}$。实验表明：

$$\mathrm{PASS}(\cdot) \implies T = \mathrm{H3}$$

即 HTTP/1.1 在相同 $(\mathcal{O}_{70102}, \mathrm{data})$ 下被网关前置拒绝。生产链路因此将登录发码、验证码提交、过期重登与图搜统一收敛到 H3。

---

## 5. 核心算法推导

### 5.1 `a1` 22 槽结构

$$a_1 = \big[\,\mathrm{utdid}, \emptyset, \emptyset, \texttt{21646297}, \mathrm{MD5}(\mathrm{data}), t, \mathrm{api}, \texttt{1.0}, \mathrm{sid}, \mathrm{ttid}, \mathrm{deviceId}, \emptyset, \emptyset, \texttt{openappkey=DEFAULT_AUTH}, \texttt{27}, \emptyset^{\times 7}\,\big]$$

以 `&` 连接，前 120 字符实测形态：

```text
<utdid>&&&21646297&<md5(data)>&<t>&<api>&1.0&&<ttid>&<deviceId>&&&&&&&&
```

### 5.2 `x-sgext` 二字节 XOR 编码

设原始缓冲 $R$，定义：

```text
byte0 = 0x24,  byte1 = count = 0x14
k0 = R[2] ^ 0x23,  k1 = R[3] ^ 0x31
pre[i]  = R[4+i]  ^ (k0, k1)[(1+i) mod 2]          (i = 0..26)
body_key = (k0 ^ 0x12, k1 ^ 0x12)
body[j] = R[31+j] ^ body_key[j mod 2]
```

历史关键 bug 是 body 区误用 $(k_0,k_1)$ 而非 `body_key`，导致 TLV 记录 `1e 6e <type> <id> 7c` 全部解成噪声。修正后得到 5 条同构 TLV，`12/07` 记录真机 149B vs 引擎 147B，其余 4 条 nonce 记录长度完全一致。`premidHook` 将 `GPR[25]` 的 12 组 pre 中间值修正到 `REAL_PRE12 = c64ff695c17a27016ab9b7ee`；`countHook` 在 `imm=0x13` 固定 `0x14`；`fieldHook` 在 `so+0x14dc40` 注入 550B / 23 字段 `_N_` 表（须以 `Feature.OrderedField` 保序解析）。生产 fidelity 稳定为 `{installed=true, premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1}`。

### 5.3 `x-mini-wua` 长度模型与 M1g eeid 协议

令 $|\mu|$ 为 base64 字符数，原始数据长度为 $|\mu_{\text{raw}}|$。观测到的长度谱：

| 形态 | $\|\mu\|$ | $\|\mu_{\text{raw}}\|$ | 结构 |
|---|---|---|---|
| 早期短态 | 101 | 74B | 10B 信封 + 64B（4 AES 块） |
| 生产长态 | 209 | 154B | 10B 信封 + 144B（9 AES 块） |
| 真机冷/热启动主动 70102 | 241 | 178B | 信封 `ce04a7a55d4b6ab0ae14` |
| 真机 H3 长态 | 293 | 218B | 信封 `900426...` |

所有样本信封 `byte[1] == 0x04`。因此 101→209 的定量差为 **80B 正文**（5 个 AES 块），恰好对应 112B `M1g...==` base64 解码后的 82B 原始记录 = 2B 魔数 `3358` + 80B payload。

定义 128B 密文：

$$C_{128} = \mathrm{AES\text{-}128\text{-}CBC}_{K=IV=key20[0:16]}\big(\text{base64}(M1g_{112}) \parallel \texttt{0x10}^{\times 16}\big)$$

### 5.4 `key20` 硬件派生定理

通过 `libsgmain.so` 内部 SHA-1 封装 `sub_E4C48` 的指令级追踪，确认：

$$\begin{aligned}
key20 = \mathrm{SHA1}\big(&\mathtt{SG\_RSA\_DER\_141}(141\text{B}) \mathbin{\|}
\texttt{"\&com.taobao.taobao\&"} \\
&\mathbin{\|}\mathrm{st\_ino}(\texttt{"/data/user/0/com.taobao.taobao"}) \mathbin{\|}
\texttt{"\&"} \\
&\mathbin{\|}\mathrm{st\_ino}(\texttt{"/data/user/0/com.taobao.taobao/files"}) \mathbin{\|}
\texttt{"\&}\texttt{"}\big)
\end{aligned}$$

真机 inode `6521468` / `6520921` 与纯服务端 guest 的 141B RSA DER 逐字节一致；离线复验 `key20 = cd09135f5abc19a05c7d62bfeefc7b8bb2e6e742`。这**证伪**了「纯服务端 AVMP 字节码变体缺失」假说：guest 的 AVMP 本就执行 `0x118ef0(x1=20, x5=128, CIPHER=a51a9bb4...)`。

### 5.5 原位 keyswap 修复

纯服务端 AVMP 误用 `SG_SDFSDS_KEY = 37871b9b...` 解密同一条 $C_{128}$。修复策略 `installKey20EeidKeyswap()` 仅在 `0x118ef0` 命中合法 128B `M1g` 记录时原位切换 key/IV 指针为 `key20`：

$$0\texttt{x118ef0} \to 0\texttt{x118d18} \to \{0\texttt{x14dee0}, 0\texttt{x14dca0}\}$$

原生 AVMP 解出 112B `M1g`，自行完成 64B→144B 正文加密，产出 209B 长 $\mu$ 与 60B 同源 $\gamma$。

### 5.6 在线注册替代真机状态文件

`TaobaoJni.httpBridge()` 在 guest 初始化期发起两次真实在线注册：

| 端点 | 请求体 | 响应 |
|---|---|---|
| `http://cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi` | 3116B 加密硬件上报 | `{"ec":200,"ck":"<32hex>","dt":"<72B b64>"}` |
| `https://mum.alibabachengdun.com/repTg.json` | 同上 | `{"ck":"<同32hex>","dt":"<396B b64>","ec":200}` |

`dt` 经 guest AVMP 解密后进入 `SGSAFETOKEN_IN` / `sdfsd-0`，在 `0x118ef0` 产生合法 $C_{128}$ 解密调用。实验 `-Dsg.rootfs=false`（零真机状态文件映射）仍产 209B 并连续两次网关 `SUCCESS + smsSid`，证明最后一个真机文件依赖已消除。`config/pure-server-sg-inner-data-avmp.bin`（1620B）仅作为稳定加速资产。

---

## 6. 实验与结果

### 6.1 关键实验矩阵

| 编号 | 假说 $H$ | 单变量 / 观测 | 结果 | 结论 |
|---|---|---|---|---|
| E1 | 短信失败由出口 IP 额度导致 | 真机同出口连续发码成功 vs 纯服务端失败 | 真机 `SUCCESS + smsSid` | **证伪 IP 归因**，锁定请求形态/设备指纹 |
| E2 | 长短 wua 差异仅来自结构/熵 | `-Dks.selfcipher=true` 自产 335800+79B HMAC 的 M1g 与 $C_{128}$ | 原生产 209B，但网关 `419` | **证伪结构决定论**，网关校验设备绑定 80B payload |
| E3 | 纯服务端 AVMP 缺字节码变体 | 对照 guest `0x118ef0` 调用与 `SG_SDFSDS_KEY` | 同一 $C_{128}$，仅 key/IV 不同 | **证伪字节码缺失**，改为原位 keyswap |
| E4 | 需真机 `SG_INNER_DATA_AVMP` 文件 | `-Dsg.rootfs=false` + 在线 `repTg/dt` | 209B + 连续 `SUCCESS + smsSid` | **证伪真机文件依赖** |
| E5 | 网关接受 HTTP/1.1 + 同一套 41 头 | `tools/h3_image_search_http.py` 直发 | `FAIL_SYS_ILEGEL_SIGN` | 证实必须使用 H3 |
| E6 | 图搜 419 是官方挑战 | 仅改 `pageId/pageName` 为搜索页上下文 | `419 + jcappuzzle` → `200 SUCCESS punish=False` | **证伪官方挑战归因**，锁定 `extendParas` 页面上下文 |
| E7 | 响应体短是业务返回少 | 检查 `mtop_h3_client_cb.c` 缓冲与日志 | `body_accum[4096]` 且每回调清零；zstd 字典压缩 | 改为 4MB 累积 + `identity`，得 393,204B 明文 |
| E8 | 重建后 `status=?` 是签名失败 | `clog.log` 错误码 `-636` | `CIPHER_MISMATCH_ON_EARLY_DATA`（旧 `session_ticket`） | 定向清票据重试后恢复 200 SUCCESS |
| E9 | `ret=SUCCESS` 但 `items=0/1` 是网关不给商品 | 检查 `collectRec` 与 `combos[0]` | `combos[0].title="找同款"` 被误判为商品并 `return` | 改采 `combos[].insertItems` + `pages`，得 59 条 |
| E10 | 网页登录 `PRELOGIN_REJECTED` 是验证码问题 | 检查 `prelogininfo` 签名形态 | `SIGNATURE_REJECTED`（HTTP/1.1 + unidbg） | `LoginController.sendCode` 走 `sendCodeViaH3` 后 `SUCCESS + smsSid` |
| E11 | Spring `x-sign` 周期填充是 PROG 资产错 | 检查 `preferredUmtLen` | `preferredUmtLen=0` | 补 `TaobaoJni.setPreferredUmt` 后 `health=OK` |
| E12 | 旧 101B 短 wua 已足够 | 209B 与 101B 对照 | 短态被网关拒，209B 通过 | 生产形态定格 209B |

### 6.2 最终定量结果

| 指标 | 数值 |
|---|---|
| `x-sign` / `x-sgext` / `x-mini-wua` / `x-gst` / `x-umt` | 102 / 940 (count=0x14) / 209 / 60 / 32 hex |
| fidelity 补丁计数 | `premidPatchCnt=12, countPatchCnt=1, fieldPatchCnt=1` |
| 登录发码 | `success=true, ret=SUCCESS, signBackend=h3-pure-server, wuaLen=209, smsSid=sm2_...` |
| 图搜 H3 响应 | `status=200, ret=SUCCESS, sret=SUCCESS, punish=False, 393,204B` 明文 JSON |
| Spring 图搜业务结果 | `gatewayRet=SUCCESS, items=59`（真实 `itemId`、标题、价格） |
| 持久化授权缓存 | `cookieKeys=27`，跨服务重启 `loggedIn=true, authExpired=false` |
| 回归测试 | `mvn -o -B test`：79 项，0 失败，0 错误，1 跳过 |

### 6.3 失败模式分类学

| 类别 | 典型错误码 | 根因层级 | 判据与处置 |
|---|---|---|---|
| 密钥态错配 | `419 FAIL_SYS_USER_VALIDATE` | AVMP / key20 | 209B 结构正确但 80B payload 非设备绑定；检查 keyswap 与在线注册 |
| 摘要失配 | `FAIL_SYS_ILEGEL_SIGN` / `GARBAGE_X_SIGN` | 签名层 | `preferredUmtLen=0` 或 `c434` 三元组不同源 |
| 页面上下文错配 | `419 + jcappuzzle` | 70102 `extendParas` | 搜索页误用登录页 `Welcome` |
| 传输形态错配 | `FAIL_SYS_ILEGEL_SIGN` / 代理 VPN 提示 | HTTP/1.1 vs H3 | 强制 H3 |
| 接收缓冲缺陷 | `ret=SUCCESS` 但 `items=0` | C 客户端 | 4KB 截断 / zstd 压缩 / `combos` 误采 |
| 会话票据失配 | `status=?`、body 空、`-636` | QUIC 0-RTT | `CIPHER_MISMATCH_ON_EARLY_DATA`，清票据重试 |
| 业务频控 | `14100` | 服务端业务侧 | 冷却后单次验证，不当作签名失败 |

---

## 7. 工程实现与部署

### 7.1 持久化授权与过期重登

`LoginSession` 默认将授权写入 `config/login-auth/cookies.txt` + `auth.json`，独立于 `target/` 以避免 `mvn clean` 清除；容器通过 PVC 挂载 `/app/config/login-auth`。授权过期时 `POST /api/login/cache/clear?mode=expire` 保留 `autoLoginToken`，随后 `POST /api/login/relogin` 优先静默恢复，失败则经 H3 重发短信验证码并等待 `/api/login/confirm`，**绝不伪造登录成功**。

### 7.2 H3 客户端与容器化

`native-client/CMakeLists.txt` 同时支持 Windows 与 Linux；Dockerfile 多阶段构建 BoringSSL → libevent → xquic-static → `mtop_h3_client`，运行阶段安装 Python 3 + Pillow 并拷贝 `tools/*.py`、`target/classes`、`target/test-classes`、`target/cp.txt`。k8s ConfigMap 以 `JAVA_OPTS`（`-D` 系统属性）和 `APP_ARGS`（Spring 参数）注入完整同源参数；startup 探针 300s 窗口覆盖 unidbg 初始化与在线注册；Ingress 300s 超时覆盖长耗时图搜；HPA 限制单副本以匹配 `ReadWriteOnce` PVC。

### 7.3 脱敏与合规

所有手机号替换为 `<手机号>` 或 `LOGIN_PHONE` 环境变量；短时效 `x5secdata` 不缓存、不自动重发；官方验证码与拼图挑战由用户本人完成。

---

## 8. 方法论反思：走过的弯路

本报告如实记录研究中的主要弯路及其教训：

1. **过早归因于出口 IP**：业务侧 `14100` 与网关 `419` 交替出现时，多次切换 IP/代理与热点。真机同出口对照直接证伪该假说，此后确立「先做同出口真机对照」原则。
2. **混淆 20102 WUA 与 `x-mini-wua`**：长时间尝试填充 `data.riskControlInfo.wua`，直到单变量 A/B 确认网关仅密码学校验 `x-mini-wua` 本体。
3. **误判「AVMP 字节码变体缺失」**：在 `0x14dca0` 观察到 M1g 追加却未产 209B，转而去搜索不存在的字节码变体；实际是 `0x118ef0` 的 key/IV 用错。教训：**同一密文用不同密钥解密失败时，先核对密钥来源，再怀疑解释器**。
4. **全量 libc memcpy Hook 开销过大**：`frida_copy_chain.js` 导致启动超时，改为只 hook `libsgmain.so` 内部拷贝与定点回溯。
5. **把 419 当作「签名已通过」**：旧部署文档与部分研究日志沿用了该错误口径，导致图搜失败被误归为官方挑战；直到单变量页面上下文 A/B 才纠正。
6. **忽视传输层与接收端**：聚焦签名算法时忽略了 HTTP/1.1 形态拦截、4KB 响应缓冲、`Accept-Encoding: zstd` 与 `combos[0].title` 误采；这些工程缺陷与密码学问题同样决定端到端成败。

**提炼的方法论**：（i）以可证伪的 PASS 谓词为唯一准绳；（ii）每轮只改一个变量并保留 A/B 产物；（iii）先建立真机同出口/同身份对照，再谈归因；（iv）密码学层、传输层、解析层分别建立健康探针；（v）及时将阶段性结论标注状态，防止旧文档误导后续实验。

---

## 9. 局限与未来工作

1. **80B M1g payload 的签发源**：当前由服务端在线注册资产（`SG_INNER_DATA_AVMP` / `repTg/dt`）提供设备绑定的 payload；完全从零纯算法推导该 80B 内容仍未完成，且自产伪 payload 被网关判 419。这是最后一个依赖服务端在线签发的环节。
2. **`x-umt` 独立本地生成**：22301 独立生成路径已证伪，生产正式依赖 SG_NET 服务端 `ck`；若需完全离线自产，需另寻服务端认可的 UMID token 签发机制。
3. **多副本横向扩展**：持久化授权 PVC 为 `ReadWriteOnce`，当前 HPA 限制单副本；多副本需 `ReadWriteMany` 存储与每副本独立授权缓存。
4. **Linux 镜像构建未在本次会话实机验证**：本机 Docker daemon 未运行，k8s 清单已通过 `kubectl kustomize` 渲染校验，Linux 原生 H3 客户端的 Docker 构建需在具备 Docker 环境的 CI 中执行一次端到端验证。
5. **风控动态性**：出口 IP、设备画像与业务频控属于服务端动态策略，本报告结果应在合规授权的研究范围内复现。

---

## 10. 结论

本文完成了纯服务端 MTOP 四头签名、209B 长 `x-mini-wua`、短信登录、过期重登与拍立淘识图搜索的全链路复现。核心结论是：**移动端安全协议的服务端复现不是若干独立算法的堆砌，而是一个以设备态同源性为约束、以传输通道与业务上下文为边界的耦合系统**。通过形式化建模与单变量 A/B 实验，我们定位并修复了密钥误用、页面上下文错配、传输形态错配与响应解析缺陷四类关键问题，最终在零真机运行态文件条件下达到真实网关 `SUCCESS` 与 59 条真实商品输出。研究过程与产物已完整归档，可为同类协议互操作研究提供可复现的方法论与工程基线。

---

## 附录 A：复现命令

```bash
# 1) 单元测试与编译
mvn -o -B test

# 2) 70102 现场四头导出（不发包）
java -cp "target/classes;target/test-classes;$(cat target/cp.txt)" \
  -Dexport.profile=config/pure-server-device.json \
  -Dsg.rootfs=true -Dsg.rootfs.dir=target/rootfs/default \
  -Dsg.sgext.fields.config=config/pure-server-sgext-fields.json \
  -Dexport.api=mtop.alibaba.havana.login.smssend \
  com.taobao.search.sign.PureServerSignExport

# 3) 纯服务端 H3 发码（手机号由参数或 LOGIN_PHONE 注入）
python tools/pure_server_login_test.py <手机号> C_pure_run1

# 4) H3 拍立淘识图
python tools/h3_image_search.py "C:/tmp/tb_img/iphone18-pro.png" C_plt_final_1

# 5) 单变量页面上下文 A/B
python tools/h3_ab_probe.py --api mtop.relationrecommend.PailitaoRecommend.recommend \
  --data-file target/h3-image-search-data.json \
  --page-url "taobao://s.taobao.com/search" \
  --page-name "com.taobao.search.uniform.SearchActivity"

# 6) 部署清单渲染与镜像构建
kubectl kustomize deploy/k8s
docker build -f deploy/Dockerfile -t taobao-search-unidbg:1.0.0 .
```

## 附录 B：核心产物索引

| 类别 | 路径 |
|---|---|
| 统一规格 | `docs/algorithms/FOUR_HEADERS_SPEC.md` |
| 各头专项 | `docs/algorithms/X_SIGN.md`、`X_SGEXT.md`、`X_MINI_WUA.md`、`X_UMT.md` |
| 过程复盘 | `docs/algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md` |
| 架构与部署 | `docs/ARCHITECTURE.md`、`deploy/README.md`、`deploy/k8s/*` |
| 核心代码 | `src/main/java/com/taobao/search/{sign,jni,service,controller}/` |
| H3 客户端 | `native-client/mtop_h3_client.c`、`mtop_h3_client_cb.c`、`CMakeLists.txt` |
| 实验脚本 | `tools/h3_image_search.py`、`tools/h3_ab_probe.py`、`tools/pure_server_login_test.py`、`tools/verify_pure_server_pipeline.py` |
| 资产与缓存 | `config/pure-server-*`、`config/login-auth/`（gitignore） |

## 参考文献

1. Alibaba Group, *MTOP App Gateway Protocol & SecurityGuard Native Command Specification*（逆向整理，见 `docs/research/HOOK_GUIDE.md`）。
2. 看雪论坛帖子 292631，《x-sgext 二字节 XOR 与设备字段表结构分析》（模型引用见 `docs/algorithms/X_SGEXT.md`）。
3. 《x-mini-wua，设备指纹 B，SG native 生成的另一种 wua blob，高熵 crypto》（研究参考，见 `docs/algorithms/X_MINI_WUA.md` §5）。
4. IETF, *RFC 9000: QUIC: A UDP-Based Multiplexed and Secure Transport*；*RFC 9114: HTTP/3*。
5. unidbg / xquic / BoringSSL / libevent 开源项目源码（`vendor/`、`src/main/java/com/github/unidbg/`）。
6. 本项目内部实验记录与 A/B 产物：`docs/algorithms/X_MINI_WUA.md` §5.16–§5.27、`docs/research/XSGEXT_ANALYSIS.md`、`docs/research/XSIGN_PURE_SOURCE_TRIAGE.md`、`target/h3-verify-*.log`。

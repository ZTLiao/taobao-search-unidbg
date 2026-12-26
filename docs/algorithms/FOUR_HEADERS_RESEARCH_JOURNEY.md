# 四头算法排查全过程复盘：从 `ILEGEL_SIGN` 到 `SUCCESS + smsSid`

> 状态：**复盘文档（已脱敏）**。记录 `x-sign` / `x-sgext` / `x-mini-wua` / `x-umt` 四个 MTOP App 私有头从“完全黑盒”到“现场同源产出并通过真实网关验收”的完整摸索过程：做对了什么、走弯了哪些路、哪些假设被实验证伪、最终的正确方法是什么。
> 唯一验收判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` + 有效会话。`EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` 均不算通过。
> 算法结论以 [`FOUR_HEADERS_SPEC.md`](FOUR_HEADERS_SPEC.md)（最终统一规格）与 [`X_SIGN.md`](X_SIGN.md)、[`X_SGEXT.md`](X_SGEXT.md)、[`X_MINI_WUA.md`](X_MINI_WUA.md)、[`X_UMT.md`](X_UMT.md) 为准；本文只讲**过程、证据与方法**，其中 101B 短 wua 属阶段性结论，最终生产形态为 209B 原生长 wua（见 `X_MINI_WUA.md` §0、§5.16–§5.27）。原始逐条记录见 `docs/research/XSGEXT_ANALYSIS.md`（续一~续九十八）、`XSIGN_PURE_SOURCE_TRIAGE.md`、`LOGIN_419_PLAN.md`、`HOOK_GUIDE.md`。

---

## 0. 一页结论

四个头不是四个独立算法，而是**同一次 native 调用里的同一个签名现场**：

```text
                        a1 = SignContext.buildInput(...)   # 22 槽、& 拼接
                                     │
x-mini-wua ──┐                       │
             ├── APPENDED = '&' + x-mini-wua + '&&' + x-sgext
x-sgext    ──┘                       │
                                     ▼
                        c434 = MD5(a1 || APPENDED)          # 16B
                                     │
                                     ▼   AVMP 白盒变换（PROG/TBL/OUT）
                        x-sign = base64(payload 76B 的手写编码，102 字符)
```

| 头 | 最终形态（纯服务端验收值） | 生产路径 | 研究/纯算路径 | 关键机理 |
|---|---|---|---|---|
| `x-sign` | 102 字符 | `doCommandNative(70102)` 现场产出 | 研究：PROG 资产（固定静态态，Python 等价实现见 `tools/xsign/`） | 22 槽 `a1` + `APPENDED` → `c434` → AVMP 白盒 → 76B payload 手写 base64 |
| `x-sgext` | 940 字符 / `count=0x14` / `pre12=REAL` | 70102 现场产出 + 三类 fidelity 补丁 | `tools/sgext_codec.py` 编解码、`SgextFieldListBuilder` 字段表 | 550B `_N_` 字段表 → 2 字节 XOR 编码（body 密钥带 `0x12` 偏移）→ base64 |
| `x-mini-wua` | 101 字符（短 wua） | 70102 内 `getSecurityBodyDataEx(style=8)` 现场产出 | 只做过 A/B 注入探针 | 设备态指纹；与 `riskControlInfo.wua` 是两个不同字段 |
| `x-umt` | 32 位 lowercase hex | SG_NET 下发 `ck` → `preferredUmt` → 22302 回调 | 独立 32B native token 从零生成未完成 | 设备会话 token，必须与其他身份同源 |

**三条最贵的教训**（后文会反复出现）：

1. **判据错了，全盘皆错**：`419` 不是失败，是“签名层已过、卡在风控”；`FAIL_SYS_ILEGEL_SIGN` 也不一定是签错了，可能是**请求头不完整**（少了 16 个 H3 头）。
2. **解码器错了，会凭空造出一个“缺口”**：`x-sgext` body 区长期用错 XOR key，导致解出的全是噪声，追了几周的“缺 `type=12 id=07`”其实是解码口径 bug。
3. **先问“输出在哪里被写出来”，再问“算法是什么”**：`x-sign` 的 OUT 编码链、`x-sgext` 的 `store8` 写出点、550B 字段表的 `SG_BufferAppend` 入口，全部是从写出点反推才打穿的，猜算法名一次都没成功。

---

## 1. 起点：最初的问题与最初的错误认知

项目最早的目标很朴素：纯服务端模拟淘宝 Android 客户端访问 MTOP，先从免登录搜索开始。当时对四头的认知几乎全是错的：

| 早期认知 | 实际情况 | 纠正时间 |
|---|---|---|
| `sign` 就是 H5 那套 `_m_h5_tk` MD5 | App 网关要的是四头；`h5` 与 `app` 是两条完全不同的签名路径 | 2026-11-22 |
| `x-sign` 是“固定模板 + 填空” | 76B payload 里 16 个动态槽由 AVMP 白盒非线性扩散产生，且 base64 尾字符是手写编码 | 2026-12-22 |
| 四个头可以分别构造/替换 | `x-mini-wua`、`x-sgext` 直接进入 `c434` 摘要；换一个就必须重算 `x-sign` | 2026-12-21 |
| `x-sgext` 只有编码格式问题 | 格式对，但字段表装配量级不对（183B/8 字段 vs 550B/23 字段），且 pre12 是固件常量 | 2026-12-24 |
| `wh_ttid=pc` 是传输层/设备态/IP 问题 | 根因是 `x-umt` 全零，网关判定伪造 token | 2026-11-24 |
| 网关拒绝一定是“签名不合法” | 请求形态不完整（28 头 vs 44 头）也会被前置校验拦下 | 2026-12-20 |

**第一阶段的正确动作**是把“能用”和“能过签”分开：unidbg 跑通 `JNI_OnLoad → RegisterNatives(JNICLibrary.doCommandNative) → init 链 10102/10101/10103/10104 → 70102`，先能出四头，再谈像不像。这一步的价值是建立了可复现的**本地黑盒**，后面所有 A/B 都建立在它之上。

---

## 2. 阶段总览时间线

```text
2026-11-22  11-23  打通 unidbg 70102；区分 H5/App；协议层探针
2026-11-24          header 变体矩阵 → 锁定 wh_ttid=pc 根因 = x-umt 全零
2026-11-25          签名健康守卫 SignHealth；JNI 代理抓到 199 次回调 → UTDID/包名/版本名缺失
2026-11-26          x-umt 同源、UMID/AMDC 链路研究、WUA 20102 现场值
2026-12-04          登录签名层首次越过（419），x-sgext 被隔离为唯一未匹配头
2026-12-05          x-sgext 攻坚启动：IDA UVM、XOR key、穷举排除、模拟器对照
2026-12-18 ~ 12-19  id=07 / count 决策链、r25、行为表、descriptor —— 大段弯路
2026-12-20          终局三：真机 44 头 ground truth → 纯服务端首次 x-aserver-sret=SUCCESS
2026-12-21          输出切片、sgext 编码算法还原、计数位图、base64 机制实证
2026-12-22          x-sign 纯算三路：OUT 编码链、确定性 syscall、12/12 窗口、full16 PROG 闭环
2026-12-23          冻结 APPENDED、三路切片防碰撞、真机 44 头验签、premid/count 补丁移植、261B mini-wua 定位
2026-12-24          550B 字段表决定性突破、fieldHook 落地、syscall 修复、GPR25、body key 0x12 口径修正
2026-12-25          严格纯服务端 SUCCESS + smsSid；仓库大清洗；本文档
```

### 2.1 2026-11-22 ~ 11-26：把“黑盒”变成“可对照的黑盒”

- **协议分流**：确认 app 网关 `https://acs.m.taobao.com/gw/` 要四头，H5 要 `_m_h5_tk`。这一刀切干净之后，所有“sign 不对”的讨论都只在 app 路径上。
- **真机 ground truth**：Frida hook 真机 `buildParams` / 70102，拿到 15 段 INPUT 形态与四头长度区间。第一次知道“像真的”长什么样：`x-sign` 高熵、`x-sgext` 几百字节、`x-mini-wua` 101B 或 261B、`x-umt` 32 hex。
- **header 变体矩阵**（决定性）：把四头和 `m-*` 头逐个开关组合，结果如下（节选）：

  | 变体 | 结果 | 是否触发 bixi 登录墙 |
  |---|---|---|
  | 四头 + 真机公共参数 | `USER_VALIDATE` | 是（`wh_ttid=pc`） |
  | 仅 `x-sign` / 仅 `x-umt`（SG 值） | `USER_VALIDATE` | 是 |
  | 仅 `x-umt` 换成真机常量 | `ILEGEL_SIGN` | **否** |

  打印 SG 产出发现 `x-umt = 000000000000000000000000`。根因锁定：**全零 `x-umt` 触发 bixi**，不是 TLS、不是设备态、不是出口 IP。而 `x-sign` 与 `x-umt` 绑定，单换头只会从“风控墙”掉进“验签失败”，这也解释了为什么“事后替换”永远修不好。
- **签名健康守卫**（`SignHealth`）：在根因修好之前，先做工程止损。`isGarbageSign()` 对 base64 解码结果按 period=1..8 找最长连续重复游程，`>=12` 判垃圾（实测垃圾签名 best=22，真机高熵 best<=5）。`SignerRouter` 在签名不健康时直接抛错，**禁止静默降级**（mock 与降级路径已删除）。这条守卫后来一直是防线：宁可失败，不发垃圾签名。
- **JNI 回调全量抓取**（决定性）：用动态代理包住 `TaobaoJni`，记录 70102 期间 199 次回调，发现三个关键命令全返回空串：`doCommandForString(0x87/135)`（UTDID）、`0x7a(122)`（包名）、`0x7b(123)`（版本名）。此前“native 不可修”的结论被推翻——不是不可修，是补环境少补了回调。修复后 `x-sign` 不再周期填充，`x-umt` 不再全零，`wh_ttid=pc` 消失。
- **同源原则确立**：`SignContext` 的 `utdid/deviceId/ttid` 必须与 HTTP 头、`data.loginInfo` 严格同源；`TaobaoJni.configureDevice(...)` 必须在每次 SG 调用前执行。后来 `x-umt`、`x-mini-wua`、`x-sgext` 的所有修复都遵循这一条。

### 2.2 2026-12-04：签名层“过了”，但没人敢说过了

登录链路首次从 `FAIL_SYS_ILEGEL_SIGN` 变成 `419 USER_VALIDATE`。阶段判断：**签名层已通过，剩余是账号/风控验证**。但当时四个头里 `x-sgext` 与真机形态差异最大（长度约 420 vs 772–976），被隔离为“唯一未匹配头”，成为下一阶段主攻对象。

这里埋了一个后来才纠正的判据问题：419 本身是“通过签名层”的证据而不是失败，但也不能当成最终验收。最终判据必须固定为 `SUCCESS + smsSid + 有效会话`。

### 2.3 2026-12-05 ~ 12-19：x-sgext 的漫长隧道

这一段是全程最曲折的部分，值得逐条记住“哪些方向被证伪”：

1. **格式先行**：从真机样本解出 `byte0=0x24`、`byte1=count`、`k0=raw[2]^0x23`、`k1=raw[3]^0x31`，pre 区 `raw[4+i] ^ (k0,k1)[(1+i)%2]`。编解码往返 EXACT，这部分一直是对的（body 区除外，见 2.6）。
2. **静态溯源全部落空**：字符串全 0 命中、命令号 70102 只在混淆函数命中、调用链只到通用框架层、`sub_115D60` 序列化器运行时排除。
3. **UVM/AVMP 运行态还原**：用 IDA MCP 还原解释器架构、bundle 加载、handler 语义（`handler_17D424` 一度被误判为立即数装载，后纠正为 `ADD_IMM`）。
4. **大量“开关”假设被证伪**：`uf_sw` 状态开关、BSS 开关 `base+0x5329a8/0x5329c9`、UVM 门控立即数补丁、直接改 r25、改脚本、descriptor 追加、48 项派发表……全部做过受控实验，要么无效，要么触发 `SecException 70102 9907/9904`（完整性校验）。
5. **关键纠错：r25 不是能力位图**。连续多轮把 `r25=0x1040` 当成“能力缺 1 位”，做了帧互换、init 循环、补丁路径等大量工作，最后确认 **r25 是循环索引/帧状态**，不是开关。这是全程最大的弯路之一。
6. **id=07 的真相**：早期认为“缺 `type=12 id=07`”，后期发现：
   - `id=00` 与 `id=07` 是两条独立条件；
   - `count=0x13/0x14` 与行为表字段内容无关；
   - 最终在 12-24 发现 **旧解码器 body key 用错**，`12/07` 其实是存在的，只是被解成了噪声。
7. **模拟器路线**：环境确实能打通到 SG native，但初始化不稳定；A/B 结果与 unidbg 一致，不能用来绕过缺口。
8. **真机对照方法**：WiFi 真机 + frida-server + 单点只读 hook。注意真机进程名是“淘宝”，按包名过滤会漏；多地址 hook 与 `Thread.backtrace` 会触发 SG 反调试导致 app 退出，只能单点、轻量、只读。

这一阶段的产出不是“修好了”，而是把搜索空间收敛到：**输出层写法、`_N_` 表装配、pre12/count 三个常量、syscall/运行时态**。后面逐一打穿。

### 2.4 2026-12-20：终局三——44 个头，纯服务端首次 `x-aserver-sret=SUCCESS`

两条决定性证伪推翻了“x-sign 是 Native 绑定态、不可迁移”的结论：

1. **签名来源一致性**：`nativeSearch` 触发后，`buildParamsOut` 的四头与 `innerSign.r()` 真正发包的四头逐字节一致（`same=True`）。没有用错签名。
2. **真机实际发送的 H3 头**：hook `xqc_h3_request_send_headers@libxquic+0x369a4`，真机发 **44 个头**，服务端此前只发 **28 个头**，少了 16 个。

用同一次真机签名的 44 头 + body + QUIC ticket 重放，结果：

```text
:status = 200
x-retcode = FAIL_BIZ_IV_BIZ_ERROR   ← 业务层响应（网关已放行）
x-aserver-sret = SUCCESS            ← 首次纯服务端拿到
x-protocol = HTTP/3.0
```

缺失的关键头包括 `x-bx-version: 6.8.260901`、`x-location`、`x-regid`、`a-orange-dq`、`c-launch-info`、`x-nw-fm`、`x-tb-user-interface-style`、`x-tb-user-font-setting`、`x-social-attr`、`x-system-lang`、`x-region-channel`、`x-app-conf-v`、`x-user-unit`、`x-extdata`、`cro-privacy-recommend-switch`、`Accept-Encoding: zstd, gzip`。另外头值中的 `+` 在 H3 传输时编码为 `%2B`，必须按原始字节发送。

**方法论意义**：在把“签名算法”当成嫌疑犯之前，先确认“请求是否完整”。一个缺失的头就能让所有真签名都返回 `ILEGEL_SIGN`。当时如果继续沿“不可迁移”往下猜，会彻底走反。

### 2.5 2026-12-21 ~ 12-22：x-sign 纯算三路打通

目标：不靠真机桥，从零生成 `x-sign`。公开资料给出骨架（看雪 292631 / 293456 / 284292 / 291533），但资产（`PROG/TBL/OUT/XTMPL`）要自己从当前 SO 提取。实际走通的顺序：

1. **先还原 OUT 编码链**（从输出写点往回推）：
   - 早前把 `0x117794/0x117800` 的 base64 表读取误判为 `x-sign` 编码路径，实测那是 `x-sgext` 的 TLV base64；
   - `x-sign` 不是“固定模板填空”，而是 **76B payload 的手写 Base64**；
   - 反推公式（6 个样本全部命中）：

     ```text
     x-sign = b64(payload[:75]) + A[payload[75] >> 2]
                                + A[((payload[75] & 3) << 4) | (payload[74] >> 4)]
     ```

     最后一个字符的低 4 bit 来自 `payload[74]` 的高半字节——手写编码器没有清零 pad bit，标准 base64 会在这里差一个字符；
   - 逐字节稳定性分析给出 16 个动态槽：`[9] + [11..21] + [69] + [70] + [71] + [73]`，其余 76 字节由设备指纹/计数器/固定头组成。`device_blob` 最后一字节 offset 69 是独立动态字段，之前把它算进固定设备指纹导致误判“不稳定”。

2. **消除入口非 c434 依赖（确定性工程）**：
   - 固定 `/dev/urandom`、`System.currentTimeMillis/nanoTime`、`clock_gettime` 后 `x-sign` 仍 4/4 distinct；
   - 逐个排查发现真正来源是 `UnixSyscallHandler.gettimeofday64()` 调用 `currentTimeMillis()`；
   - 新增 `DeterministicARM64SyscallHandler` / `DeterministicARM64Emulator` / `DeterministicEmulatorBuilder`，在 `-Dsg.fixed.random.seed` 下启用；
   - 结果：同 JVM 4 个全新 emulator `distinct=1 of 4`，`cross-process-stable=true`。
   - **诚实边界**：跨 JVM 进程仍有残留熵（`x-mini-wua` 尾部随进程变化），所以 A/B 提取必须在**同一 JVM 进程内**做。

3. **符号切片与闭环**：
   - 修正切片器六项精确性问题（静态地址不建符号、恒等 store 不建节点、字节级别名、部分读取 `extract/combine`、多载荷配对、叶子缓存键纳入 A/B）；
   - 连续窗口 `[110000,166000]` 重放约 2230 万条指令，`align_errors=0`，定位首个 A/B 分叉（`md5(data)` ASCII）、`c434` 物化、白盒状态链、12 个动态字符写出点；
   - 输出切片 380 节点、12 个 TBL 查表叶 + 6 个前沿状态字，A/B 12/12；
   - 修正 `avmp_guided_replay.py` 每步隐式覆写 x25/frame/stack 的问题（`SnapshotSync`），并给设备 trace 做 GPR 对齐（`avmp_trace_gpr_align.py`），最终 full15/full16 把前沿字全部归约到摘要输入 `md5(data)` 的 ASCII 区间；
   - `target/xsign-prog-full16.json`：28134 步直线 PROG，`unsupported=0`，A/B 各自 `match=1`；`pure_xsign_generator.py` 与研究的直线 PROG 解释等价（Java 侧 `XsignProgSigner` 后端已废弃删除，仅保留研究脚本）。

4. **泛化边界（重要，不夸大）**：
   - A/B 两路会碰撞（`A==B != C`），于是做了三路同步切片 `avmp_symbolic_slice3.py`，三路资产在 A/B/C 上 13/13；
   - 四样本留出验证（quad4 A/B/C 抽 PROG，测 D）：D 上有 12/13 不匹配 → **样本差分折叠不等于通用算法**；
   - 严格纯服务端验收最终走的是 70102 现场同源路径，而不是固定静态态 PROG 资产。

5. **冻结 APPENDED 的教训**：
   - 曾以为只冻结 `x-mini-wua` 就够，结果 `fresh` PROG 对 `probe-T` 的 `appended` 逐字符一致，但对 `live-A` 有 89/102 字符不同；
   - 结论：`x-sign` 的**静态 90 字符也依赖 `c434`**（即依赖完整 `APPENDED`），`x-sgext` 必须与 PROG 提取现场逐字节同源；
   - 冻结旧 `t` 的 `APPENDED` 配新 `t` → `FAIL_SYS_ILEGEL_SIGN`；同源三路 PROG 配冻结 APPENDED → 越过验签但报 `EXPIRED`。说明**设备指纹内的 `x-sgext` 时间戳与请求 `t` 必须同源**。

### 2.6 2026-12-23 ~ 12-24：x-sgext 决定性突破

这是“从形似到神似”的两天，关键事件按顺序：

1. **看雪 292631 对照**：模型一致——`SG native 采集 → _N_ 字段表 → 2 字节 XOR 编码 → base64`；`x-mini-wua` 是 SG native 高熵 blob；离线纯算时二者与 `x-sign` 同源。核对发现编码本身没错，错的是生产引擎的三个常量/字段表。
2. **`pre12` 修复**：
   - 生产 `x-sgext` pre12 原为 `9969213d9969213d6a5f67e2`（UNIDBG 常量），真机固件常量为 `c64ff695c17a27016ab9b7ee`（REAL）；
   - 在 UVM `store8` handler `so+0x18e05c` 对 `GPR[25]` 的 vreg3 做 XOR `PREMID_DELTA=5f26d7a85813063c00e6d00c`（12 组/次），即 `premidHook`；
   - `sgextSigning` 只在 70102 窗口置位，每次签名重置索引，保证多会话稳定。
3. **`count` 补丁**：`countHook` 在 `imm=0x13` 处（`so+0x180ec0`）固定为 `0x14`。
4. **550B `_N_` 字段表（决定性突破）**：
   - 真机单点 hook `SG_BufferAppend (so+0x14dc40)`：`_N_` 表主缓冲字段列表 **550B / 23 字段**；unidbg 同位置只有 **183B / 8 字段**（UVM 驻留区静态常量，`src=0x40ca4460`）；
   - 真机独有 15 字段（id `0, 9, a, b, f, 12, 14, 1b, 1c, 1d, 1e, 20, 23, 24, 33`），值落在 `config/sgext-device-fields.json`（脱敏设备能力/传感器/几何量）；
   - 因果注入验证：替换为真机字段列表后，body 308B → 674B，raw 339B → 705B，对齐真机量级（685B/716–743B）；`6e 12` 0 → 7、`6e 62` 1 → 3、`0x7c` 段 10 → 26。说明下游 XOR/base64/c434 链路本身没问题；
   - 落成引擎补丁 `fieldHook`：在 `SG_BufferAppend` 入口按 `0_0Aw_` 前缀 + `len>=100` 识别静态模板，替换为 `0x45000000` 上生成的字段列表（`fieldPatchCnt`）；
   - **排序坑**：`SgextFieldListBuilder` 必须用 `JSON.parseObject(text, Feature.OrderedField)`，fastjson 默认 HashMap 会打乱字段顺序；真机顺序不是 ID 数值序（`_33_` 在 `_28_` 前，`_31_` 在 `_29_` 前）。按固定 `-Dsg.fixed.time.ms` 注入时间戳时，生成结果与真机 `target/real-ntable-550.txt` 550/550 字节逐字节相等；
   - 引擎端到端（不挂探针 hook）：`x-sgext` base64 452 → 940，raw/body 704/673B，pre12=REAL，连续 3 次签名 2 次命中（第 3 次走缓存短分支）。
5. **syscall 补齐与 GPR25 污染**（让后台采集线程不再崩）：
   - `mincore(232)`、`socket(198, AF_NETLINK SOCK_RAW)`、`fstatat(79, NULL)` 三项在 `DeterministicARM64SyscallHandler` 精确接管（原 `-Dsg.syscall.fix` 开关已移除，现始终生效），补上父类未实现/抛异常/NPE 的洞；
   - GPR25 污染源头不是 `dlsym`，而是 unidbg 把 JNI 函数表与 `svc #N; ret` 桩放在同一块 R-X `svcMemory`，AVMP 把桩字节当数据解引用；尝试过清零 reserved、影子桩、扩展桩等方案均无效（且会触发反调试/死循环），最终曾以 `-Dsg.gpr25.fix` 重定向到零填充缓冲（该探针开关已随研究代码移除）；
   - 纠正 syscall 口径：`x6=178` 是 `gettid` 不是 `getrandom`（此前误用 x86_64 表）。
6. **“85 次循环”归因证伪**：真机只读 dump 证明 `so+0x2d19e8` vtable 与 `so+0x2d1a90` 48 项表两端逐项一致，调用点相同；`gate`/`node24` 签名期 0 次。15 个字段差异不该归因于此。
7. **body key `0x12` 口径修正（决定性）**：
   - `sgext_codec.py` 原先把 `(k0,k1)` 同时用于 pre 与 body；`decode_sgext.py` 的 marker 自适应反推显示 body key 是 `(k0^0x12, k1^0x12)`，两样本差值恒为 `0x12 0x12`；
   - 修正后 `decode(encode(raw))==raw` EXACT，之前基于旧口径的 `6e12 / 6e62 / 7cseg / 12_07=false` 统计全是噪声；
   - 新口径下真机与引擎补丁对比：TLV 记录数均 5、`12/07` 149B vs 147B、`10/00 11/08 10/03 10/05` 长度与内容完全一致，剩余差异收敛到 `12/07` 的动态子行为序列与 SG 内部 PRNG nonce；
   - 同时纠正“6b58 与 1e6e 二选一”的误判：两者是可并存的两种形态；`6b58@...` 偏移 9 的组数差异（真机多为 `0x08/0x09`，unidbg 1 组）仍成立，但属于另一条路径。

### 2.7 2026-12-23 ~ 12-25：mini-wua、umt 与最终验收

- **`x-mini-wua`**：真机 70102 直产 261B/长 wua，unidbg 同版本 SO 产 101B。定位到长 wua 来源为 `SG_INNER_DATA → SGSAFETOKEN_IN` 二级解密 → `sdfsd-0/eeid`（`M1g` 开头）；二级 key 含型号与文件 inode，已做 `InodeSimpleFileIO`、真机 inode 表、rootfs 挂载等保真，仍未能让 unidbg 消费真机 `SGSAFETOKEN_IN`；解出的二级解密 VM 直线 PROG 可离线重放（2501 步全对齐），但缺口在“密文 → eeid”这一级。
  - 生产可用的是 101B 短 wua，真实网关与业务层都已接受；
  - **踩坑记录**：把 101B `x-mini-wua` 填进 `data.riskControlInfo.wua` 会被判异形 wua，稳定返回 `14100 FAIL_BIZ_IV_BIZ_ERROR::验证码发送次数过多`；纯服务端模拟设备没有历史 285 字符长 wua token，该字段必须留空 `""`。清空后同一身份与出口立即 `SUCCESS + smsSid`。
- **`x-umt`**：采用 SG_NET 服务端下发的 32 hex `ck` 覆盖 `preferredUmt`（始终采纳，原 `sg.umid.adopt-ck` 开关已移除），由 22302 回调提供给 native，`x-umt` 与签名上下文同源。独立从零生成网关认可的 32B native UMID token 仍未完成（`unidbg` 后端有 UMT 一致性守卫）。
- **最终纯服务端验收**：全新随机模拟设备身份 + `config/pure-server-build.prop` + 纯服务端 38 头 H3（头族由真机 44 头 ground truth 收敛而来，另含 H3 伪头）：

  ```text
  t=1798157356  phone=<手机号>  utdid=FCFq4UdAEBL51omOuoTEOzUo
  x-sign=102  x-sgext=940(count=0x14)  x-mini-wua=101  x-gst=60
  :status=200  x-retcode=SUCCESS  x-aserver-sret=SUCCESS
  smsSid=sm2_ym48je8rgojlqdl9svqbi3x1uddcc2xi
  ```

  离线自检 `verify_pure_server_pipeline.py` 连续 3 轮全新身份均为：`sign=102 sgext=940 mini=101 count=0x14 pre12=c64ff695c17a27016ab9b7ee leaks=0`。

---

## 3. 假说—实验—证伪总表

> 用途：以后遇到“看起来很像根因”的猜想，先查这张表，避免重走。

| # | 假说 | 实验 | 结论 | 教训 |
|---|---|---|---|---|
| 1 | `wh_ttid=pc` 是 TLS/HTTP2 传输层指纹 | 原生 TLS 通道 + header 变体矩阵 | 证伪；根因是全零 `x-umt` | 用隔离变量的矩阵，不要用叙事 |
| 2 | 设备态伪装修复可过 bixi | 换设备字段/出口 IP | 证伪 | 先确认“哪个头在触发” |
| 3 | 真机 x-umt 替换头即可 | 单换头 | 掉进 `ILEGEL_SIGN`，因为 `x-sign` 与 umt 绑定 | 事后替换破坏同源性 |
| 4 | 注入 `umid_token_store.xml` / rootfs 可修 x-sign | 文件注入、SP 桥 | 证伪；SP 全程只有 save 没有 read | 先证明数据流过哪条路径 |
| 5 | 70102 的 native 不可修 | JNI 动态代理抓 199 次回调 | 证伪；缺少 UTDID(135)/包名(122)/版本(123) 回调 | 先看 native 向 Java 要了什么 |
| 6 | 网关 44 头重放仍 ILEGAL 说明签名不对 | 真机同步签名 + 44 头重放 | 证伪；补上 16 个头后 `x-aserver-sret=SUCCESS` | 请求形态是验签前置条件 |
| 7 | `x-sgext` 生成链在静态字符串/命令号/调用链里 | 全量 strings、xref、调用链 | 全部 0 命中；生成在 UVM 字节码内 | 静态找不到就转运行态输出 |
| 8 | `sub_115D60` 是 sgext 序列化器 | 运行时命中检查 | 证伪（高度相似但非该路径） | 相似 ≠ 同一 |
| 9 | `handler_17D424` 是立即数装载 | 反汇编语义复核 | 纠正为 `ADD_IMM` | handler 语义要复核 |
| 10 | `uf_sw` / BSS 开关 / 门控立即数 / r25 可改出 `count=0x14` | 多轮受控补丁 | 无效或触发 9904/9907 | 猜“开关”不如追数据源 |
| 11 | r25 是能力位图，差 1 位 | 帧互换追踪、init 循环复现 | 证伪；r25 是循环索引/帧状态 | 别把索引错认成位图 |
| 12 | 缺 `type=12 id=07` 记录 | 旧解码口径比对 | 证伪；body key 应是 `(k0^0x12,k1^0x12)` | 解码器必须先 roundtrip 自证 |
| 13 | 15 个字段差异来自 85 次 vtable 循环 | 真机只读 dump vtable/48 项表 | 证伪；两端逐项一致、签名期 0 次 | 阴性结果也要落盘 |
| 14 | `_N_` 字段列表只能靠动态采集复现 | 真机 550B 字段表 A/B 注入 | 550B/23 字段可直接补环境复现，550/550 字节相等 | 找到注入点后，补数据比逆采集器快 |
| 15 | `x-sign` 是固定模板填空 | 6 样本 payload 稳定性分析 | 证伪；76B payload 手写 base64，16 个动态槽 | 从输出编码反推 |
| 16 | `0x117794/0x117800` 是 x-sign 的 base64 表 | 输入/输出样本核对 | 证伪；那是 x-sgext 的 TLV base64 | 地址相似不代表用途相同 |
| 17 | 固定 urandom/clock 后签名就确定 | 4 emulator 对比 | 仍 distinct；真正来源是 `gettimeofday64` 的 `currentTimeMillis()` | 确定性要逐层验证到 1/4 |
| 18 | 两路 A/B 差分可抽通用 PROG | 四样本留出 D | D 上 12/13 失败；三路也仍有残余碰撞 | 要有留出集，别用拟合冒充算法 |
| 19 | 冻结 mini-wua 就够生成 x-sign | live-A vs fresh 对比 | 证伪；静态 90 字符也依赖完整 APPENDED | 同源是逐字节的 |
| 20 | 旧 `t` 冻结 APPENDED 可配新请求 | 直发 | 旧 t 配新 t → ILEGAL；同源配冻结 → EXPIRED | `x-sgext` 时间戳与 `t` 同源 |
| 21 | 101B mini-wua 可当 `riskControlInfo.wua` | 业务请求 | 稳定 `14100`；留空后 `SUCCESS` | 同名不同字段，别想当然 |
| 22 | 长 wua 可让 unidbg 消费真机 `SGSAFETOKEN_IN` 解出 | inode/rootfs/扫描 | 仍 101B；缺口在二级解密“密文→eeid” | 记录边界，不要宣称已解决 |

---

## 4. 正确的摸索方式（方法论）

这部分是全文最该被复用的内容。按重要性排序：

### 4.1 判据先行：先定义“什么叫过了”

- 唯一判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` + 有效会话。
- 明确把 `EXPIRED`、`419`、`14100`、`FAIL_SYS_ILEGEL_SIGN` 列为**不算通过**，但给它们正确语义：
  - `419 / USER_VALIDATE`：签名层可能已过，卡在风控/账号挑战；
  - `EXPIRED`：签名越过，但时效窗不对（比对 `t` 与 `x-sgext` 内时间戳）；
  - `14100 / FAIL_BIZ_IV_BIZ_ERROR`：业务层字段形态问题（如异形 `riskControlInfo.wua`、验证码频控）；
  - `ILEGEL_SIGN`：可能是签错，也可能是**请求头不完整**，先查 header 数再查算法。
- 没有稳定判据时做 A/B 只会得出“看似相关”的结论。

### 4.2 从“输出写点”倒推，而不是从“算法名”正推

有效路径几乎都是 output-slice：

```text
最终字符串地址 → 写断点/写 handler → 上游 memcpy/寄存器 → producer
→ 输入切片 → 判断是否所有输入已知 → 缺口是什么
```

- `x-sign`：从 76B payload 写出反推出手写 base64 公式、16 个动态槽，再往上是 AVMP 白盒。
- `x-sgext`：从 `store8` handler `so+0x18e05c` 反推 `GPR[25]` vreg3 → pre12；从 `so+0x14dc40`（`SG_BufferAppend`）反推 `_N_` 表 → 550B 字段表。
- 教训：猜“这是 MD5/AES/XXTEA”在 AVMP 里没有任何收益。

### 4.3 分层隔离矩阵：一次只动一个变量

header 变体矩阵、`data` 参数矩阵、`sgext` 字段注入矩阵、设备字段 A/B，都是同一方法：**把“可能原因”变成一列，把“可观测结果”变成一行**。典型结果：

- 四头逐项开关 → 定位 `x-umt` 是 bixi 触发源；
- 550B 字段注入 → 定位唯一根因在字段表，而非 XOR/base64；
- 真机/引擎逐字段 diff → 定位 15 个独有字段。

### 4.4 因果验证：注入要能改变量级，而不只是“更接近”

判断一个修复是不是根因，看它是否让下游指标按预期变化：

- 550B 字段表注入后 body 308B→674B、`6e 12` 0→7、`0x7c` 段 10→26 —— 这是因果；
- `premidHook` 后 pre12 从 `9969...` 精确变成 `c64ff6...`，且 12 组稳定命中 —— 这是因果；
- `countHook` 后 `count=0x14` 且 `countPatchCnt=1` —— 这是因果；
- 只让长度“看起来差不多”不算。

### 4.5 同源对照：真机 ground truth 是唯一坐标系

- 真机同版本 SO（先核对 SHA256 与版本：`260901`，别拿 `261102` 做静态偏移分析）；
- 真机同 INPUT（同一 `a1`、同一 `md5(data)`、同一 `t`）调 70102；
- 真机实际发出的 header/body 同时抓（`xqc_h3_request_send_headers`），确认“签名”和“发送”是同一份；
- 引擎与真机逐字段、逐字节对照，并明确“当前主对照基准”是哪一个样本（`6b58` 与 `1e6e` 双形态的教训）。

### 4.6 解码器先自证：`decode(encode(x)) == x`

- `sgext_codec.py` 的 roundtrip EXACT 是最低门槛，但**只说明编码器与解码器自洽，不说明口径正确**；
- 用第二套独立实现（`decode_sgext.py` 的 marker 自适应）交叉核验，才发现 body key 的 `0x12` 偏移；
- 口径一改，旧统计全作废——所以在用统计结论下判断前，先问“解码器凭什么可信”。

### 4.7 确定性工程：把“随机”变成“可比较”

- 不同环境熵源（urandom、clock_gettime、gettimeofday、JNI nanoTime）逐层固定；
- 同一 JVM 内对比 A/B（跨进程有残留熵）；
- 用 `-Dsg.fixed.time.ms` 固定字段表时间戳，做到 550/550 字节级一致；
- 冻结常量要有显式约束（`expected_appended_sha256`、`expected_t`、`input_len`），不匹配直接抛错而不是“签了发出去”。

### 4.8 多路差分与留出集：防止把碰撞当算法

- 两路 A/B 中 `A==B != C` 的步会把差异误折叠为常量；三路同步切片要求三路全等才折叠；
- 三路仍可能在第四样本碰撞；**必须用未见样本验证**（quad4 的 D 样本暴露了 12/13 失败）；
- 结论要按证据强度表述：“在该静态态 A/B/C 上闭环” ≠ “通用算法”。

### 4.9 观测纪律：真机是稀缺资源

- 真机 hook 只做**单点、只读、轻量**；多地址同时 hook、`Thread.backtrace` 会触发 SG 反调试导致进程退出；
- 进程名可能不是包名（如“淘宝”），按包名过滤会漏；
- 重要现场（`_N_` 表）是瞬时缓冲，签名后释放，只能在 append 瞬间抓；
- 每次真机实验前确认目标设备（USB 与 WiFi 可能不是同一台）。

### 4.10 阴性结果与历史纠错是资产

- 每次“证伪”都写清楚：假设、实验、观测、结论、产物路径；这样后来的人不会重复；
- 允许推翻自己：`x-sign 不可迁移`、`r25 能力位图`、`id07 缺失`、`85 次循环` 都是被后续实验推翻的，文档里保留了被推翻的原文和纠正依据；
- 文档中诚实标明边界（261B 长 wua 未复现、独立 UMID token 未从零生成、PROG 仅固定静态态），比夸大“全通”更有用。

---

## 5. 工具链地图

### 5.1 纯服务端主线（当前仓库保留）

| 文件 | 作用 |
|---|---|
| `tools/pure_server_login_test.py` | 全新随机模拟身份 → 四头 → 纯服务端 38 头 H3 → 真实网关验收 |
| `tools/pure_server_full_headers.py` | 纯服务端 38 头 H3 发包与头编码（`+` → `%2B`） |
| `tools/build_pure_server_data.py` | 由脱敏模板与设备画像生成 `data`（`riskControlInfo.wua=""`） |
| `tools/build_pure_server_env.py` | 生成纯服务端 `config/pure-server-build.prop` |
| `tools/generate_simulated_device.py` | 模拟设备身份轮换 |
| `tools/verify_pure_server_pipeline.py` | 离线多轮一致性自检（四头、往返、补丁计数、零真机残留） |
| `tools/sgext_codec.py` / `tools/decode_sgext.py` | `x-sgext` 编解码（含 `BODY_KEY_XOR=0x12`）与 TLV 解析 |
| `tools/pure_server_smslogin_confirm.py` | 短信登录确认链路脚本 |
| `tools/xsign/` | AVMP 指令级依赖图、符号切片、PROG/TBL 抽取与 Python 纯算实现 |
| `tools/build_mtop_h3_client.ps1` | Windows 下构建 H3 客户端（依赖已编译的 libevent/xquic 静态库） |
| `tools/android_udp_relay.c` | 极简 UDP 中继（换出口 IP） |

### 5.2 研究期工具（记录在案，脚本已不在仓库或位于 `target/`）

- 真机 Frida 只读探针（`sgext_ntable_hook.js`、`xqc_h3_request_send_headers` 等）：抓 550B 字段表、44 头 ground truth、70102 直产值；
- `Sg*Probe` 系列探针：`SgAvmpDumpProbe`（A/B/C/D dump）、`SgXsignDeterminismProbe`、`SgSgextEngineFieldsVerifyProbe`、`SgSgext85LoopGateProbe`、`SgSigreturnFrameProbe` 等，用于产出 `target/` 下的 trace/证据；
- `compare_sign_sources.py`、`decisive_44headers_replay.py`、`avmp_prog_extract.py`、`avmp_symbolic_slice*.py`、`avmp_guided_replay.py`、`avmp_frontier_reduce.py` 等：历史日志中有完整的命令与输出，可按需重建；
- 研究资产：`target/xsign-prog-*.json`、`target/avmp-dump-*`、`target/real-ntable-550.txt` 等不进版本库（`target/` 已忽略）。

---

## 6. 最终架构与运行时约束

### 6.1 生产签名路径（`SecurityGuardEngine`）

```java
doCommand(70103, new ArrayObject(DvmInteger.valueOf(vm, 0)));          // bizId
ret = doCommand(70102, new ArrayObject(
    appKey, payload, useWuaArg, 0, api, ctx.buildExtendParas(),
    authCode, null, ctx.getMiniWua(), effectiveRequestId, 0, 0));
```

调用前必须完成：
1. `TaobaoJni.configureDevice(...)` 注入设备态，保证 cmd 135/122/123 与 payload 同源；
2. `TaobaoJni.setPreferredUmt(ctx.getUmt())`（22302 同源）；
3. 若存在冻结常量（`login.mini-wua` / `-Dsg.mini-wua`），在 `SignContext.withMiniWua()` 时校验/使用。

fidelity 补丁（`installSgextFidelityHooks()`）：

| 补丁 | 位置 | 作用 | 状态计数 |
|---|---|---|---|
| premid | `so+0x18e05c`（`store8` handler，`GPR[25]` 3 号槽） | vreg3 ^= `PREMID_DELTA`，pre12 对齐 `c64ff695c17a27016ab9b7ee` | `premidPatchCnt` |
| count | `so+0x180ec0`（`imm=0x13`） | count 固定 `0x14` | `countPatchCnt` |
| field | `so+0x14dc40`（`SG_BufferAppend` 入口） | 183B 静态模板 → 550B 字段列表（`0x45000000`） | `fieldPatchCnt` |

固定链路（无开关，三项补丁始终安装）：
- premid 补丁：pre12 对齐 `c64ff695c17a27016ab9b7ee`；
- count 补丁：count 固定 `0x14`；
- 550B/23 字段表补丁（字段表配置路径可用 `-Dsg.sgext.fields.config=...` 覆盖）；
- 70102 arg2 固定 `DvmBoolean(false)`（空串形态实测触发 native `BackendException`，已移除该 A/B 开关）；
- SG_NET 下发的 32 hex `ck` 始终覆盖 `preferredUmt`（已移除关闭采纳的开关）；
- 后台采集线程 syscall 兼容修复（mincore / AF_NETLINK / prctl / fstatat / tkill）常开，emulator 固定使用 `DeterministicARM64SyscallHandler`；
- 保留的确定性工程开关：`-Dsg.fixed.random.seed` / `sg.fixed.time.ms`（及 `sg.fixed.time.ns` / `sg.fixed.monotonic.ns`）。

状态检查：`Engine.sgextFidelityStatus()` 返回 `premidPatchCnt / countPatchCnt / fieldPatchCnt`；`/api/login/diagnostics` 会暴露相关字段。

### 6.2 签名后端路由（`SignerRouter`）

只保留两条真实可用的 App 签名链路，`mock`（占位签名）与 `prog`（研究静态态资产）已废弃删除，未知后端直接报错，不再静默降级。

| 后端 | 用途 | 约束 |
|---|---|---|
| `unidbg` | 生产主路径（默认）：本地 70102 同源四头 | 过 `enforceNativeHealth`（垃圾签名直接抛错）；UMT 必须与上下文一致，否则不发 |
| `rpc` | 真机 Frida 桥现场签名（外部服务） | 不受健康守卫拦截；需 `sign.rpc.url` |

- H5 的 `_m_h5_tk` MD5 由 `H5MtopSigner` 在 `MtopHttpClient` 内部用于 H5 协议/token 握手与 app 模式引导 Cookie，不是 `SignerRouter` 的签名后端。
- 签名健康守卫始终开启（`sign.health.reject-garbage` 开关已删除，不健康即抛错）。
- `login.wua-source=live` 是唯一允许值（不再有 snapshot/none 模式）。

### 6.3 短信登录链路（唯一保留的登录方式）

```text
LoginController
  /api/login/prelogin      → prelogininfo（门控：返回 VERIFICATION_REQUIRED/H5 时阻止发码）
  /api/login/send-code     → smssend（含 prelogin 门控 + needLogout 自动 logout 重试）
  /api/login/confirm       → smslogin（smsCode + smsSid 挑战，一次消费）
  /api/login/autologin     → token.get → autologin（会话注册/身份收敛）
  /api/login/logout        → logout precheck → logout
  /api/login/status /diagnostics /trace /cookie /native-umid-probe /smssend-sign-probe
        ↓
LoginService
  build data（ClientLoginRequest.sendData / loginData / preloginData / logoutData / autoLoginData）
  → signerRouter 签名（禁止 mock 降级、UMT 一致性检查、固定时间戳校验）
  → HTTP POST https://acs.m.taobao.com/gw/{api}/1.0/
  → LoginSession（smsSid 挑战、Cookie、身份注册、clear）
```

要点：
- `ClientLoginRequest` 保留 `ext` / `loginInfo` / `riskControlInfo` 三段 JSON；`scanfaceWua` 仍在风险段中（属于登录安全字段，不是人脸登录入口）；
- `LoginSession.captureSmsChallenge / resolveSmsSid` 保证 `smsSid` 一次性；失败不覆盖旧身份；
- `data.riskControlInfo.wua` 必须留空；
- 密码、扫码、人脸、H5 续登的控制器端点、服务方法、请求构造方法、会话状态与前端 tab 已全部移除，且测试中有 7 个对应用例被删除，假网关也只保留 `smslogin` / `autologin`。

### 6.4 搜索功能（保留）

- 文本搜索：`TextSearchService`（`appsearch` / `MtopRecommend.recommend` / `suggest`，可走 `watchcat` 静态 CDN / `native` / `h5`）；
- 识图搜索：`ImageSearchService`（`PailitaoRecommend.recommend`，可走 `visualImage` 本地图库 / `imageBusiness` / `native`）；
- 两者只依赖 `SignerRouter` 与设备画像，不依赖任何已删除的 UMID/AMDC 组件。

---

## 7. 复现与验收检查清单

### 7.1 构建与测试

```bash
mvn -q -DskipTests test-compile
mvn test
```

当前基线：`Tests run: 75, Failures: 0, Errors: 0, Skipped: 1`。重点用例：
- `SignContextTest`：22 槽 `a1` 与真机输入逐字符对齐（`REAL DEVICE INPUT MATCH OK`）；
当前重点用例：
- `SgCommandContractTest` / `SgInitializationContractTest`：70102 调用契约与四头确定性；
- `LoginServiceFlowTest`：签名时间戳、UMT 一致性、禁止 mock 降级、419 诊断语义等；
- `LoginControllerDiagnosticsTest`：诊断端点字段。

### 7.2 纯服务端离线自检（不发网络请求）

```bash
python tools/verify_pure_server_pipeline.py 3 <手机号>
```

期望输出（每轮一行）：

```text
[V1] OK t=<秒> utdid=<随机24位> sign=102 sgext=940 mini=101 count=0x14 pre12=c64ff695c17a27016ab9b7ee leaks=0
[VERIFY] 3/3 offline rounds PASS, pre12 stable=c64ff695c17a27016ab9b7ee
```

若 `sgext` 长度显著小于 940 或 `count=0x13`、`pre12=9969...`：说明补丁未生效或字段表配置缺失/顺序错误，检查 `config/sgext-device-fields.json`（或 `-Dsg.sgext.fields.config` 指向的配置）与 `sgextFidelityStatus()` 命中计数。

### 7.3 严格纯服务端真实网关验收

```bash
python tools/verify_pure_server_pipeline.py 3 <手机号>
python tools/pure_server_login_test.py <手机号> C_pure_run1
# 可选出口
MTOP_RELAY=192.168.13.1:4433 python tools/pure_server_login_test.py <手机号> C_relay
MTOP_SOCKS5=127.0.0.1:7890 python tools/pure_server_login_test.py <手机号> C_socks5
```

通过判据（缺一不可）：
1. `:status=200` 且 `x-protocol=HTTP/3.0`；
2. `x-retcode=SUCCESS`；
3. `x-aserver-sret=SUCCESS`；
4. 响应含 `smsSid`；
5. 后续 `/api/login/confirm` → `/api/login/autologin` 得到有效会话（`sessionVerified=true`）。

出现以下任一情况按第 4 节语义排查，不要误判为“算法失败”：
- `FAIL_SYS_ILEGEL_SIGN` → 先核对协议头是否齐全（纯服务端内置 38 个头，真机 ground truth 为 44 个头）、`+` 是否 `%2B`、`t`/`APPENDED`/`x-sgext` 时间戳是否同源；
- `EXPIRED` → 检查 `t` 与 `x-sgext` 内时间戳、系统时间、冻结资产 `expected_t`；
- `419` → 签名层可能已过，风控/账号挑战，冷却或换出口/新设备身份；
- `14100 FAIL_BIZ_IV_BIZ_ERROR` → 查 `data.riskControlInfo.wua` 是否留空、是否业务频控。

### 7.4 引擎诊断开关速查

```bash
-Dsg.trace.hook=true        # 打开 hook 命中日志
-Dsg.trace.jni=true         # JNI 回调日志
-Dsg.calllog=true           # 70102 期间 DeviceInfo 命令覆盖
-Dsg.trace.syscall=true     # syscall 追踪
-Dsg.trace.ut-table=true    # UT 表构造追踪
-Dsg.fixed.time.ms=...      # 固定字段表时间戳与引擎时钟
```

服务侧健康检查：`GET /api/health`、`GET /api/login/diagnostics`（`localSignerPresent` 等）。

---

## 8. 常见误区 FAQ

**Q1：`x-sign` 是固定模板加几个字符吗？**
不是。`x-sign` 是 76B payload 的手写 Base64；payload 中 16 个动态槽由 AVMP 白盒对完整摘要输入（`a1 || APPENDED`）做非线性扩散产生，不是“填空”。尾字符低 4 bit 保留 `payload[74]` 高半字节，标准 base64 会差一字符。

**Q2：我有真机抓到的四个头，直接放进去请求不行吗？**
不行。四头与 `t`、`md5(data)`、`a1` 强绑定；`x-sgext`/`x-mini-wua` 进入 `c434`，单独替换任一值而不重算 `x-sign` 必然 `ILEGEL_SIGN`。另外 `t` 变了 `x-sgext` 内时间戳也要变。

**Q3：为什么我签出来的 `x-sgext` 只有 400 多字符？**
引擎默认即安装 premid / count / 550B 字段表三项补丁，产出 940 字符级的真机形态，无需任何开关。

**Q4：`419` 是不是签名没过？**
通常相反：`419 USER_VALIDATE` 是业务/风控层挑战，签名层往往已经过了；真正没过的是 `FAIL_SYS_ILEGEL_SIGN`。但两者都不能算成功，必须拿到 `SUCCESS + smsSid`。

**Q5：纯算 PROG 和 70102 现场路径是什么关系？**
PROG 是从特定静态态（固定设备态/计数/sgext 形态）符号化折叠出的直线程序，可用于研究、离线验证 `c434 → x-sign` 链路；静态态一变就必须重新抽取。生产与最终验收使用 70102 现场同源路径，避免静态态失配。

**Q6：`x-mini-wua` 101B 够吗？为什么 `riskControlInfo.wua` 留空？**
101B 短 wua 已通过真实网关与业务层。`data.riskControlInfo.wua` 在真机上是 285 字符长 token，模拟设备没有该历史 token；填入短 wua 会被判异形导致 `14100`，所以必须留空。

**Q7：为什么不同进程跑同样的输入，签名还会有细微差别？**
`x-mini-wua` 含 JVM 生命周期种子，跨进程有残留熵。A/B 提取必须在同一 JVM 进程内；跨进程比对前先冻结 `mini-wua` 并确认 `expected_appended_sha256`。

**Q8：能不能只用 `x-umt` 走服务端下发？**
当前生产验收正是这样：SG_NET 下发的 32 hex `ck` 覆盖 `preferredUmt`，由 22302 提供给 native，保证与签名同源。独立从零生成 32B native UMID token 属未完成边界。

---

## 9. 未完成边界与后续方向

| 边界 | 现状 | 后续可行方向 |
|---|---|---|
| `x-mini-wua` 261B 长 wua | unidbg 只能产 101B 短 wua（`wua_key_index=HHnB` 短分支）；`sdfsd-0` 的 AES-CBC 层已逐字节复现（key=iv `37871b9b...` → `x1` 128B），缺口收敛为 `x1 → x2 → 261B` 的 AVMP 长分支及其 `.4jjd` eeid 缓存（2026-12-25 复核 `XSGEXT_ANALYSIS.md` §8/§9，早期“二级解密 key 未知”口径已过期） | 以 `x1@0xbfffd648` 为种子做 `so+0x11b888`/`so+0x11ba74` 之后 AVMP dispatch 的 A/B 符号归约，并定位长分支读取 `.4jjd/.../500b8afdc35b6609` 的判据位 |
| `x-umt` 独立生成 | **2026-12-25 收口（选 SG_NET 为正式依赖）**：`-Dexport.umid=true`（关 `sg.token.getter.hook`）实测 22301 `init ret=1`、SG_NET ck 已采纳，但 70102 产出的 `x-umt` 等于 24B `utdid` 回显（`yvvbYhil...==utdid`），不是网关认可的 32B token；`initUmidAndGetToken` 独立成 token 的假设被证伪 | 不再投入独立生成；生产固定走 SG_NET 服务端 ck → `preferredUmt` → 22302（现有实现即正式链路），仅在 `X_UMT.md` 标注为外部依赖 |
| `x-sgext` 剩余差异 | 5 条 TLV 框架、count、pre12、4 条 nonce 长度已对齐；`12/07` 动态子行为序列差约 34B；2026-12-25 解码当前引擎产物：raw 704B / count 0x14 / pre12 REAL / 5 条记录，`12/07`（off=419, 带帧 152B）子块序列 `… 6e 12 08 10 17 13 17 1b 17 …`（真机为 `14 08 / 11 01 / 12 17 / 13 17 / 10 17`） | 追 `12/07` 内子 TLV 绑定的 native 采集字段（需真机同场 `cmp-real-sgext.bin` 与引擎产物并排；当前 `target/` 已被 Maven clean，真机基准文件需重新采集） |
| PROG 泛化 | **2026-12-25 审计**：新增 `tools/xsign/prog_holdout_audit.py`。`xsign-prog-c434-finalT.json`（c434 模式）在同静态态 3/3 字符全中，跨静态态 10 个留出样本 **0/13 全挂**；`xsign-prog-quad4.json` 在同静态态 quad4-D 上仅 **1/13**（12 个字符失配，索引 15,16,18..27）。六份资产 TBL 同一 SHA256（`ee30a29244…`, 768B），差异只在 XTMPL/PROG → 说明动态 13 字符不仅由 c434 决定，还耦合抽取现场的白盒运行态，单纯 c434 输入无法泛化 | 需恢复 AVMP dump/trace 后做完整符号表达式传播（不折叠 `A==B==C` 样本碰撞），把静态态作为显式输入；或至少扩到覆盖全部 734B 摘要输入的多路切片 |
| 风控 | 出口 IP / 设备画像参与评分，连续请求可能 `419` / `14100` | 冷却、换出口、单次验证；不要把风控失败误归因为算法 |

### 2026-12-25 边界推进记录（可复算）

1. **`x-umt` 以 SG_NET 为正式依赖收口**
   ```bash
   T=$(date +%s)
   java -cp "target/test-classes;target/classes;$(cat target/cp.txt)" \
     -Dexport.profile=config/pure-server-device.json -Dexport.data=target/pure-server-data-sim.json \
     -Dexport.t=$T -Dexport.out=target/pure-server-sign-umid.json -Dexport.umid=true -Dsg.calllog=true \
     com.taobao.search.sign.PureServerSignExport
   ```
   日志：`[SG_NET] ... 采纳服务端 ck 作为本次 UMID len=32` → `SG UMID 22301 init ret=1` → `SG UMID result token len=32 plausibleFormat=true callbackCode=-1`；但产物 `target/pure-server-sign-umid.json` 中 `x-umt == utdid`（`yvvbYhilDibDCTHqH1iHEKVn`，24B），`x-mini-wua` 仍 101B。说明关掉 token getter hook 后，native 直接回显 UTDID，22301 链没有独立产出网关可认的 UMID token；采纳 SG_NET ck 的现有路径即为正式链路。

2. **PROG 留出审计（工具化）**
   ```bash
   python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-c434-finalT.json --out target/prog-holdout-c434-finalT.json
   python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-quad4.json     --out target/prog-holdout-quad4.json
   ```
   | 资产 | 同静态态 | 跨静态态 | 关键失配 |
   |---|---|---|---|
   | `xsign-prog-c434-finalT.json`（c434 模式, 8558 节点） | 3/3（finalT A/B/C） | **0/10**（quad4-A..D、fresh9660、live-chk） | quad4-D 13 个动态位全错；说明 c434→动态字符 仍依赖抽取现场运行态 |
   | `xsign-prog-quad4.json`（digest_input 模式, 28346 节点） | 3/4（quad4-A/B/C） | 0/9 | quad4-D `1/13`：index 15,16,18,19,20,21,22,23,24,25,26,27 失配 |
   - 六份 PROG 资产 `TBL` 逐字节相同（768B, `sha256=ee30a29244…`），`tbl_base=0x41fd4000` 一致；差异只在 `XTMPL` 与 PROG 本体 → 失配不是查表不同，而是 PROG 把 `A==B==C` 的中间值折叠为常量、把分支固定成一条直线。
   - 结论：要跨摘要输入/跨静态态泛化，必须恢复 AVMP trace 并按“完整符号表达式传播”重抽，不能靠再采几个样本做碰撞折叠。

3. **`x-sgext` 现状复核（解码口径为 `tools/sgext_codec.py` 新 body key）**
   当前纯服务端产物 `target/pure-server-sign-sim.json` 的 `x-sgext`：raw 704B / count `0x14` / pre12 `c64ff695c17a27016ab9b7ee` / 5 条 TLV；`12/07` 记录 off=419、带帧 152B，子块含 `12 05 0e 01 7c 00 40 6e 12 08 10 17 13 17 1b 17 …` 与尾部 6B nonce。剩余差异仍只在 `12/07` 子行为序列与 nonce；`target/iso-real-sgext.bin`/`cmp-real-sgext.bin` 等真机基准已被 clean 清掉，复现差集需重采真机同场样本。

---

## 10. 一页式回放清单（给未来的自己）

1. `git status` / `git diff` 确认纯服务端轮换配置文件未被回退。
2. `mvn -q -DskipTests test-compile && mvn test` → 75 通过。
3. `python tools/verify_pure_server_pipeline.py 3 <手机号>` → 3/3 PASS，`sgext=940 count=0x14 pre12=c64ff6...`、`leaks=0`。
4. 需要真实发包时：`python tools/pure_server_login_test.py <手机号> <标签>`，先看 `:status=200` + `x-protocol=HTTP/3.0`，再看 `x-retcode` / `x-aserver-sret` / `smsSid`。
5. 失败按判据表分流：`ILEGEL_SIGN` 查请求形态与同源，`EXPIRED` 查时间戳，`419` 查风控，`14100` 查 `data.wua` 与业务频控。
6. 改任何签名相关代码后，重跑 3 与 4，并检查 `sgextFidelityStatus()` 三个补丁计数。
7. 新增研究结论时，按“假说 → 实验 → 观测 → 结论 → 边界”写入 `docs/research/`，并在本文「假说—实验—证伪总表」补一行。

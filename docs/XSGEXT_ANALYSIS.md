# x-sgext 组成分析与追踪计划

> 记录日期：2026-12-04　|　状态：二进制分析 + 追踪方案
> 一句话结论：格式已还原、来源锁定 SG native 内部缓存；登录签名层已随请求形态修正通过（419），sgext 仅剩设备指纹保真度问题。

目标：把 unidbg 的 `x-sgext` 从固定 420 字符提升到真机 944–1036 字符的熵水平，进一步逼近设备指纹保真度（登录签名层已在 2026-12-04 通过，见下方「登录链路对照」）。

## 已确认事实

- 真机同一接口连续三次 `x-sgext`：944 / 968 / 960，长度随会话/随机段波动。
- 真机解码后 732B，高熵、无 ASCII 明文；unidbg 解码 282B，含大量重复段（如 `8fd48fd4`）。
- 两者开头均为 `24 13`，其后为加密/编码数据，无简易 XOR 特征。

## 二进制格式（2026-12-04 解出）

真机与 unidbg 样本使用同一序列化器，格式已可离线还原：

```
byte 0      magic 0x24
byte 1      字段数（真机 0x13/0x14，unidbg 固定 0x13）
byte 2..17  16 字节 nonce；该段逐字节 XOR 恒为 0xcc
byte 2..29  头部剩余部分（前 16 字节参与校验）
byte 2..3   XOR key 派生：key = (b2 ^ 0x23, b3 ^ 0x31)
byte 30..   数据；从 byte 31 起按 key 交替 XOR
明文        1e 6e <type> <id> 7c <value> 的记录表
```

字段语义包括设备 id、分辨率、传感器、**网络接口/MAC/IP/DNS**、时间戳与 nonce。
真机 20 个字段且网络记录完整；unidbg 19 个字段，缺 MAC 记录（`id=00`），IP/DNS 记录明显更短。

工具：`python tools/decode_sgext.py target/real-sgext-3.bin`。

## 70102 的真实数据来源

JNI 全量追踪证明 70102 几乎不调用 DeviceInfo/PackageManager，而是：

1. 读 `files/0a231bd8575dcf72.txt`（自定义分页 KV，存 `ut-uf-factors`）；
2. 读 `app_SGLib/.sf/.uf_wk`；
3. 直接使用 native 内已缓存的设备/网络字段。

`ut-uf-factors` 由 `UserTrackUFWrapper` 每 30 秒通过 `10503` 写入，内容是**上一次四头**：
`x-sign&x-mini-wua&x-sgext&x-umt&x-us`。unidbg 已能成功 `10503`（返回 true），
但注入真机 blob 后 70102 的 sgext 仍是 420，说明它只是 UT 链路缓存，不是 sgext 的直接输入。

## 登录链路对照（关键）

- 真机原生传输 `POST /api/login/send-code` 成功（bridge + `login.transport=native`）。
- 用真机成功四头 + 补齐 `m-*` 协议头回放，返回 `FAIL_SYS_REQUEST_EXPIRED`（旧时间戳，仅证明请求形态）。
- 2026-12-04 修复 rpc 请求形态后，**纯 HTTP + 真机 70102 重签已从 `ILEGEL_SIGN` 推进到 `FAIL_SYS_USER_VALIDATE`（419）**，签名层通过。
- 修复点：
  1. rpc 的 `x-mini-wua` 只放 form，不能再发同名 HTTP header；
  2. `x-pv` header 必须省略（form `pv` 照常发）；
  3. profile 快照不得覆盖当次签名的 `x-sgext`/`x-mini-wua`；
  4. `m-pv` 跟随 form `pv`，登录 `appKey` 必须为 `21646297`；
  5. `loginInfo` 使用登录 SDK 身份（`login-utdid/device-id/umid/apdId`），与 Mtop 头身份分离。
- 同样修正请求形态后，纯 unidbg 路径也进入 `USER_VALIDATE`（419），签名层通过；sgext 只剩设备指纹保真度问题。
- `x-mini-wua` 只发 form 不发 header；`x-pv` header 省略。这两条对 rpc/unidbg 都成立。


## 已排除的 Java 来源

以下改动均未改变 unidbg `x-sgext`（始终 420）：

| 尝试 | 结果 |
| --- | --- |
| `DeviceInfoCapturerFull` 0–36 全命令填 200 字符 | 无变化 |
| `getInstalledPackages` 返回 200 条并补 List 迭代 | 无变化，70102 路径未调用 |
| `/system/build.prop` 映射完整属性 | 无变化 |
| 70603 直接注入 100 条 SensorEvent | 无变化 |
| `app_SGLib` 状态同步 + `-Dsg.rootfs=true` | 可产出 x-gst，sgext 不变 |
| 补 Display/Window/Package/Telephony JNI | 无变化 |
| 真机 10503 注入完整 `ut-uf-factors`（1283B） | 10503 返回 true，sgext 仍 420 |

结论：x-sgext 主体来自 **SG native 内部采集与本地缓存**。70102 期间 JNI 追踪只有
`getPackageName/getFilesDir/ClassLoader`，随后全部读写 native 缓存，因此补 Java DeviceInfo 不会生效。

## 下一步

1. 在 unidbg 补齐网络采集：`NetworkInterface.getHardwareAddress` 稳定 MAC、WifiInfo/BSSID、
   DHCP IP/gateway/DNS、`/sys/class/net` 与 `/proc/net` 映射，再比对 sgext 字段增长。
2. 让 70102 读到真实 `ut-uf-factors` 分页 KV：抓取 `0a231bd8575dcf72.txt` 的页写
   （pwrite64 offset+data），在 rootfs 预置可读 DB。
3. 用真实手机号复测 rpc / unidbg 两条路径的 419：完成一次 App 内验证后，把 punisher Cookie 回填，
   观察是否能直接下发短信。这是**风控/账号验证**验收，不是签名层复测。
4. ~~把 rpc 的“正确请求形态”同步到 unidbg 发送层~~ **已完成**：unidbg 路径同样不发
   `x-mini-wua`/`x-pv` header，已从 `ILEGEL_SIGN` 进入 `USER_VALIDATE`（419），见「登录链路对照」。

## 当前工具

- bridge：`GET /trace-start`、`GET /trace-stop`、`GET /trace`、`GET /debug/replaySuccess`
- `tools/frida/rpc_sign.js`：`installCmdTrace`、`attachNative70102`、`sign70102`
- `tools/decode_sgext.py`：离线还原 sgext 头部 key 与字段记录
  （`python tools/decode_sgext.py target/real-sgext-3.bin`）
- `tools/sync_sg_state.py`：把真机 `app_SGLib` 状态目录同步到 unidbg rootfs，用于让 10103 初始化
  读到真实 SG 状态文件（默认跳过 `*.lock`；可产出 `x-gst`，但不改变 sgext 长度）
- 样本：`target/real-sgext.bin`、`target/unidbg-sgext.bin`、`target/real-sgext-3.bin`

## 已知阻碍

- Java 层 `doCommandNative` hook 在当前 APSE 环境会让 App 很快重启。
- Router 类在当前插件 ClassLoader 下 `ClassNotFoundException`，需要继续从 `JNIEnv` / 插件 loader 反查。
- 必须优先使用 spawn 捕获的 native 指针，避免 attach 后 RegisterNatives 已执行、指针为空。

## 2026-12-05 续：sgext 已被隔离为唯一未匹配头

- 外部逆向资料交叉确认：`x-sign` 的摘要输入包含 `x-mini-wua` 与 `x-sgext`（`MD5(INPUT || '&' || miniWua || '&&' || sgext)` 后进入白盒变换）。因此 sgext 不是可单独替换的旁路输出。
- 受控回放中把真机 `x-mini-wua` 放入 70102 第 8 参、真机 umt 放入 `WithUmt` 后，本地 `x-mini-wua`（261B）和 `x-umt`（32B）与真机 SHA 完全一致；`x-sgext` 仍为 400B vs 真机 964B，`x-sign` 的 `firstDiff=12`。四头中只剩 sgext 未收敛。
- `sg.trace.syscall` 全程日志只有 SG 状态文件与分页 KV 读写，无 socket/ioctl/netlink 或 `/sys/class/net` 读取，进一步确认 MAC/网络字段来自 native 内部缓存。
- `13204` 的 `utinterfacemonitorswitch` / `outsidesgext` 开关，以及 `10502/5/LString` 对 `outsidesgext`、`ut-uf-factors` 的写入，均未让 70102 产出 20 字段或把 x-sgext 提升到真机长度。
- 结论：现有 Java 桥、dynamic data store 与配置开关都不是 sgext 直接注入点；必须继续定位 native 内部字段表/缓存的 `id=00` 写入路径。禁止在 HTTP 层替换 sgext，因为该值参与 x-sign 摘要。

## 2026-12-05 续二：native 侧写入路径穷举与确定边界

### sgext 编码机制（已实证）
- `tools/decode_sgext.py` 的解码规则经多组样本验证正确：byte0=magic `0x24`，byte1=字段数，
  `key=(raw[2]^0x23, raw[3]^0x31)`，body 从 byte31 起按 2 字节 key 交替 XOR，
  明文字段记录形如 `1e 6e <type> <id> 7c <value>`。
- **关键**：字段记录写入 guest 内存时已是 XOR 编码形态，直接搜明文 `1e6e` 永远零命中；
  因此"搜索写入包含 1e6e"的探针方法本身不成立。

### 精确缺口（比此前认知多一条）
用解码器逐字段对比真机 `native-form.x-sgext`（count=0x14=20，raw 723B）与本地
（count=0x13=19，raw 299B）：真机独有两条记录，本地完全没有：
- `typ=10 id=00` len=11，value=`70 72 4b 11 70 1a 58 6d 09 16 05`（网络/MAC 紧凑记录）；
- `typ=12 id=07` len=139，value 是内嵌 `6e/7c/17/13` 标记的 TLV 参数表（设备/网络指纹集合）；
- 公共记录 `typ=11 id=08`、`typ=10 id=03`、`typ=10 id=05` 两边都有（值因 nonce 不同而异）。

### 写入热点反汇编定性（本地 capstone，SO=`libsgmainso-6.8.260901.so`，base=0x40004000）
- 写热点 `rel=0x17d424 / 0x18bcf4 / 0x17be80 / 0x183840 / 0x186768` 全部是 **UVM/AVMP
  字节码 opcode handler**：`x21`=VM PC、`x25`=8 字节槽寄存器文件、`x23`=handler 跳转表、
  `x27`=VM context；handler 末尾 `ldrh w7,[x21,#0x10]!; br x8` 推进 VM PC 并分派。
- 典型 opcode：`0x17d424`=ADD、`0x17be80`=MUL、`0x183840`=XOR、`0x18bcf4`=load-byte。
- 写入地址集中在 `0x40c6e260~0x40c6e390` = **VM 寄存器文件**，不是 sgext 输出 buffer；
  在这些地址看到的 `7c`/13/14 都是 VM 中间值。此前 `7c` 命中的 119 条记录全是这类噪声。
- 结论：sgext 字段表由 UVM 字节码构造，native 层 no 明文字段模板；SO 中 `1e6e` 的 16 处
  命中全在 0x200000 后的数据区且无 `1e6e10/11/12` 模板，进一步印证运行时构造。

### 穷举排除（均不使 sgext 19→20 字段）
- 全量写 hook（`SgSgextBufferProbeTest`）：1.7 亿次写入全量记录不可行，但确认输出稳定 400B，
  hook 未改变行为；页写入热点 top=`0x40c6e000`(66154)、栈页若干。
- 字节环形缓冲 + XOR key 离线匹配（`SgSgextByteTraceTest`）：marker 零命中，符合"编码后写入"。
- 极简 magic 实时探针（`SgSgextMagicProbe`）：捕获 34 次"0x24 后跟 0x13/0x14"，但回读 prefix[0]
  已非 0x24，全是 VM 寄存器文件的瞬时值误报；真实 sgext 头 `24 14 25 af` 未出现。
- 事后内存扫描（`SgSgextMemScanTest`）：签名后 40 个 `24 13` 候选全部 prefixMatch=false，
  sgext buffer 产出后已释放/覆盖，无法事后定位。
- 70102 全参数矩阵：**authCode（第6参，原版 C0062.m207 的 str4=f361）**这是此前唯一未测的
  null 参数。新增 `SignContext.withAuthCode()` 并以 `<null>/21646297/DEFAULT_AUTH/
  openappkey=DEFAULT_AUTH/appKey/ttid` 六个候选回放（`SgAuthCodeMatrixTest`）：
  authCode 改变 x-sign 摘要（哈希各异），但 sgext **恒为 raw 299B / count=0x13=19**。
  加上此前已排除的 extendParas、miniWua，70102 全部入参均不是字段数开关。
- JNI 缺失探针（`-Dsg.jni.missing=true`）：无 MISS；`DeviceInfoCapturer.doCommandForString`
  全程只有 cmd=122（包名）×8、cmd=123（版本名）×1，没有网络/WiFi/UTDID 采集命令。

### 状态文件侧核对
- rootfs dump（`target/rootfs/default/data/user/0/com.taobao.taobao/app_SGLib/`）中
  `.ab394a9964/`（多组 UF 分页 KV）、`.sf/.uf_wk`、`.c49493b420`(23960B)、
  `SG_INNER_DATA_AVMP`（含 SGTMAGIC/SGSAFETOKEN_IN）、`SG_USER_DATA`（含 ut-uf-factors/
  SGSAFETOKEN/aliusersdk_history_acounts）、`SG_FAST_CONFIG` 均存在且被 IO trace 证实读取。
- 因此不是"状态文件缺失"，而是当前 UVM 在这些因子下判定不生成 id=00/id=07 两条记录。

### 确定边界
70102 字段数（19 vs 20）不由任何 Java 桥参数、dynamic store 键、配置开关或可补的 JNI 环境决定；它由
native UVM 依据真机运行态设备因子在字节码层决定。当前 rootfs dump 的因子集无法让 UVM 产出
`id=00`/`id=07`。**不通过 HTTP 层替换 sgext、不 patch native 输出、不伪造 token/签名**（这些值参与
x-sign 摘要，单替换会破坏一致性）。要闭合必须取得已验证过网络字段的真机完整 `app_SGLib`
运行态（特别是 `.ab394a9964` UF 工作区与 `.sf/.uf_sw`），或在 IDA MCP 恢复 UVM 脚本层
`id=00` 生成条件后从合法输入侧满足它。全程未发短信、未重试。

## 2026-12-05 续三：IDA MCP 还原 UVM/AVMP 运行态（本地 127.0.0.1:13337）

用户授权后接入本地 IDA MCP（`ida-pro-mcp` v1.0.0，37 工具），CLI 封装 `tools/ida_mcp.py`。
IDA 打开的 SO = `src/main/resources/native/arm64-v8a/libsgmainso-6.8.260901.so`，imagebase=0x0，
故 unidbg 里 `rel=pc-0x40004000` 即 IDA 地址。

### UVM 解释器架构（IDA 反编译实证）
- `sub_1763D8`（跳板）→ `sub_176010`（真正 dispatcher）：
  `v8 = handler_table[*(u16*)(VM_PC+32)]`；`VM_PC=x21`、寄存器文件=`x25`(8 字节槽)、
  handler 表=`x23`、VM context=`x27`；末尾 `BR handler` 间接分派。与 capstone 动态反汇编一致。
- `sub_173BB4`（0x173BB4，size 0xd48）= 带混淆的字节码解释/参数解包器：
  `a2`=指令数组，读 `*(u16*)(insn+10)` 作 opcode，`case 5..14` 从字节码流 `a4` 逐字节/多字节
  载入立即数到寄存器（`case5: LDRB [X19]<<32`，`case11/12/14: LDR [X19]`）；`case13` 递归
  处理嵌套脚本；`v19=(reg+8)*8` 或 `8*reg+*(a1+176)+128` 即寄存器文件寻址；每条 opcode 前有
  `and w8,w8,#1;cmn;b.eq` 平坦化噪声，末尾 `BR` 间接跳转。
- **关键**：字段标记字节 `1e/6e/type/id/7c` 由脚本以单字节立即数经 `case5` 逐条载入寄存器，
  因此 SO 中不存在连续的 `1e6e` 模板——这是静态字节搜索、magic 探针、环形缓冲全部零命中的根因。
- 写入热点 `rel=0x173f28/0x1849ac/0x186768` 均落在解释器路径；写地址 `0x40c6e260~390` =
  寄存器文件，非 sgext 输出 buffer。

### AVMP↔UVM 与 bundle 加载（IDA 反编译实证）
- `sub_15C170`（vtable @0x2d1ad8）包一层后调用 `sub_173BB4`（`(*a2|2)==2` 时）。
  vtable 0x2d1a98~0x2d1b10 为 UVM 核心接口：`sub_15C170`(加载)、
  `sub_1A9878/sub_1A98A4`(AVMP invoke→`sub_1A9620`)、`sub_160B48`、`sub_161200` 等。
- `sub_1A9620`（AVMP invoke 核心）：`a6/a7` 为输入输出数组，按 `*(u16*)(arg+10)==13` 决定
  额外 8 字节偏移，末尾 `a3? sub_1AFFB0 : sub_1AFD08`。
- `avmp2uvm` 字符串 @0x24617，被 `sub_60CA4`/`sub_61434` 经数据表 `off_1BF0D8` 引用。
  `sub_60CA4` 是 UVM bytecode bundle 加载器，按名分派：`uvm5_sw→0, rtdyn→1, avmp2uvm→2,
  ch_rm_minilibc→3, ch_rm_2thread→4, uf_sw→5, uf_wk→6, antic→7, xvmss→8...`；
  `sub_5FBFC` 实为 `_vsnprintf_chk`，把 bundle 写成 `.sf/<name>` 标记文件。
  rootfs 中 `.sf/.uf_wk`=3 字节 `1,1`（开关状态），`.sf/.uf_sw` 不存在。
- `off_1BF0D8` = `{name_ptr,data_ptr}` 数据表；`avmp2uvm` 的 data_ptr 项为 0，脚本内容运行时
  从别处（解包/下发）加载，未固化在 SO 数据段。

### IDA MCP 对边界的再确认
- SO 全库 `find_bytes 1E 6E`（16 处）全在 0x200000+ 数据区，无 `1E 6E 10 00`/`1E 6E 12 07`
  字段模板；`find immediate 70102/70101/70103` 无命中（命令分发经 vtable/间接跳转）。
- 至此从 Java 契约、70102 全参数、配置开关、dynamic store、JNI 环境、状态文件、UVM 解释器、
  AVMP/bundle 加载八个层面穷举，均指向同一结论。合法闭合仍需真机验净 app_SGLib 运行态；
  不 HTTP 替换、不 patch、不伪造签名。全程未发短信、未重试。

## 2026-12-05 续四：AVMP 原始参数、key 修正与 UVM 动态命中

### sgext XOR key 修正
- 真机 count=0x14（偶数）样本 key=`(b2^0x23, b3^0x31)`=`06 9e`，解码出 20 条记录；
  本地 count=0x13（奇数）样本不能固定沿用该顺序，按 `(b2^0x31, b3^0x23)` 得到 key=`ba 1c`，
  可解出本地公共记录 `typ=11 id=08` / `typ=10 id=03` / `typ=10 id=05`。
- `tools/decode_sgext.py` 已按字段计数奇偶选择 key 常量顺序，修正后的本地样本不再出现“零字段”误判。
- 由于 sgext 参与 x-sign 摘要，任何 HTTP 层替换仍然禁止。

### 70102 AVMP 参数实锤
- `SgUvmScriptDumpTest` 改为在初始化前安装 hook，覆盖 `sub_15FED4` loader、
  `sub_1A9878/sub_1A98A4` wrapper、`sub_1A9620` core、三个字符串解包函数与 `sub_5FBFC` 路径格式化。
- 静态反编译修正参数语义：`sub_1A9620(x0..x6)` 中 `x2/x3` 是模式位，`x3/x4` 是返回/输入计数，
  `x5` 是 descriptor，`x6` 是输出数组；此前把 `x4` 当脚本 ID 的解释不成立。
- 时间线对齐确认：`HashMap.put(x-mini-wua/x-umt/x-sgext/x-sign/x-gst)` 紧跟 `CORE#88`（本次编号体系），
  因此 70102 内部确有 89 次 AVMP invoke；`inCount=10` 的稀有调用没有 MAC/网络字符串，
  更像 UVM 内部配置/打包调用。
- `CORE#50` 上下文出现 `size_opt` 与真机 `umt`；`CORE#52` 输入全是 `tag16=10` 整型 descriptor，
  不直接携带 `id=00` 网络记录。

### 环境/状态再排除
- 新建全新 rootfs 副本（`target/rootfs-pristine-run`）重跑，`x-sgext` 仍为 400B base64 / raw 299B，
  排除 `rootfsCopy()` 复用已写脏副本导致缺字段。
- `-Dsg.jni.missing=true -Dsg.trace.jni=true` 回放：无 MISS、无 NetworkInterface/Wifi/InetAddress 回调；
  `DeviceInfoCapturer` 只有 cmd=122×8 与 cmd=123×1。Java 侧没有未补的网络入口。
- `SgSgextByteTraceTest` 扩大到 4M 字节环并按奇偶 key 搜索编码后 `1e6e...7c`：
  五字节记录头零命中；两字节仅命中已知 UVM handler `0x17d424` 与混淆表生成 `0x11b000/0x11b614`。

### UVM 动态路径修正
- 新 hook 显示：`sub_176010` 实际执行 **169509** 次，`sub_1763D8` 执行 **197** 次；
  `sub_173BB4` 与 `sub_15C170` 在本路径为 **0** 次。此前把 `sub_173BB4` 当唯一解释器的判断需要改为：
  当前 SO/运行路径以 `sub_176010` 的 handler table 分派为主。
- `sub_176010` 入口反汇编实证：`x21` 为 VM PC，`x23` 为 handler 表，`x27` 为 VM context，
  `LDRH W14,[X21,#0x20]!; LDR X13,[X23,X14,LSL#3]; BR X13`。
- 已落盘 105 个唯一 `sub_176010` bytecode/表站点（`target/uvm-bytecode-dump.txt`）与
  39 个 `sub_1763D8` 脚本/结构缓冲（`target/uvm-script-dumps/`），但这些缓冲区内没有明文
  `1e6e` / dword 形式字段标记；说明字段标记仍由 handler 解码后的立即数生成。
- 当前正确方向：继续解析 `sub_176010` handler table 与立即数装载 opcode，而不是再补 Java/JNI 环境。
  合法闭合仍需真机可验证的 UVM 网络因子或完整运行态；不 HTTP 替换 sgext、不 patch native 输出、
  不伪造 token/签名。全程未发短信、未重试。

### 续五：UVM handler table 与 opcode 实证（仍缺 id=00）
- 已用 `javap -constants` 确认 Unicorn ARM64 常量：`X0=199, X21=220, X23=222, X25=224, X27=226`，
  探针内 `reg_read(199+i)` 映射无误；此前 handler 采样异常不是寄存器编号问题。
- 异常根因：`sub_176010` 同时承担“解码态”和“执行态”。在入口 hook 时，
  `x21` 有时是 native switch 的 jump table（如 `jpt_17A3D4`），`x23` 是 16 字节 decode slot；
  直接按 `x21+0x20` 取 opcode 会读到 native 跳转表噪声。应改 hook 实际执行点：
  `0x17D424`（op=0 handler）或 `0x176050`（dispatcher 执行段）。
- 真执行态已确认：`x21`=VM PC（堆内脚本），`x23`=handler table（运行时 `0x40643c00`，
  4096 项中 1447 项非零），`x25`=8 字节槽寄存器文件，`x27`=VM context。
  表已由 `SgUvmScriptDumpTest` 落盘到 `target/uvm-handler-table.bin`。
- 新增离线工具 `tools/uvm_handler_scan.py`，按 ELF program header 把 handler VA 映射到文件偏移并反汇编。
  已确认关键 opcode：`0x0=0x17D424`（加立即数）、`0x206=0x180EC0`（装载 imm64）、
  `0x20a=0x189258`（装载两个 imm32）、`0x26e=0x186208`（写单字节）、
  `0x27a/0x27e/0x27f`（写 64/64/32 位），分支类 `0x173/0x174/0x187/0x291/0x292/0x293/0x296/0x2a1`。
- 探针扩展：`SgUvmScriptDumpTest` 现按 opcode hook 记录 imm/store，并在 `CORE#88` 与
  `HashMap.put(x-sgext)` 两个时刻落盘 10 万/20 万条环形轨迹；
  `TaobaoJni.PROBE_MAP_PUT` 为默认 null 的只读回调，不改变生产行为。
- sgext key 不能按 count 奇偶猜常量：同一 0x13 样本在不同 nonce 下分别匹配
  `(b2^0x23,b3^0x31)` 与 `(b2^0x31,b3^0x23)`。`tools/decode_sgext.py` 已改为
  用记录标记 `1e 6e <type> <id> 7c` 暴力校验 65536 个双字节 key。
  本地 raw 稳定解出三条记录：`type=11/id=08`、`type=10/id=03`、`type=10/id=05`。
- 当前探针共 1.7M 次 op0、138k 次 op206、124k 次写字节、717k 次宽存储；
  观测到的 0x1e/0x6e/0x7c 写入主要是通用字符串构造（例如 `"android"`），
  在 20 万条环形轨迹和 CORE#88 时点内存扫描中均未找到连续编码记录头。
  因此 `id=00`/`id=07` 的生成分支仍未定位，不能据此伪造字段。
- 下一步应继续沿 opcode/分支维度：定位 op206/op0 装载 `type=0a,id=00` 与 `type=0c,id=07`
  的脚本站点，并记录分支 opcode 的比较值与跳转目标；仍禁止 HTTP 替换、patch 输出、伪造签名。

## 2026-12-05 续六：IDA 还原 UVM 分支/谓词机制（本次新增）

目标：`恢复 UVM/AVMP 分支条件`。本轮通过本地 IDA MCP 反编译/反汇编，首次完整还原 UVM 的条件执行机制，并据此重新评估 id=00/id=07 的可控性。

### UVM dispatcher 的隐含浮点谓词（IDA disasm `sub_176010` 实证）

```
176028  LDRB  W12, [X21,#3]        ; 谓词左操作数寄存器索引
17602c  LDR   S4,  [X24,X12,LSL#2] ; 浮点寄存器文件 X24
176030  LDRB  W7,  [X21,#5]
176034  LDR   S5,  [X24,X7,LSL#2]
176038  FCMP  S4, S5
17603c  B.LS  loc_176050          ; S4<=S5 跳过
176040  LDRB  W15, [X21,#7]
176048  LDRB  W16, [X21,#2]
17604c  STR   S6, [X24,X16,LSL#2]  ; S4>S5 则 regF[b2]=regF[b7]
176050  LDRH  W14, [X21,#0x20]!    ; 取 u16 opcode 并推进 VM PC 32B
176054  LDR   X13, [X23,X14,LSL#3] ; handler=table[opcode]
17605c  BR    X13
```

即每条 UVM 指令隐含执行一次 `if regF[byte3] > regF[byte5] then regF[byte2]=regF[byte7]`（**浮点条件赋值/谓词执行**），再按 `u16@VM_PC+0x20` 从 handler 表分派。结论：字段是否生成由脚本注入的**浮点寄存器运行态**经条件赋值链决定，而非可被外部参数简单翻转的分支。

### 分支 handler 语义（IDA decompile 实证）
- `br_291_lt_reg`@0x187BF8：`if reg[b7] >= reg[b2]` 顺序执行，否则跳 `pc+16*u64(pc+8)`。
- `br_2a1_ne_reg`@0x186B70：`if reg[b7]==reg[b6]` 跳，否则顺序。
- `br_173/174/187/292/293/296` 同类：全部**相对跳转、单位 16 字节**，比较对象为整数寄存器文件 `X25`（8 字节槽）。
- 分支轨迹聚合（103 个唯一 PC）：绝大多数为循环边界（`br_291 lhs=0..3 rhs=28`）、字符串结尾（`rhs=0`@0x4108fexx）、版本点号（`rhs=0x2e`@0x416ec510）；`0x40c59750` 的 `0xb225081a vs 0x361710b1` 19 次恒定不等，是一次性完整性/哈希比较，非字段守卫。未发现"比较 id 常量后决定是否写字段记录"的分支。

### 字段表/模板再排除
- SO 全库 `find_bytes 1E 6E` 16 处逐字节核对：均为高熵随机数据，无字段模板。
- 39 个运行时脚本 dump 与全量字节码轨迹均无明文 `1e 6e`；以本地 key=`55 13` 计算字段头编码后 dword（`1b447d4b`/`5d023b0d`）在全部轨迹与 bin 中零命中：字段记录由多条独立指令逐字节拼装，最终序列化写点未被现有 hook 覆盖。
- 3 个 imm=0xa/0xc 候选站点（`0x40e4aa70/80`、`0x416d5bf0`、`0x40ea8410`）核对后判为字符串/UTF-16 处理（含 `d800/dc00` 代理项）；`0x40e4aa70/80` 仅在 CORE#88 环形出现（111 次）、sgext 时刻 0 次，不在最终序列化路径。

### 误报纠正
- 上一轮"字段数 0x14 也写过"有误：`pc=0x4108f1a0→0x40cfc630` 写的 `0x11/0x12/0x13/0x14/0x15` 是递增循环索引（写入不同 offset，且地址为运行时 JIT handler，IDA 反编译失败），非 sgext byte[1]。本地 sgext 仍是 count=0x13/19 字段。

### 结论
UVM 分支与谓词条件已完整还原，但 id=00/id=07 的生成由脚本内**浮点寄存器运行态**决定：静态 SO 无字段模板可改写，动态轨迹无最终序列化写点可从合法输入侧注入可控条件。"恢复分支条件"在现有镜像/运行态下无法导向字段补齐。合法闭合仍需真机验净的完整 `app_SGLib` 运行态；继续禁止 HTTP 层替换 sgext、patch native 输出、伪造签名。全程未发短信、未重试。

## 2026-12-05 续七：uf_sw 状态开关实测排除

此前 6 轮仅记录"rootfs 缺 `.sf/.uf_sw`"，从未实测补上后的效果。本轮做受控验证：

### 证据链
- IDA 反编译 `sub_60CA4`（UVM bundle loader）：按 `a2` 名字分派 `uvm5_sw=0, rtdyn=1, avmp2uvm=2, ch_rm_minilibc=3, ch_rm_2thread=4, uf_sw=5, uf_wk=6, antic=7, xvmss=8...`，用 `sub_5FBFC`(=`_vsnprintf_chk`) 把 bundle 写成 `.sf/<name>` 标记文件；唯一调用者 `sub_61EC4` 在 cmd=31 子命令 2 注册该 loader。
- syscall trace（`target/sgext-syscall.log` L97-110）：native 初始化时 `faccessat` 检查 `.sf/.uf_sw` **失败**（文件不存在），并多次 `Read 3 bytes` 自 `.sf/.uf_wk`（内容 "1,1"）。
- `SecurityGuardEngine` 支持 `-Dsg.rootfs.dir` 覆盖 rootfs 源，`rootfsCopy()` 按源文件绝对路径 hash 建独立工作副本。

### 受控实验（仅用副本，原 rootfs 未改）
1. `cp -r target/rootfs/default target/rootfs-ufsw`，在副本 `.sf/` 创建 `.uf_sw`="1,1"。
2. `mvn -Dtest=SgUvmScriptDumpTest -Dsg.rootfs.dir=target/rootfs-ufsw -Dsg.trace.syscall=true -Dsg.trace.io=true test`。
3. IO trace 确认 `[SG_IO] ROOTFS HIT .../.uf_sw -> rootfs-work/a11aca60/.uf_sw`，`Read 3 bytes from .../.uf_sw` —— native **确实读到了**新增文件。
4. 结果：`x-sgext` 仍 `len=299 fields=19`，三条记录仍是 id=08/03/05。
5. 再试 `.uf_sw`="0,1"（另一次 mvn）：仍 `len=299 fields=19`。

**结论：`.uf_sw` 不是 id=00/id=07 的开关，该假设排除。** 字段数不受此 bundle 标记文件存在性/内容影响。

### 附带确认：op206 指令编码（IDA disasm 0x180EC0）
```
180ec0  LDR  X5, [X21,#8]       ; imm64 = u64@[pc+8]
180ec4  LDRB W1, [X21,#6]       ; dst reg index = byte[6]
180ec8  STR  X5, [X25,X1,LSL#3] ; reg[dst] = imm64
180ecc  LDRH W2, [X21,#0x10]!   ; 下一条 opcode
180ed0  LDR  X15, [X23,X2,LSL#3]; handler = table[opcode]
180ed8  BR   X15
```
UVM 16 字节指令格式彻底确认：`imm64@[8]`、`dst@[6]`、下条 opcode@[0x10]。op26e store-byte handler（0x186208）落在函数中间，IDA 无法单独反编译。

### 结论（不变）
uf_sw 开关假设实测排除后，合法闭合路径仍只剩"真机验净完整 app_SGLib 运行态"。真机 20 字段样本（`target/real-sgext-3.bin`）独有 `type=12 id=07`(135B 内嵌 TLV) 与 `type=10 id=00`(11B) 均为设备相关高熵值，无真机原始指纹不可凭空构造。继续禁止 HTTP 替换/patch/伪造；全程未发短信、未重试。

## 2026-12-05 续八：IDA MCP 静态溯源 sgext 生成链（本次）

用户要求"用 IDA MCP 分析"。本轮沿四条静态路径溯源 sgext 生成链，均确认无静态可控点：

### 1. 字符串溯源（全 0 命中）
`find_regex` / `find_bytes` 搜索 `x-sgext`、`x-mini-wua`、`__uvm_call_native_`、`uvm_call` 在 SO 中均无明文。返回 HashMap 的 key 与 native 桥名都是运行时解包构造，静态不可见。

### 2. 命令 ID 溯源（70102 唯一命中在混淆函数）
`find_bytes` 搜 70102=`0x111d6`（注意：不是 0x111F6）命中唯一 `0x115be7`，落在 `sub_1155CC` 内。IDA 反编译显示该函数是**控制流平坦化混淆**：以 `v22=v2-v3` 为状态机变量、百余个 case、大量 `__stack_chk_fail` 假分支和间接 `BR Xn`。70102 立即数嵌在混淆 case 里，无直接分发语义，静态还原不可靠。70101/70103/70201/70202 均无立即数命中（分发经 vtable/混淆）。

### 3. 调用链溯源（只到通用框架层）
- token getter：`sub_10B554` ← `sub_107594` ← `sub_1062F8` / 配置注册表 `sub_107824`
- AVMP core：`sub_1A9620`（`sub_1A98A4` wrapper 第3参 mode=1、a4=输出计数、a6=输出数组并校验对象有效性）
- AVMP loader：`sub_15FED4` ← `sub_15FD60` / `sub_160194`
- bundle loader：`sub_60CA4` ← `sub_61EC4`（cmd=31 子命令2 注册）

这些都是通用框架函数，未暴露 sgext 字段构造点。

### 4. 通用序列化器 sub_115D60（新发现，高度相似但非 sgext 确证）
`sub_1155CC` case 48（70102 立即数所在 case 附近）调用 `sub_115D60`。IDA 反编译 + disasm 显示它是**通用序列化/编码函数**，结构与 sgext 编码高度相似：

```
sub_115D60(a1=src, a2=len, a3=out, a4=outCap, a5=blockSize, a6=opt):
  sub_117570(a1, a2, v15)        ; 分块 memcpy(block<=0x40) + padding，源数据=a1
  sub_14A628(v38, 4)             ; 随机源 sub_14AD68 + LCG dword_30412C 生成 4 字节 nonce/头
  *a3 = dword(v38); memcpy(a3+1, v15, v19)   ; 输出 头 + 数据
  XOR 编码: 115fb4 ADD W8,W9,#2 / 115fbc BFXIL X10,X8,#0,#2 / 115fc8 EOR / 115f54 SIMD veor
```

这证明：
- sgext 的 nonce/key 来自**运行态随机源 + LCG**（`sub_14A628`），不是设备因子；
- 编码是**通用层**，字段表源数据由调用方 `a1` 传入，字段内容生成在别处（UVM 字节码）；
- 差异：该序列化器用 **4 字节 nonce 循环**，而 sgext 解码实测是 2 字节 key 交替 `(b2^0x23,b3^0x31)`，故**标注为"高度相似但非 sgext 专用编码器"**，不做确定归因。

### 综合结论
IDA 静态分析（字符串 / 命令 ID / xrefs / 调用链 / 混淆函数 / 序列化器）与之前的动态轨迹八层穷举结论一致：sgext 字段表由运行时 UVM 字节码构造、key 来自运行态随机源、70102 分发经混淆函数，**不存在可静态改写或从合法输入侧注入的字段表/分支点**。"用 IDA MCP 恢复 UVM/AVMP 分支条件"已穷尽可行路径，仍无法导向 id=00/id=07 补齐。合法闭合的唯一前提仍是真机验净的完整 `app_SGLib` 运行态。边界不变：不 HTTP 替换、不 patch native 输出、不伪造签名；全程未发短信、未重试。

## 2026-12-05 续九：Android 模拟器路径实测（用户："模拟器试试"）

### 1. 环境确实打通到 SG native
- AVD `copymanga_root`：Android 35 x86_64，`libndk_translation.so` 0.2.3，`ro.product.cpu.abilist=x86_64,arm64-v8a`。
- 淘宝 10.69.0 已安装；logcat 确认 arm64 `libsgmainso-6.8.260901.so` 通过 `using isolated ns clns-10 ... ok` 加载。
- adb root 可用；frida-server 17.27.0 在 `/data/local/tmp` 运行，客户端 17.16.4。
- 一次性 frida spawn 探针（`tools/frida_emulator_probe.py`）成功捕获 native `doCommandNative` 地址（如 `0x7e38b4223cb0`），证明 hook 点有效。

### 2. 模拟器无法稳定完成 SG 初始化
- 原生启动约 5s 后崩溃，tombstone：`signal 6 SIGABRT`，`Abort message: 'Cannot process signal 11'`，栈为
  `libpie_dynamic.so!0xae91f` → `libndk_translation.so!DoJavaVMTrampoline_DetachCurrentThread` →
  `libsgmainso!0x151650/0x5de90/...`。这是 ARM→x86_64 翻译层信号链兼容问题，不是我们的 hook 导致。
- frida 直接调 `sign70102` 返回 `SecException`（空 message）；先调 `signRequest` 会阻塞，说明 SG middle-tier 组件初始化在翻译层下无法闭合。
- 因此模拟器中**不能**产出可用于对比的真实签名；但它仍可用于采集 native 初始化后的文件状态。

### 3. dump 与 unidbg A/B 结果
- 从模拟器 dump：
  - `app_SGLib/`：20 个文件，565,100 B，含 `SG_INNER_DATA_AVMP`、`.ab394a9964/*`、`app_1795408310/*`。
  - `files/`：151 个文件，155,087,157 B。
  - **没有 `.sf/` 目录**；本地 `target/rootfs/default` 则有 `.uf_wk`、`.rm2thread`、`.tiga` 等 8 个 `.sf/*` 标记。
- 把 dump 按 `data/user/0/com.taobao.taobao/` 摆进 `target/rootfs-emulator`，运行：
  `mvn -Dtest=SgUvmScriptDumpTest -Dsg.rootfs.dir=target/rootfs-emulator test`
  两次均 `BUILD SUCCESS`（app-only 与 app+files 完整态）。
- 解码结果：

| rootfs | x-sgext 长度 | 字段数 | 记录 |
| --- | --- | --- | --- |
| 基线 `unidbg-sgext-before-emulator.bin` | 299 | 19 | `11/08`、`10/03`、`10/05` |
| 模拟器 app_SGLib only | 299 | 19 | 同上 |
| 模拟器 app_SGLib + files | 298 | 19 | 同上 |

**结论：模拟器运行态（包括完整 files 与 SG 状态）不能把 unidbg 的字段数从 19 提到 20，也没有产生 `id=00`/`id=07`。** 结合 `.sf` 缺失与 SG 初始化崩溃，这进一步说明这两条记录依赖真机可完成的 SG/UF 初始化与硬件/网络采集，而不是 `app_SGLib` 或 `files` 里的持久化状态文件。继续在模拟器上做静态状态注入没有收益；应回到 UVM/AVMP 分支条件与字段构造链的合法分析，或使用真机验净运行态做对照。

## 2026-12-05 续十一：UVM handler 语义纠正与序列化器排除

### 1. `handler_17D424` 不是立即数装载，而是 ADD_IMM（重要纠错）
IDA 精确反汇编 `0x17D424` 的实际入口指令：

```asm
LDRB W2, [X21,#6]        ; srcIdx
LDR  X3, [X25,X2,LSL#3]  ; src = reg[srcIdx]
LDR  X4, [X21,#8]        ; imm64
ADD  X5, X3, X4
LDRB W6, [X21,#2]        ; dstIdx
STR  X5, [X25,X6,LSL#3]  ; reg[dstIdx] = src + imm64
```

因此此前轨迹里 `IMM64 handler_17D424 dst=rN imm=0x1e` 应读作 **ADD_IMM**，不能把 `0x1e` 当作写入的字段头/常量。真正的 imm64 直载是 `op206_imm64`@`0x180EC0`：

```asm
LDR X5,[X21,#8]; LDRB W1,[X21,#6]; STR X5,[X25,X1,LSL#3]
```

其余 store handler 语义：
- `0x186208` STOREB：`reg[baseIdx] + off = low_byte(reg[valIdx])`；
- `0x17FF78` STORE64：`reg[base] + imm64@[8] = reg[valIdx]`。

这直接推翻了“在字节码里找 `0x12→0x07` 相邻立即数就是 id 装载”的假设。离线扫描 9294 条 UVM 指令后，`0x10→0x00` 有 122 处，但 `0x12→0x07`、`0x1e→0x6e`、`0x6e→0x7c` 均为 0 处，说明 `id=07` 不是写死的相邻立即数，而来自运行期寄存器/索引。

### 2. `sub_115D60` 运行时排除
IDA xrefs 显示 `sub_115D60` 唯一代码调用来自 `sub_1155CC` case 48（`0x1158fc`），调用参数为 `X0=源缓冲, W1=长度, X2=输出, W3=容量, X4=blockSize, X5=opt`。新增只读探针 `SgSgextSourceDumpTest` hook `base+0x115D60`，在 70102 期间 **calls=0**，sgext 仍正常产出 420 字符。因此 `sub_115D60` 只是结构相似的通用序列化器，**不是 sgext 编码器**；此前把它当候选编码器的路径正式排除。

### 3. 写轨迹与内存扫描的新阴性结果
- 按 STOREB/STOREW 的 `dst` 重建最后写入字节流，在 `uvm-ring-core88.txt` / `uvm-ring-sgext.txt` 中搜索明文与按 `47dd`/`5513` 等 key 编码后的 `1e 6e <type> <id> 7c`，均 0 命中。字段表不是通过这些被 hook 的 UVM store 指令直接落盘。
- `SgUvmScriptDumpTest.scanPlaintext()` 原扫描范围只到 `0x41800000`，而 UVM bytecode 已到 `0x420670e0`，属于探针盲区。扩大到 `0x43000000` 并用 sgext 前 16 字节作为 needle 后仍然 0 命中；说明输出缓冲不在该范围，或在 `PROBE_MAP_PUT` 时已被释放/覆盖。

### 综合结论
本轮纠正了两处错误前提（op0=ADD_IMM、sub_115D60 非 sgext encoder），并确认现有 UVM store 轨迹无法观察到字段表构造点。继续沿“静态立即数/写轨迹”方向已无收益。下一步若继续，应：
1. 枚举 unidbg 的完整内存映射，而不是硬编码 `0x40000000~0x43000000`；
2. 在 70102 期间 hook `memcpy/memmove` 或输出缓冲写入，定位 sgext 明文源；
3. 再从源缓冲反查写入它的 native/UVM 路径。

边界不变：不 HTTP 替换、不 patch native 输出、不伪造签名；全程未发短信、未重试。

## 2026-12-05 续十二：完整映射扫描、JNI 出口与 UVM 源池定位（任务 #11）

### 1. 完整内存映射枚举成功，旧扫描范围不是盲区
`Backend` 本身没有 `mem_regions`，但反射取 `com.github.unidbg.arm.backend.UnicornBackend.unicorn` 得到 `unicorn.Unicorn`，再调其 `mem_regions()` 即可枚举全部映射。修正过程：
- 初版用 JNA 直接读 `nativeHandle` 失败，因为运行时对象就是 `unicorn.Unicorn`，没有该字段；
- 改为直接反射调用 `mem_regions()` 后成功：签名前 49 个 region，签名后 89 个 region；
- 地址从 `0x40000000` 一直覆盖到 `0x421fefff`，原硬编码 `0x40000000~0x43000000` 实际已覆盖所有相关映射。

在 `PROBE_MAP_PUT(x-sgext)` 时，用最终 sgext 前 16 字节作为 needle 扫描全部 region：**hits=0**。说明最终编码缓冲在 Java 拿到值之前已被释放/覆盖，不能靠事后扫内存定位。

### 2. libc memcpy/memmove 与 JNIEnv 出口
在 `libc.so` 的 `memcpy/memmove/__memcpy_chk/__memmove_chk` 上挂只读 code hook：
- 捕获到两次带 `24 13` 头的 112B/224B 拷贝，但其后 4 字节与最终 sgext 只有 `24 13` 两字节相同，属于同形配置/模板缓冲，不是 sgext；
- 捕获到 400B base64 字符串拷贝：`src=0x40c78540 → dst=0x4167dc00`，即最终 `x-sgext` 字符串；
- 没有捕获到最终 raw 299B/297B/298B 的 memcpy。

再直接 hook JNIEnv 函数表（`_JNIEnv` 槽位本身是个指针，需先读 table 再按 JNI 偏移取函数地址）：
- `NewStringUTF` 捕获到 `len=400`、头部为 base64 的字符串，地址 `0x40c78700`；
- `SetByteArrayRegion` 在 70102 期间 **calls=0**；`NewByteArray` 未出现 297~300 长度；
- 在 `NewStringUTF` 入口把该 base64 当场解码，并全内存扫描解码后的 raw：**hit=-1**。

结论：native 没有通过 byte[]/SetByteArrayRegion 交付 sgext；base64 字符串直接由 native/UVM 生成，raw 输出缓冲在 `NewStringUTF` 时已不可见。

### 3. base64 写入点反查：编码本身由 UVM 字节码执行
对 base64 字符串页 `0x40c78000~0x40c79000` 挂写钩子，定位到写入 PC：
- `base+0x186208`（已知 UVM `op26e_storeb`）；
- `base+0x18e05c`（另一条写字节路径）。

也就是说，**base64 字符串本身是 UVM 脚本逐字节 STOREB 写出来的**，这解释了为什么 libc raw memcpy 与 JNI byte[] 路径都抓不到 raw。

在这两个 PC 上抓寄存器快照后，从 UVM 整数寄存器（x25 寄存器文件）反查到源池位于 `0x40862d00~0x40863200`。该池内是指针/长度/函数表形式的 descriptor；其指向的可打印输入包括：
- `546b204051fb59e995ae263da50c729c`、`mtop.alibaba.havana.login.smssend`；
- `size_opt`、`#0#0#0#0#0#0#0`、`sensor_api_list`（重复多份）；
- `pre_in`、`ap_oex`、`us_iv`、`us_ixcp`、`umus`、`tptp`、`rtcmo`；
- requestId `7gvVNT78`、`0827`；
- 输出缓冲 `0x4167da00` 处可见编码后的 sgext 字节流。

### 4. 对 id=00/id=07 的含义
源池里没有任何 MAC/IP/DNS 字符串，也没有真机 `id=07` 那种 135B+ 内嵌 `6e/7c/17/13` 的 TLV 参数表；只有传感器/尺寸/静态键名与登录 API 名。这与此前结论一致：当前运行态下 UVM 判定不生成 `type=10 id=00` 与 `type=12 id=07`。

### 5. 本轮结论与下一步
- 任务 #11「定位 sgext 输出缓冲与明文源」已完成阶段性目标：输出缓冲是 `0x4167da00` 一带的 UVM 写结果，源输入池是 `0x40862d00~0x40863200`，base64 写出者是 UVM `0x186208` / `0x18e05c`。
- 下一步改为：沿这些 descriptor 被 UVM 读取的指令/分支继续反查，确认哪些运行态因子控制字段数 19/20；不通过 HTTP 替换、不 patch native 输出、不伪造签名。全程未发短信、未重试。

## 2026-12-05 续十三：UVM 分支解码纠正与源池反查（任务 #12）

### 1. 先纠正上一轮分支解码的两处系统错误
上一轮把 30 个 handler 全登记为分支，但实际逐项反汇编后只有 19 个入口在执行段里带 `b.cond`；`0x1706d8`、`0x1732a4`、`0x17b1b0`、`0x17bef0`、`0x17c3a0`、`0x17f55c`、`0x181f44`、`0x18518c`、`0x189600`、`0x18c1d4`、`0x18c284` 等是 ALU/装载 handler，线性反汇编在 `br xN` 之后遇到的条件跳转属于 dispatcher 尾部，不是 handler 条件。

同时，上一轮 `BranchSpec` 的寄存器索引普遍错把“示例里看到的物理寄存器号”当成指令操作数，且 `takenOnTrue` 语义反了。现已按 handler 入口逐项校正，例如：

```text
0x187bf8: lhs=r7, rhs=r2, 64-bit, hs   （旧表写成 r12/r15）
0x182308: lhs=r4, rhs=imm32@8, eq     （旧表写成 r3）
0x183ee0: lhs=r4, rhs=r7, 64-bit, ge   （旧表写成 r17/r13）
0x186f00: lhs=r2, rhs=r4, 64-bit, eq   （旧表写成 r3/r17）
0x18cd60: lhs=r4, rhs=imm32@8, ge     （旧表写成 r1）
```

`taken` 现在严格按 `b.cond` 成立与否输出，不再取反。修正后重跑：

```text
mvn -Dtest=SgSgextBufferProbeTest#probeMemcpy test
[SG_CP] sgextLen=299 count=13 key=0e,08
[SG_CP] combinedTrace=1000000
BR=988614 READ=257 STORE=11129 BRERR=0
```

### 2. 字段数 19/20 不存在直接分支开关
对修正后的全量轨迹统计：

```text
BR ... rhs=imm(0x13) 命中数 = 0
BR ... rhs=imm(0x14) 命中数 = 0
```

出现 `0x13/0x14` 的分支都在其他语义上下文中：

- `0x40f29bd0 br_rel_183ee0 lhs=r4(0x13/0x14) rhs=r7(0x0) ge`：源池 descriptor 循环的索引/长度边界；
- `0x40ea91d0 br_rel_18d4a0 lhs=r2(0x14) rhs=imm(0x40) eq`：字节值分类，不是字段数；
- `0x4108fbc0 br_rel_17e224 lhs=r3(0x14) rhs=imm(0x0) ne`：base64 写出循环的字节检查；
- `0x41060770 br_rel_18d4a0 lhs=r2(0x13) rhs=imm(0x0) eq`：字节值检查。

因此 `19` 与 `20` 字段不是由单一 `cmp count, 0x13/0x14` 控制，而是由源池因子是否存在导致字段表构造结果 emergent 变化。

### 3. 关键 descriptor 长度只读入循环，不进入已解码分支
按 load handler 的目的寄存器索引追踪（`0x17b6c0` dst=ins[2]，`0x17eac8` dst=ins[5]，`0x17f670` dst=ins[3]，`0x18d6a0` dst=ins[5]），源池关键长度读取如下：

```text
seq=26815 0x40862f58 len=0x0c -> r24   size_opt
seq=26842 0x40862f58 len=0x0c -> r27   size_opt 二次读取
seq=27012 0x40862fc8 len=0x07 -> r24   sensor_api_list
seq=30090 0x408630a8 len=0x03 -> r26   pre_in/ap_oex/... key list
seq=30130 0x40863118 len=0x04 -> r9    key list
seq=30480 0x408630a8 len=0x28 -> r22   key list
seq=30490 0x40863188 len=0x28 -> r24   rtcmo/tptp/umus key list
```

在随后 250 个事件窗口内，这些目的寄存器均未作为任一已解码整数分支的左/右操作数出现；它们通过 ADD_IMM / STOREB / 未hook的装载 handler 进入循环计数与拷贝。典型 `size_opt` 链：

```text
READ 0x40862f58 len=0x0c -> r24
BR   0x18cd60 lhs=r4(0xc000013e) rhs=imm(1) ge taken=false
BR   0x183ee0 lhs=r4(0xc000013e) rhs=r7(0) ge taken=true
READ 0x40862f50 ... 循环 r25=0..0xb, r26=0xc, r27 逐字节
READ 0x40862f58 len=0x0c -> r27
BR   0x17e224 lhs=r3(...) rhs=imm(0) ne taken=true
```

这说明长度值用于“遍历 N 项”，而不是“若 N 则生成 id=00/id=07”。真正进入分支的是 descriptor 指针非空/范围校验（`0x40862c48` len=0x20、`0x40862d28` len=0x02 等），属于通用容器检查。

### 4. 字段写入簇仍是枚举/序列化循环，不是字段数开关
修正后的 `0x40e97bc0/0x40e97be0` 簇前置分支为：

```text
BR 0x176fe8 lhs=r3(0x1) rhs=imm(0x1a) hs taken=false
BR 0x182308 lhs=r4(<enum>) rhs=imm(0x3) eq taken=false
BR 0x186f00 lhs=r2(0x0) rhs=r4(<enum>) eq taken=false
STORE vm=0x40e97bc0 dst=0x4100c501 val=0xb7
STORE vm=0x40e97be0 dst=0x4100c502 val=0xe2
```

`r4` 枚举值会演进为 `0x21`、`0x84b`、`0x212df`、`0x84b7e2`、`0x212df882` 等，明显是 4 字节移位累积后的字节流序列化，不是 `19/20` 字段数判断。此前把 `0x40e97c20` 当字段数分支的判断已作废。

### 5. 真机样本揭示 id=00 与 id=07 是两条独立条件
对 `target/real-sgext*.bin` 重新解码得到关键对照：

| 样本 | 头部 count | id=00 | id=07 |
| --- | --- | --- | --- |
| `real-sgext-1/2/4/5.bin` | 0x13 | 有 | 无 |
| `real-sgext-3.bin` | 0x14 | 有 | 有 |
| `real-sgext.bin` | 0x14 | 无（解码器未切出） | 有（内嵌 TLV 片段可见） |
| `unidbg-sgext-current.bin` | 0x13 | 无 | 无 |

因此：

- `id=00` 不是 `19→20` 的那个额外字段；真机 19 字段样本也有它，本地 19 字段样本没有它，说明它依赖真机/MAC/网络紧凑采集，而本地源池没有对应输入。
- `id=07` 与头部 `count=0x14` 同步出现，是额外 135B+ 内嵌 TLV 表；其开关更像完整设备/网络指纹表存在性，而不是某个单一 descriptor 长度阈值。
- 本地源池虽然含 `size_opt`、`sensor_api_list`、`pre_in/ap_oex/us_iv/us_ixcp/umus/tptp/rtcmo`，但没有 MAC/IP/DNS 或完整内嵌 TLV 输入；结合 Java 侧无 NetworkInterface/Wifi/InetAddress 回调，这是本地不生成两条记录的最合理原因。

### 6. 任务 #12 阶段结论
本轮已完成“沿 UVM 源池反查 id=00/id=07 分支条件”的可执行部分：分支解码已纠正，源池长度路径已排除，`count=0x13/0x14` 直接开关已排除，`id=00` 与 `id=07` 已分离。剩余未恢复的是 AVMP/UVM 的最终布尔表达式——它依赖真机运行态中缺失的采集因子，无法仅从本地 unidbg 轨迹闭合。下一步若继续，应取得真机验净运行的 UVM 源池/寄存器快照做 A/B，而不是继续在本地扫描同一组静态池。边界不变：不 HTTP 替换、不 patch native 输出、不伪造签名；全程未发短信、未重试。

## 续十四：UVM 源池写入来源链（源池写钩子）

### 1. 新增只读写入追踪

在 `SgSgextBufferProbeTest#probeMemcpy` 的首次 `ensureInitialized()` 之前，对源池 `0x40862d00~0x40863300` 挂 `WriteHook`，记录 `pc/lr/vm/addr/size/value`，产物：

```text
target/sgext-uvm-pool-write-trace.txt   # 2204 行
target/mvn-sgext-poolwrites2.log
```

本轮结果为 `sgextLen=299 count=13 key=0e,17`、`poolWrites=2204`。这说明写侧事件量足够覆盖多次签名/初始化阶段，但本轮最终仍只产出 19 字段。

### 2. descriptor 布局与写入热点

源池按约 `0x70` 字节步长重复出现 descriptor（典型基址 `0x40862d20/0x40862d90/0x40862e00/0x40862e70/0x40862ee0/0x40862f50/0x40862fc0/0x40863030/0x408630a0/0x40863110/0x40863180/0x408631f0`）。单个 descriptor 中：

- `+0x00`：native 分配的输出/上下文指针；
- `+0x08/+0x0c`：长度或阶段计数；
- `+0x10` 起：UVM 字节码常量指针数组或写入缓冲区指针；
- 后半段：由 UVM store 逐字节/逐字填充。

按 PC 聚合的前 17 个热点：

```text
0x40189944 n=392   0x4046c640 n=253   0x4017e984 n=220
0x401521f0 n=192   0x40180008 n=137   0x40181e0c n=136
0x40191800 n=124   0x4018a150 n=108   0x40183f78 n=82
0x4046c148 n=79    0x40179fc0 n=68    0x401917d4 n=68
0x40151ca4 n=62    0x4018a208 n=56    0x40151f30 n=54
0x40183cf0 n=46    0x4019205c n=40
```

反汇编把这些热点分成三类：

1. **非 SO 清零/分配路径**：`0x4046c640`、`0x4046c148/0x4046c180/0x4046c6e0/0x4046c680` 等不在 `libsgmainso` ELF segment 内，属于外部模块/运行时的清零或字符串写入。
2. **native descriptor 初始化**：`0x401521f0`（rel `0x14e1f0`）反汇编为 `str x20,[x19]`、`str wzr,[x19,#8]`、`stp` 常量表指针；其前置 `0x14e1cc` 写 `+0xc`，`0x14dca4` 对 `+0x8` 做累加。写入的常量指针包括 `0x40151c40/0x40151cc0/0x40151d7c/0x40151dcc/0x40151e28/0x40151e6c/0x40151edc/0x40151f30/0x40151f8c/0x40151fc0/0x40152044`。
3. **UVM store handler**：`0x185944/0x17a984/0x17c008/0x17de0c/0x18d800/0x186150/0x17ff78/0x186208/0x17fcf0/0x18e05c` 均从 `x25` 寄存器文件取基址/值，写入源池；已确认语义分别为 W/64/W/64/64/B/64/B/W/B 写。

### 3. 关键 descriptor 的首次写入

| descriptor | 已知内容 | 首次清零 | native 初始化 | 长度写入 |
| --- | --- | --- | --- | --- |
| `0x40862f50` | `size_opt` | seq=274 `pc=0x4046c640` | seq=291 `ptr=0x4165f7f0` | seq=304 `len=0x0c`；后续 seq=1543 `len=0x20` |
| `0x40862fc0` | `sensor_api_list` | seq=310 `pc=0x4046c640` | seq=327 `ptr=0x4084b658` | seq=340 `len=0x07`；后续多次改写 |
| `0x408630a0` | key list | seq=631 UVM 清零 | 后续 UVM/native 改写 | 读轨迹出现 `0x03/0x28` |
| `0x40863110` | key list | UVM 清零 | UVM 改写 | 读轨迹 `0x04` |
| `0x40863180` | `rtcmo/tptp/umus` key list | UVM 清零 | UVM 改写 | 读轨迹 `0x28` |

这些长度和指针都在本地脚本/native 初始化中存在；源池写入是“同一套 descriptor 被反复分配、清零、填充、复用”，并未出现新的 MAC/IP/DNS 或 135B+ 内嵌 TLV 输入。长度变化（如 `size_opt` 的 `0x0c→0x20`）对应不同阶段复用，不是 `19/20` 字段数开关。

### 4. 尾部写入是内存复用噪声

轨迹尾部非 SO PC 写入了解码后可读字符串：

```text
dalvik.system.VMStack.getThreadStackTrace
/data/user/0/com.taobao.taobao/files/sgFile.lock
```

这些写入发生在 UVM 源池使用结束之后，说明该内存页被运行时/分配器复用。`WriteHook` 捕获的是地址区间事件，不等于 SG 输入；尾部字符串必须从源池中排除。

### 5. 阶段结论

写侧来源链已闭合到本地可验证停点：源池 descriptor 先由 native 初始化写指针与计数，再由 UVM store handler 填充内容，最后被非 SO 模块复用。`id=00/id=07` 的缺失不是 descriptor “没有被创建”，而是缺少真机采集因子导致的最终条件不成立；本地写侧再追同一组静态池没有新增信息。若要恢复最终布尔表达式，只能在真机验净运行态取同一时间窗的 UVM 源池读/写、寄存器文件与浮点谓词快照做 A/B。边界不变：不 HTTP 替换、不 patch native 输出、不伪造 token/签名；全程未发短信、未重试。

缺失字段的形状、来源缺口与合法修复路径已单独整理到 `docs/XSGEXT_MISSING_FIELDS_FIX.md`；本文继续作为证据链主文档。

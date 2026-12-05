# x-sgext 服务端修复与 IDA/smali 核查记录

本次依据 `XSGEXT_MISSING_FIELDS_FIX.md` 完成初始化错误处理、实际 SO 路径一致性、只读字段诊断及离线差异回归。**尚未完成让 unidbg 的 native 自行发射 `id=00/id=07`。** 当前没有同一设备/会话的采集输入与 native 缓存快照，不能验证输入来源和最终谓词。

## 1. 已修复的服务端问题

- `SecurityGuardEngine` 保存构造时实际加载的 SO 绝对路径，10102 使用同一路径。此前 10102 再调用 `SgPaths.soPath()`，直接传入 SO 路径或属性改变时可能与已加载模块不一致。
- 10102/10101 必须返回 `Integer(0)`，否则抛出初始化异常，阻止继续通知插件和签名。此前 10101 只打印返回值，非零仍会继续执行。
- `initializationStatus()` 区分 `commandChainCompleted` 与 `collectionReadiness=UNVERIFIED`，不会把命令链完成当成设备/网络缓存已就绪。
- `SgextDiagnostics` 对 native 原始 x-sgext 做只读检查。结果包含 blob 长度、头部 count、已识别记录类型/ID/长度、形状检查和缺失项，不包含字段明文或 XOR key。
- `UnidbgMtopSigner` 返回 `_sgext_status` / `_sgext_diagnostics` 内部元数据；`GET /api/health` 的 `sgext` 提供最近一次诊断快照与初始化状态。健康查询不会创建引擎、执行 70102 或联网。
- `id=07` 属于条件字段，仅缺失它不会被当作签名非法；结构匹配始终保留 `sourceVerified=false`，不等价于来源验证或网关验签通过。

没有改变 native 字段输出、没有新增设备输入注入接口、没有开启后台线程分发器，也没有用延时假装采集完成。原有 token hook 等历史机制不属于本次修改，不能据此对整条历史签名链作来源认证。

## 2. smali 实证

分析对象是当前 `src/main/resources/native/arm64-v8a/libsgmain.so` 插件 ZIP 内的 `classes.dex`，不是仅凭 jadx 伪码判断。复现：

```powershell
java -jar C:\Users\pc\rea-tools\apktool\apktool_3.0.3.jar d --no-res -o target/sgext-plugin-decoded src/main/resources/native/arm64-v8a/libsgmain.so
```

上述输出目录需尚不存在；已有结果可直接只读检索。产物为 `target/sgext-plugin-decoded/smali/`。

| smali 文件（相对产物 smali 目录） | 证据 | 含义 |
| --- | --- | --- |
| `com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin$б.smali:205` | 10101 返回对象强转 Integer，`intValue()` 后 `if-nez` 跳至 `SecException` | 服务端应拒绝非零初始化状态 |
| 同文件 `:229` | `Timer.schedule(..., 0xbb8)` | 主插件还有 3000ms 延后任务，命令链不覆盖完整 Java 生命周期 |
| `com/alibaba/wireless/security/securitybody/SecurityGuardSecurityBodyPlugin.smali:289` | 10103 (`0x2777`)，随后 LifeCycle、SecurityBodyAdapter、InvocationHandlerAdapter 初始化 | 空参 10103 不是整个插件初始化 |
| 同文件 `:333` | 2 秒后调度内部 Runnable | 不可用命令返回证明异步任务完成 |
| `com/alibaba/wireless/security/middletierplugin/SecurityGuardMiddleTierPlugin.smali:357` | 10104 (`0x2778`)，随后 executor.execute(Runnable) | middle-tier 还有 Java 异步逻辑 |
| `com/alibaba/wireless/security/middletierplugin/SecurityGuardMiddleTierPlugin$а.smali:66` | 调用 `г/а/а.н(plugin, context)`，再 SensorUtil.init / MidBridge.init | 待核实的真实系统上下文依赖，不应直接编造其数据 |
| `com/alibaba/wireless/security/middletierplugin/д/в/а.smali:961` | 70101 (`0x111d5`) | 当前服务端统一签名初始化命令已经存在 |

当前服务端顺序已包含 `10102 → 10101 → 10103 → 10104 → 70101`。缺口是 Java/Android 生命周期及其实际采集状态是否形成缓存，不能通过重复调用相同命令确认。smali 证据并未证明上述某个异步任务就是缺失两条记录的唯一来源。

## 3. IDA MCP 实证

通过 `tools/ida_mcp.py` 只读连接 `http://127.0.0.1:13337/mcp`，`py_eval` 确认当前输入为 `libsgmainso-6.8.260901.so`、imagebase=0。使用 `decompile`、`find`、`imports`、`xrefs_to` 和只读 IDAPython；未修改数据库或 native 指令。

| 地址/函数 | 本次结果 | 可支持的结论 |
| --- | --- | --- |
| `sub_5A2FC` | 反编译仅恢复 `_ReadStatusReg(TPIDR_EL0)` 和 `JUMPOUT(0x5A3C0)` | 分发入口混淆，无法从这段伪码恢复命令处理全链 |
| immediate 查找 10103/10104/70101 | 0 个匹配 | 不能靠明文命令立即数定位 native 分支；不表示命令不存在 |
| `pthread_create` 导入桩 `0x1BA8E0` | 存在 `0x6667C/0x761AC/0x76484/0x764DC/0x7E750/0x7F294/0x15A720/0x1A69E8` 引用 | native 有线程创建路径，但尚未绑定到缺失字段 |
| `sub_76138` | 创建 detached pthread，入口 `sub_762D0`，失败释放参数 | “线程创建返回成功”与任务完成是不同状态 |
| `sub_76398` | 创建带 mutex/cond 的线程池，入口 `sub_764F8` | 自动开启分发器可能执行更多任务，不能作为未经验证的生产修复 |
| `sub_75ADC` | `socket(16,2,0)`、netlink type 20（RTM_NEWADDR）解析、地址族 2/10、属性 1/2 | 存在 IP/接口枚举路径；不是已证明的 MAC 字段生成器 |
| `sub_75F24` | `if_indextoname`、`socket(2,2,0)`、`ioctl(...,0x8913,...)` | 0x8913 为 SIOCGIFFLAGS，读取接口 flags，不是 SIOCGIFHWADDR |
| `sub_75ADC` xref | 当前只有函数表数据引用 `0x1C7690` | 尚未恢复初始化调用者与最终 id=00/id=07 的关联 |

因此不能把这次发现的 ioctl 直接当作 MAC 注入点。原文“网络/MAC 类”仍是推断，具体采集项及最终 UVM 布尔表达式未闭合。

分析对象 SHA-256：

```text
libsgmainso-6.8.260901.so  0bfbfff2bd2a9abdf82e34706276c8ad3d4e7e78a1dee276fa3984fab448f126
libsgmain.so              31c320b7a3fe718e0ee8c387d33868fd6c310b6d9dfa9a19deb7fa696afc54f6
classes.dex               cdefc002c0467b50fb907337cfd20991bcda35bef7be81e1fe2188ca8b8c8a17
```

## 4. 解码和样本回归

修正原文 `id=00` 的偏移错误：五个 11B 样本中 `0x70` 均位于 **0-based 0/4**，不是 0/5。对应布局为 `70 <3 bytes> 70 <6 bytes>`。同时修正解码器对字段边界的处理：仅完整 `1e 6e <type> <id> 7c` 是新记录，末尾裸 `1e 6e` 是终止标记，不计入最后一个值。

Python 解码器改为按标记统计候选 XOR key，不再完整解码 65536 次；只有唯一且至少两个标记支持的候选才接受，否则报告解码不确定。Java 使用相同识别方法。该识别仍是已观察格式的启发式解析，不是已恢复的完整 TLV 协议。

提交的 `src/test/resources/sgext/real-19-metadata.json` 和 `real-20-metadata.json` 只保存记录结构及 SHA-256，不含完整 blob/请求。它们来自已有本地样本；样本设备、授权和会话配对没有在本轮独立验证，因此不作为来源层验收证据。

| 既有样本 | 字节数 | 头部 count | 识别记录 | id=00 | id=07 |
| --- | ---: | ---: | --- | --- | --- |
| `target/real-sgext-1.bin` | 342 | 19 | `10/00=11, 11/08=15, 10/03=15, 10/05=39` | 形状匹配 | 无，条件性 |
| `target/real-sgext-3.bin` | 705 | 20 | `12/07=135, 10/00=11, 11/08=15, 10/03=15, 10/05=43` | 形状匹配 | 形状匹配 |
| `target/unidbg-sgext-current.bin` | 299 | 19 | `11/08=15, 10/03=15, 10/05=35` | 缺少观察到的 11B 记录 | 缺少参考样本的 135B 条件记录 |

头部 count 不等于解码器识别记录数。这里的差异来自既有二进制，本轮没有重新执行 70102，也不构成 native 生成效果的前后对照。

复现离线报告：

```powershell
python tools/decode_sgext.py target/unidbg-sgext-current.bin --compare src/test/resources/sgext/real-20-metadata.json
python -m unittest discover -s tools -p test_decode_sgext.py -v
mvn -q "-Dtest=SgextDiagnosticsTest,SgInitializationContractTest,LoginControllerDiagnosticsTest,LoginServiceFlowTest,SignContextTest" "-Dorg.slf4j.simpleLogger.defaultLogLevel=error" test
```

`--json` / `--compare` 仅输出脱敏报告；兼容原有单文件详细解析及 `--b64` 入口。真实二进制样本不提交；缺少它们的机器会跳过样本回归，合成解析与错误输入测试仍执行。登录流程回归使用本机测试 HTTP 服务和假签名，不发送真实短信或访问真实网关。

## 5. 未完成的验收

来源层仍缺同一设备/会话的 native 调用前采集输入、采集完成信号、缓存读写及最终 x-sgext 对应样本。下一步需要沿真实初始化过程获取这些证据，再定位原有输入面并做 native 自身输出 A/B。当前不具备这些输入，不能宣称已修复字段生成或签名通过率。

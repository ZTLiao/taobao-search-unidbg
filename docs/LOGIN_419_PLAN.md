# 419 排查与纯服务端短信验收

## 当前结论

纯服务端尚无“真实短信发送成功”的证据。历史 `http=419 / FAIL_SYS_USER_VALIDATE` 为失败，不代表验签通过。
真机后来出现相同文案，不足以推出是同一根因；手机流量、服务端出口、设备信誉、账号/手机号额度均未做受控隔离。
本轮不换号或连续试发，仅使用获授权的 `18819343567` 做一次受控验证。

## 本轮已处理

1. 修复 `prepareSigner()` 只在 `use-session-identity=true` 时执行的问题。正常 unidbg 路径在第一次 WUA 前预置 Mtop 身份，并在 SO/JNI_OnLoad 前设置 JNI 设备身份。
2. 引擎 App 版本跟随 `mtop.app-version`，避免签名引擎默认 10.69.0、请求画像 10.69.10。
3. 不再自动读取 `target/real-miniwua.txt` 注入 70102 arg8；恢复 null。复制快照变长并不等于真实采集成功。
4. 移除动态安全字段的旧 profile 回退，缺 GST 时不再用 WUA 冒充。关闭包含手机号/验证码/密码相关数据的 `[LOGIN-DATA]` 明文日志。
5. 默认 SDK 身份从集中画像读取；可选独立身份放 `loginUtdid/loginDeviceId/loginUmid`。保留显式标量覆盖兼容性，但不默认混入另一画像。
6. 纠正 UI/接口对 419 的断言；接口新增脱敏请求摘要和分类。真机 bridge 未提供上游状态时用 `http=0`，不再硬填 200。
7. 修复 native smssend 解析时未强制要求 smsSid 的问题。

上述为已确认的本地缺陷修复，**不是已证明的 419 唯一根因**。

## 诊断入口

`GET /api/login/diagnostics`：只检查本地配置，不初始化签名、不访问淘宝、不发送短信。

发码结果 `data.diagnostics`：

- `requestId / transport / serverOnly`：识别实际路径；强制 http + unidbg + live WUA 才是本轮目标。
- `category`：网关拦截/签名拒绝/业务拒绝/本地失败/传输失败分别处理。
- `signatureAccepted`：明确签名错误标记 REJECTED；419 等其他响应标记 UNKNOWN，不推断验签顺序。
- `smsAccepted`：仅在业务成功且有 smsSid 时为 true；`deliveryConfirmed` 仍需本人收件验证。
- `request`：API、时间戳、data SHA-256、字段长度和 form/header 一致性，不含完整请求、Cookie、签名或安全 token。
- `challengeAvailable`：是否存在官方后续验证入口；没有入口时不能凭 419 编造滑块步骤。

## 一次受控验证

服务启动要求（登录态现在在代码层强制只驻留内存，启动时不读任何会话文件）：

```powershell
java -Dunidbg.enabled=true -Dsg.rootfs=false -jar target\taobao-search-unidbg-1.0.0.jar --server.port=9090 --login.transport=http --login.sign-backend=unidbg --login.wua-source=live --device.profile=config/simulated-device.json
python tools/probe_sms_server_only.py
python tools/probe_sms_server_only.py --send
```

使用已有生成画像，不复制 live-profile，不读取历史登录凭据；旧会话文件保留不删除。
脚本默认只读；`--send` 只执行一次 smssend，不执行 prelogin、不自动重试、不切换后端。
脚本拒绝非强制纯服务端配置、缺失画像、已有登录会话或真机 rootfs。
证据写 `target/sms-server-only-evidence.json`，不保存 smsSid/验证码/签名原文。超时为不确定，不自动补发。
随机生成的 umt/apdId 仅是配置，不等于由官方 SDK 注册的有效令牌；即使配置一致也不能保证网关接受。

### 判定表

| 返回 | 结论 / 处理 |
| --- | --- |
| 2xx + SUCCESS + code=3000 + actionType=SUCCESS + 非空 smsSid | 网关已受理；再由号码持有人确认收件，或用收到的验证码完成登录 |
| 419 / USER_VALIDATE / ANTI_ATTACK | 本轮发码不成功；保留摘要，不认定签名通过或 IP 限流 |
| ILEGEL_SIGN / ILLEGAL_SIGN | 签名/协议请求不被接受；检查同一请求的 data/t/身份/编码 |
| 14100 等业务码 | 保留实际业务文案；可能是发送额度等，不通过换号绕开 |
| 超时 / bridge 错误 | 无法确认是否到达网关；不自动重发 |

## 若仍为 419：继续定位的顺序

1. 固定 APK/SO/SDK 版本、集中设备画像和空会话，确认本地摘要一致。已有 sgext/miniwua 长度差异仍是线索，不是验收标准。
2. 先使用不会发短信的 prelogin 或本地传输测试对比序列化，避免持续消耗短信额度。
3. 最终出站请求尚未抓到：`target/xnet2.log` 仅证明找到 setHeadField 导出并安装 hook，没有有效 XHDR。旧 std::string 解码按另一种布局读取，不可据此断言线上头已匹配。
4. 在授权测试环境确认实际 native 请求 URL/header/body；区分签名返回的 URL 编码值与网络层二次编码。现有两个指纹 header URL 编码是待验证策略，不继续凭 419 更改。
5. 对确认的单个差异加本地回归，再重新评估是否值得做一次真实发码。官方返回挑战时由本人正常完成；没有挑战入口不伪造通过状态。
6. 只有纯服务端取得真实 smsSid 且收件/登录成功才能关闭发码问题；真机 RPC 成功、HTTP 200、签名长度和本地单测均不能替代。

## 2026-12-04 17:17（北京时间）实际受控结果

- 路径：9090 / 强制 `http + unidbg + live`，画像 `config/simulated-device.json`；未加载旧登录态，未开启真机 rootfs 映射，未注入历史 mini-wua。
- 请求：仅一次 smssend，号码 `18819343567`；未自动 prelogin、未重试、未使用 bridge。
- 返回：**HTTP 200，`FAIL_SYS_ILEGEL_SIGN::非法请求签名`**，无 businessCode、无 smsSid、无后续验证入口。
- 结论：**本次网关未受理短信，纯服务端发送未成功；不能归因为已确认的 IP 限流。** 本次改变了画像和缓存条件，不能据此单独确定此前 419 是哪一项造成。
- 摘要：x-sign 102、sgext 420、mini-wua 101、WUA 157；签名、时间戳、UTDID、deviceId、pv、umt 的 form/header 摘要一致。长度或本地一致性不能证明 native 设备态正确。
- 脱敏证据：`target/sms-server-only-evidence.json`，requestId `ee7a635d-7166-4d6d-8885-36842f6e3679`。证据保留当时服务返回的 `signatureAccepted=UNKNOWN`；后续诊断对明确 ILEGEL_SIGN 分类为 REJECTED。
- 离线回归：`mvn "-Dtest=*Test,!Sg*Test" test`，59 项 / 0 失败 / 0 错误 / 0 跳过，Maven 退出码 0。明确排除 Sg* native 探针，不能称为完整 native/在线测试。

后续优先排查 `UnidbgMtopSigner` 中 SG 输出 x-umt 被配置 token 覆盖、随机生成 token 与真实注册态的差别，以及未取得最终出站包而引入的指纹 header 编码假设。当前已经有相应代码注释指出：事后替换 x-umt 无法修复 SG 内部参与签名的 UMID 状态。必须用可观测的初始化和传输差分证明修复，不通过复制旧 token 长度或改错误提示完成验收。

## 2026-12-04 后续排查（截图对应问题）

- 当前 9090 是 IntelliJ `java ... TaobaoSearchApplication` 进程，不是之前打包运行的 jar；其启动参数显式指定 `--device.profile=target/live-profile.json` 和旧的 `--login.persist=true`。接口确实报告该 profile 中的 UTDID/deviceId，与新设备画像 `config/simulated-device.json` 不同。该运行进程可能是在此前的代码/配置快照上启动，不能用来验证最新源码；没有杀掉用户的 IntelliJ debugger 进程。
- 登录请求原来会在 session 为空时从 `RealDeviceProfile.sid/uid` 回填，并且无条件将 profile umt 放入 form；而本轮干净登录态要求这些值为空。已删除 profile sid/uid 回填，加入测试验证空 session 时不会把 profile 身份送入签名上下文/form。
- 更关键的代码缺陷：`UnidbgMtopSigner` 曾在 70102 之后把配置 UMID 覆盖到 `x-umt`；`LoginService` 又会补写/覆盖签名字段和网络 header。这只改了输出头，没有重算 70102 的 `x-sign`。已移除这些静态覆盖，并在 unidbg HTTP 发送前要求 70102 原始 `x-umt` 与本次签名上下文 UMID 完全一致；不一致就本地拒绝，避免把已知不自洽的签名发往网关。此 guard 是 fail-closed，不声称修复了 SG UMID 算法/运行态。
- 截图中的浏览器流程在 `/prelogin` 失败后仍调用 `/send-code`。现已在服务端 `send-code` 强制先完成 prelogin；预检失败直接返回且不触发 smssend，前端不再把失败当成“可跳过”。该路径会多一次实际 prelogin 请求，但短信只有预检成功后才会触发。自动化测试验证失败时 `sendCode()` 调用次数为 0。
- 后续以隔离服务进程执行 `/api/login/native-umid-probe`（不发 MTOP/SMS，但执行 SG 的 22303/22301/22302，可能访问 SG 配置的 UMID 服务）得到一个 24 位非零返回值；额外比较后确认它与当前画像 UTDID 完全相等。再在本地直接跑 70102，得到 `x-umt` 与该值相等、`x-sign` 长度 102。该结果证明不了 UMID 有效：22302 值是 UTDID 回退/回显，70102 一致仅是本地同源，不是网关验签证据。现已把“候选 token == UTDID”判作无有效 native UMID，阻止它进入正式 token 字段；不一致时由 unidbg 登录路径 fail-closed，短信前置检查不会替它放行。
- 因此纯服务端当前仍没有被验证的有效 native UMID 状态；后续如继续研究，应定位 unidbg 中 native UMID 网络/持久化初始化以及 WUA/70102 运行态依赖，不能用真机值、桥接、RPC、旧 profile 或随机构造 token 替代。探针只用于本地诊断，不证明线上签名被接受。

## 2026-12-04 执行补齐与受控请求结果

- 从自行解包的 SG 插件确认 `UmidAdapter.umidInitAdapter(I)I` 的真实契约：拿到非空 `IUMIDComponent` 后调用 `initUMIDSync(i)` 就返回 1；1 只表示调用发生，绝不代表 token 就绪。`DeviceSecuritySDKImpl.getSecurityToken` 只按长度 32/24 过滤，空/异常时返回 24 个 0，仍不验证 token 是否已被服务端注册。
- 补齐了真正的执行缺口：SG native 初始化线程会调用 `DataReportJniBridge.sendReportBridgeHttps(url, bytes)`，此前 `TaobaoJni` 未实现，导致线程抛 `UnsupportedOperationException`。现已实现与反编译 `HttpClientUtils` 相同的同步 POST 和 `code|body` 返回契约，并补齐线程需要的 `DeviceInfoCapturerFull.*`、`OneMain`、`SGXDataInit`、`SystemClock.elapsedRealtime`、`ActivityThread`、UT/注册空实现。
- 打开 unidbg 线程调度后，实测 native 会请求 `http://cdn.ynuf.aliapp.org/...` 并得到 `HTTP 200 {"ec":200,"ck":"...","dt":"..."}`，随后向 `mum.alibabachengdun.com/repTg.json` 上报并得到第二个 200。说明“native 完全不会联网”的旧判断被推翻；**网络桥已真实工作**。
- 但最终 `CallbackHelper.onUpdated` 只收到 `code=0, token=""`，`22302` 仍返回 24 位 UTDID；native 尾部还出现 `Function64` 在 22302 回调处 `UC_ERR_READ_UNMAPPED`（`0x120000a0b94007bd`）以及 `NanoSleepWaiter` 的 0 时长异常。这是当前尚未完成的最后一层线程/回调状态问题，不能据此声称 native UMID 已修复。
- 版本差分：当前资源原为 SO 261102 + 插件 115083B，与 APK 内 260901 + 119179B 不同组。已改为 APK 自带的 260901 SO/插件/version 文件并同步 10102/SDK 版本、`sv`。实测 token 结果仍是 UTDID，说明版本错配不是唯一根因。
- 增加降级路径：只有 native 没有独立 token 时，才把画像内固定 32 位 token 同源写入 `x-umt/form/header`，`xUmtSource=profile-fallback`；有 native token 时优先 native。生产默认关闭 `login.umid-native-init`（其线程状态会破坏随后 20102 WUA），研究探针可单独开启。
- 受控请求（均只对 `18819343567`，未收到验证码）：服务端先 prelogin，因预检未成功故两次都未发短信。一次使用新 Samsung 画像 + 新生成 token，一次使用旧真机 ID 对（`awJ3.../As_US.../nQkB...`）；两组均 HTTP 200 + `FAIL_SYS_ILEGEL_SIGN`。请求中的 form/header `sign/t/utdid/deviceId/pv/umt` 一致，HTTP 200 只表示网关收到，不表示签名通过。
- 当前结论：网络桥不再是阻塞；剩余问题是 unidbg 的 UMID 回调线程未把服务端结果落为有效 32 位 token。真实旧画像同样拒绝，排除了“只是新画像随机 token”这一个因素。
- 随后继续补齐了 native 实际需要的 `UserTrackBridge.isUtAvaiable`、`DeviceInfoCapturer.doCommandForString`、adapter 版 DataReport HTTPS/Map 桥、ContentResolver/Settings、PackageManager.getApplicationInfo、checkSelfPermission；并用同包覆盖 `NetLinkSocket` 支持 RTM_GETLINK，线程不再因 netlink 0x16 中断。native 现在还能完成 `umdc.alibabachengdun.com/sg/data.json?evt=9000` 上报。
- 线程直调 `doCommandNative` 时，unidbg 的 Function64 会把 jobject 返回当指针而导致 UC_ERR_READ_UNMAPPED。已实现入口 SVC 补丁：仅截获 22302，返回受控对象；其余命令走手工 trampoline。22302 对象需 `vm.addLocalObject()` 注册。初始化结束后恢复原入口并空跑刷新 TB，20102 WUA 可正常产出（本地 133–157 字节）。
- 又测试了两种 token 来源：画像固定 token、native 响应中的服务端 `ck`（32 hex）。两者都能让初始化返回 32 位并通过 WUA，但 prelogin 仍为 HTTP 200 + ILEGEL_SIGN。说明仅改变 `x-umt/form umt` 不能修复 70102 内部的签名输入状态，x-sign 仍未使用该 token。
- 最新受控结果：未发短信（prelogin 未通过）。当前服务仍在 9092，初始化模式的 WUA 已恢复，但签名层未闭环。后续必须让 70102 自身消费同一 token（或直接恢复 native UMID 内部状态），而不是在外层替换输出头。
- 按“70102 前后补 token”继续实现：入口 SVC 在初始化期间截获 22302（`vm.addLocalObject` 返回对象），其他命令手工 trampoline；初始化结束后恢复原入口并空跑刷新 TB。70102 外层再次挂/卸 hook 的尝试仍不稳定（非目标 trampoline 首次执行会 UC_ERR_WRITE_UNMAPPED），因此当前取稳定方案：初始化返回 token，70102 本身仍走原入口。

## 2026-12-04 深夜：全链追踪 + native token 读取链还原

### 新增全链追踪（脱敏）
- `login/LoginChainTrace.java`：一次登录请求一个 traceId，按线程串起 `entry → wua → native-prepare → native-70102 → sign → identity → serialize → http → result`；只存长度、哈希、分类和状态，不存手机号/验证码/Cookie/签名原文。
- 埋点在 `LoginService.prelogin/sendCode/confirm/call` 与 `UnidbgMtopSigner.prepare/sign`；`GET /api/login/trace?limit=10` 读取，`/diagnostics` 给出端点提示。新增 `LoginChainTraceTest` 覆盖顺序与脱敏。
- 追踪显示：native 70102 约 1.6s，签名 x-sign=102 / sgext=452 / mini-wua=101 / x-gst=24 / x-umt=32，`umtSource=profile-fallback`，form 与 header 的 sign/t/utdid/deviceId/pv/umt 一致性全部为 true。

### 当前断点的受控复核（不发短信）
- 隔离进程 9093，参数：`--login.transport=http --login.sign-backend=unidbg --login.wua-source=live --mtop.protocol=app --mtop.app-key=21646297 --device.profile=config/simulated-device.json --login.umid-native-init=false`，JVM 开 `-Dunidbg.enabled=true -Dsg.thread.dispatcher=true`。
- `/api/login/prelogin` 对授权号码只做预检：**HTTP 200 `FAIL_SYS_ILEGEL_SIGN`**，category=SIGNATURE_REJECTED，challengeAvailable=false，未发短信、未重试。再次确认「请求形态已一致，但网关仍不认可当前 native 签名态」；419 与 ILEGEL 两个历史结论依赖不同画像/进程快照，不能混用。

### IDA MCP（260901 SO）新证据：token 三来源
- `sub_10B554()`：通过 `sub_13FF24()` 得到配置对象，调用其 `+8` 虚方法 `(1, 9, 2, 111, &v7)` 取字符串；用 `sub_14E19C(len+1)` 构造 0x68 字节对象并写入，取不到返回 0。
- `sub_107594()`（`sub_10B554` 唯一调用者）三条来源：① 输入派生 `sub_108AAC(*a1)` 且长度 >31；② 失败后 `sub_10B554`；③ 再失败则用 24 字节常量 `unk_2FD5D1`。**第③条正是观测到的 24 位 UTDID 回退**。`sub_14E704` 只是把字符串复制为 `{ptr,len,cap}`，无密钥派生。
- `sub_107824()` 把 `sub_107594` 注册为 `(2, 23, 8, 0, fn)` 通用回调，说明它是跨组件 token provider，不是 70102 私有逻辑。
- 结论：patch `sub_10B554` 只能让输出 x-umt 变成注入值，无法恢复 SG 初始化期形成的 AVMP/密钥态；与「相同 data/t 下 x-sign 前缀相同但不相等」的实测一致。继续静态 patch getter 收益低。

### x-sgext MAC 补齐（部分完成）
- `TaobaoJni.configureDevice` 现在为 `NetworkInterface.getHardwareAddress` 提供确定性非零 MAC（`-Dsg.mac` 可显式指定；否则由当前 UTDID 的 SHA-256 前 6 字节派生并置本地管理位）；IOResolver 同步映射 `/sys/class/net/<iface>/address`。
- `NetLinkSocket` 的同包覆盖已确认编译进 `target/classes`，并在 `RTM_NEWLINK` 响应中补 `IFLA_ADDRESS`（此前只有 `IFLA_IFNAME`，native 拿不到 MAC）。`OneMain.play` 按 smali 改为失败返回 null。
- 新增 `-Dsg.dump.sgext=true`：把当次 70102 的 x-sgext 写入 `target/unidbg-sgext-current.bin`，可用 `tools/decode_sgext.py` 解字段表。
- 实测：sgext 长度 420→452，解码仍为 **19 字段、无 id=00 MAC 记录**；`sg.trace.io` 未见 net/address 路径，`sg.jni.missing` 未见网络/MAC 回调。说明 MAC 由 native 内部采集，Java/netlink 补齐未能让字段收敛。此路未验收成功，不宣称修复。

### 其他一致性修正
- `application.properties` 的 `unidbg.so-name` 与 `SgPaths` 注释统一为 `6.8.260901`，与当前资源和 `TaobaoConstants.SG_SDK_VERSION` 一致。
- 直接用服务端响应 `ck` 作为 32 位 token，并同时覆盖 form/x-umt 后，prelogin 仍是 ILEGEL。由此确认：70102 的 native 内部 token 与 22302 输出不是同一可替换状态；只桥接 22302 无法改变 x-sign。必须定位 70102 token 的 native 全局/私有存储并前置写入，或还原 UMID 回调路径。
- 对 22302 做 native 指令轨迹并提取 BL 调用目标，定位到真实 token 读取链：`70102 -> sub_107594 -> sub_10B554`；`sub_10B554` 从 native 存储取字符串，调用方把返回值当 `{data@0, len@8, capacity@12, methods@16..}` 的 0x68 字节对象。`sub_14E19C` 反编译给出了完整对象布局。
- 已用 SVC 替换 `sub_10B554`：Java 侧预分配 guest 对象/字符串，填入 token、length、capacity 及原对象的 11 个方法地址；`sub_14E34C` 对 Java 假对象 no-op free。轨迹确认 70102 内 `107594`/`10b554` 各命中 2 次，且 70102 返回的 `x-umt` 已变为注入的 32 位值（本次为 `ck`/`sIAB`/`nQkB` 之一），说明 token 已真正进入 70102 计算路径，而不再只是改输出头。
- 受控 prelogin（无短信）分别测试：服务端 `ck`、真实画像配对 token `sIAB...`、旧真机画像 `nQkB...`。三者均 HTTP 200 + ILEGEL。故 UMID 字符串已进入签名域，但网关仍拒绝；剩余缺陷在 70102 其它 native 输入/AVMP 状态或请求字段，不再是 token 获取。
- 最新边界：`sub_10B554` hook 后本地 70102 可执行并返回注入的 32 位 `x-umt`，WUA 正常；但服务端仍不接受。未发短信。
- 全链字段审计（对本项目登录 builder 与 APK 反编译逐项对照）确认并修正：
  - prelogin API 错误：原为 `mtop.alibaba.havana.login.prelogininfo`；App `RecommendLoginPresenter.fireAppLaunchRequest` 固定 `mtop.com.taobao.mloginService.prelogininfo`，无重映射。
  - 缺 `loginInfo.mobileNetworkOn`（`NetworkUtil.checkEnv`：SIM 就绪 + 非飞行 + 移动网络开启）。当前环境填 `true`。
  - 缺 `loginInfo.ext.huaweiLogin`（`LoginStatus.huaweiLogin`），填 `false`。
  - 画像 app 版本与真机请求不一致；prelogin 样本为 `android_10.69.10`，已恢复。
  - `scanfaceWua` 不是第二次 20102 WUA，而是 `RPSDK.getDeviceInfo()`（FaceService -> RPSDK native），目前仍用 SG WUA，属于未实现项。
  - 指纹 header 是否 URL 编码未证实；已改为原值，避免 `+` 被改为 `%2B` 造成与 form 不一致。
- 字段级差分后，我们的 prelogin 顶层/loginInfo/ext/riskControlInfo 字段集已与真机样本一致（仅多出源码要求但旧样本未含的 `mobileNetworkOn`、`huaweiLogin`）。仍为 ILEGEL，说明字段缺失不是唯一原因。
- 已实现 RPSDK `getDeviceInfo` 的服务端等价逻辑：`ClientInfo` JSON + SG `getSecurityBodyDataEx(null,null,"",null,4,0)` 的 `wua` + `getSecurityBodyDataEx(null,null,null,null,8,4)` 的 `miniWua`，写入 `extRiskData.scanfaceWua`。服务端确认生成 739 字节 JSON，含完整 deviceInfo/wua/miniWua。
- 补齐该字段后 prelogin 仍是 ILEGEL。至此 Java 层字段/API/scanfaceWua 均已按反编译实现，剩余差异集中在 native 签名运行态（token 密钥态/AVMP），不再是请求参数缺失。
- `OneMain.play` 改走真实 Java 包装会阻塞在同线程 native 调用，当前仍保留空串实现；后续如需 UMID 事件回传要解决该重入。已记录 native 事件：`0x30afb` 注册 CallbackHelper，`0x3aa7167` 带 integer 因子，`0x20a5a9c` 无参；`playNative` 走 `sub_1B5E0C` 事件分派。
- 做了决定性重放：读取 `target/native-form.json` 的原始 data/t/api/sid/uid/utdid/deviceId/requestId，注入 `sIAB` 后调用本地 70102，与真机 x-sign 比较。两次（lat/lng 空、模拟坐标）均不相等；前缀同为 `azYBCM007xAA`。说明算法外壳一致，但 native 签名密钥态不同；仅替换 token 字符串仍不能重建该密钥。
- 进一步确认真实 RPSDK `scanfaceWua` 是 `ClientInfo JSON + SG 20102(wua style4) + SG 20102(miniWua style8)` 的 JSON，已实现并生成 739 字节；仍不改变 ILEGEL。
- 结论：Java 可补参数/JSON/event 分发已完成到当前可确认边界；真正剩余是 native token 对应的 AVMP/密钥运行态。
- 新验证：`-Dsg.rootfs=true` 映射真机 `SG_INNER_DATA_AVMP`/`SG_USER_DATA` 后，x-sign 仍为 102、健康但 ILEGEL；rootfs 不足以恢复密钥态。
- 外部 SG 组件资料指出 x-sign 属 AVMP `70202`，70102 主要产 x-sgext。尝试 `70201("mwua","sgcipher")` 当前返回空 map，70201/70202 的参数包装需要继续逆向，尚不能替代 70102。
- 目前最有价值的本地回归是 `native-form.json` 重放：相同 data/t/身份/token 下 x-sign 前缀相同但不相等，证明问题确定在 native 密钥态而不是请求字段。
- 本轮未发送短信、未使用 bridge/RPC。构建后的运行态须显式使用 `config/simulated-device.json`；当前 IntelliJ 9090 的旧启动参数需用户在 IDE 里更新后重启，诊断路径应为集中模拟画像且 `sessionPresent=false`。

## 2026-12-04 收尾：AVMP VM 运行态实证与边界

### IDA MCP 静态证据（260901 SO）
- AVMP 字节码加载器是 `sub_15FED4`（入口 0x15FED4，返回点 0x160124 属同一函数）；两个调用者是 `sub_15FD60`（BL 0x15fe5c）与 `sub_160194`（BL 0x160230）。该函数通过 `sub_15CF54` 取 4~5 个配置字段，经 `sub_1609E0` 读 bytecode，按首字节分派 `sub_1A9878`/`sub_1A98A4`，再经 `sub_1A9970` 注册 VM，最后 `sub_1AC6FC` 创建执行对象。
- 解释器装配为 `sub_1B053C`，opcode 分发为 `sub_1B0C50`（`BR X1` 跳表），内建函数注册集中在 `sub_1A7E88`；SO 内可见字符串 `avmp2uvm`。这些地址与 70102 期间的动态命中一致。
- 立即数 `70102` 只出现在 `0x115be7`（`sub_1155CC`），命令分发经过混淆/间接跳转，单靠静态反编译无法可靠映射 70201/70202 handler；改以动态探针验证。

### 动态实证
- `SgAvmpTraceTest` 在 70102 期间 hook loader 调用点和 VM 入口，实际命中：`0x1b0c50`（dispatch）、`0x1a98a4`、`0x1a9878`（VM 注册）、`0x15fe5c`（loader）、`0x1ac6fc`（VM 创建）、`0x1a9970`（注册）、`0x1b053c`（解释器装配）。因此 70102 确实进入 AVMP/UVM，不是普通 native 字符串拼接。
- A/B 探针证明 `SG_INNER_DATA_AVMP` 参与签名：挂 rootfs 副本后 x-sign/x-sgext/x-mini-wua 哈希改变，x-umt 不变。
- `target/native-form.json` 回放：本地与真机 x-sign 长度同为 102、前缀同为 `azYBCM007xAA`，但 `firstDiff=12`。算法外壳一致，差异从固定头部之后开始，指向 native 密钥/设备状态而非 Java 请求字段。
- 状态目录只找到一份 `SG_INNER_DATA_AVMP`，mtime 为 18:26，疑似已被早期探针写过；未找到 pristine 备份，真机当前 `adb devices` 为空。

### 70201/70202 参数契约
- `target/sgrepo/evidence/avmp_evidence_summary.md` 与 `tools/sg_avmp_gadget.c` 给出真机已验证契约：`doCommand(70201, ["mwua","sgcipher"])` 返回 VM ID；`doCommand(70202, [vmId,"sign",byte[].class,[0,data,len,"",null,null]])` 返回约 336 字节 token。
- 在 unidbg 中按同一契约实测：70201 抛出 `SecException` 并返回 null；备用 sgmain 路径 12501 同样抛出 `SecException`，因此拿不到 numeric vmId，70202/12504 无法继续。异常对象在调用返回后被 VM 清除，未取得具体错误码。
- 结论：当前 SO 初始化只覆盖了 70102 内部所需组件，没有建立可直接 create/invoke 的 AVMP 实例环境；不能用真机 gadget 返回值回填本地签名，也不能 patch 输出伪造一致。

### 明确边界与下一步
- 当前不能还原真机 AVMP 密钥运行态。要继续，必须重新从真机 dump 原始 `app_SGLib`（尤其 `SG_INNER_DATA_AVMP`、`.ab394a9964/`、`.c49493b420`、`SG_USER_DATA`）并补齐 sgmiddletier/AVMP 组件初始化，再用 `SgAvmpStateTest` 回放，以 `firstDiff` 从 12 向后推进至完整匹配为验收。
- 未发短信、未重试、未使用 bridge/RPC；未把不可验证的 token 写进生产路径。
- 回归：`mvn "-Dtest=*Test,!Sg*Test" test` 为 63 项 / 0 失败 / 0 错误 / 0 跳过，退出码 0；`Sg*` native 探针单独运行，不计入该回归。

## 2026-12-05：从原版 APK 插件 dex 补齐 unified sign 契约

### 原版 APK / 插件 dex 证据
- `src/main/resources/native/com.taobao.taobao.apk` 中宿主 dex 只有接口定义；`libsgmain.so`（当前 `SgPaths.mainZipPath()` 指向的资源）实际是一个插件 APK，内含 `classes.dex`。已解压到 `target/sg-main-plugin/`，反编译到 `target/sg-main-plugin-jadx/`。
- `SecurityGuardMiddleTierPlugin.onPluginLoaded` 经 `C0050.m154` 注册组件代理：`IUnifiedSecurityComponent -> C0062.m205`，`IMiddleTierGenericComponent -> C0060.m194`，`IFCComponent -> FCComponent.getProxyInstance`。因此 unified sign 的实现在 main 插件 dex，不在宿主 `classes*.dex`。
- `C0062.C0063.invoke` 明确把 `IUnifiedSecurityComponent.init` 和 `getSecurityFactors` 分别转到 `m208/m207`。
- `C0062.m208`：统一签名初始化等价于 `doCommand(70101, [authCode, flag])`。
- `C0062.m207`：签名前 `doCommand(70103, [bizId])`，随后在同一把锁内执行 12 参 `doCommand(70102, [appkey, data, useWua, env, api, extendParas, authCode, signKey, miniWua, requestId, bizId, flag])`，返回 native 的 `HashMap<String,String>`。
- `extendParas` 不是裸字符串：`InnerProtocolParamBuilderImpl` 构造 `hashMap3 = {pageId: x-page-url, pageName: x-page-name}`，`tb/n9f.r` 把它作为 `extendParas` 传入，`C0062.m202` 再对每个 key/value 做 `URLEncoder.encode("UTF-8")` 并用 `&` 拼接。
- `tb/n9f.r` 不传 `signKey`、`miniWua`、`bizId`、`flag`；这些参数在真机常规 MTOP 路径中分别为 null/null/0/0。`authCode` 来自 `MtopConfig.authCode`，`requestId` 来自当前 Mtop 请求的 `requestId`（对应 `x-c-traceid`）。

### 代码修正
- `SignContext` 新增 `pageId/pageName` 及 `withPageId/withPageName/buildExtendParas()`；默认 `pageId=""`、`pageName=com.taobao.tao.welcome.Welcome`，保持旧调用行为不变。
- `SecurityGuardEngine.sign` 的 70102 第 5 参由硬编码字符串改为 `ctx.buildExtendParas()`。
- `SgAvmpStateTest` 的真机回放用 `x-page-url/x-page-name` 设置 `pageId/pageName`。
- `SignContextTest` 新增原版 APK 契约测试，固化 URL 编码结果。

### 复测结果
- `mvn "-Dtest=SignContextTest" test` 通过。
- `mvn "-Dtest=SgAvmpStateTest" test` 通过；回放日志显示：
  - `extendParas=pageId=http%3A%2F%2Fm.taobao.com%2Findex.htm&pageName=com.taobao.tao.welcome.Welcome`
  - 修正前 `gotSha=acf625bc7582ed52`，修正后 `gotSha=657a50b808cf7248`，期望 `expectSha=9bf960f45b40927c`
  - `firstDiff=12` 未推进，`x-sign` 长度仍为 102。
- 结论：extendParas 是此前未补齐的真实差异，修正后 native 输出确实变化，但仍未触及 102 字节 x-sign 的第 12 字节之后的核心差异。原版 APK 侧的 Java unified sign 参数契约现在已基本对齐；剩余问题不在 `70102` 的 Java 参数拼装，而在 native AVMP/密钥运行态（或其它未恢复的 native 组件初始化状态）。继续 patch Java 字段或输出头不能解决，不能伪造 token/签名。

## 2026-12-05 续：x-sgext 被隔离为四头中唯一未匹配项

### 关键外部交叉证据
- 外部逆向资料对 10.65.0 的还原给出：`x-sign = 固定前缀 + base64(白盒变换(MD5(INPUT || '&' || x-mini-wua || '&&' || x-sgext)))`。因此 `x-sgext` 不是旁支设备指纹，而是主签名摘要输入；单改输出头会破坏与 `x-sign` 的一致性。
- 同一资料指出 x-sgext 是 `SG native 采集 -> _N_ 字段表 -> 2 字节 XOR -> base64`；本项目的 `tools/decode_sgext.py` 在其样本上可解出真机 20 字段（含 `id=00/08/03/05`），unidbg 19 字段且缺 `id=00`。当前 400 字符本地样本字段数仍为 19。

### 受控 A/B（不发短信、不发包）
- 在 `SignContext` 增加仅探针使用的 `miniWua` 槽位，并把真机 `x-mini-wua` 放入 70102 第 8 参；生产默认仍为 null，与 `C0062.m207` 一致。
- 回放结果（同时注入真机 umt、miniWua、pageId/pageName）：
  - `x-mini-wua`：gotLen=261 / gotSha=7cc5b021fb670382，expectLen=261 / expectSha=7cc5b021fb670382，**逐字节一致**；
  - `x-umt`：gotLen=32 / gotSha=a0895646a0351e44，expectLen=32 / expectSha=a0895646a0351e44，**逐字节一致**；
  - `x-sgext`：gotLen=400 / gotSha=0867f15dad626a0d，expectLen=964 / expectSha=ab768b47bdd15ae3，**仍不一致**；
  - `x-sign`：长度同为 102，但 `firstDiff=12`。
- 结论：四头对照中 `x-mini-wua` 和 `x-umt` 已经收敛，剩余差异被隔离到 `x-sgext`（以及由它参与摘要导致的 `x-sign`）。
- `miniWua` 注入证明 native 确实消费第 8 参并把它作为输出/摘要材料；但这只是探针，不能把历史真机快照写进生产路径。

### 已排除的 sgext 注入路径
- `-Dsg.trace.syscall=true` 全程追踪 70102：只有 SG 状态文件与分页 KV 读写，没有 `socket/ioctl/netlink` 或 `/sys/class/net` 读取；MAC/网络字段来自 native 内部缓存，不是 Java/netlink 补环境能直接补齐。
- 用 `13204` 查询/切换 `utinterfacemonitorswitch` 与 `outsidesgext`（`-Dsg.config.interface-monitor=true`）后，x-sgext 仍为 400 字符，字段数不增。
- 通过 dynamic data store（`10502/5/LString`）分别以 key `outsidesgext`、`ut-uf-factors` 写入真机 x-sgext，命令返回 1，但 70102 输出 x-sgext 仍为 400 字符。因此这些键不是 sgext 的直接注入点。
- 代码新增 `SecurityGuardEngine.putDynamicString()` 仅用于上述受控探针；配置开关和注入均默认关闭，不影响生产行为。

### 当前边界
- `x-sgext` 的 19→20 字段缺口（尤其 `id=00`）仍未修复，不能从现有 Java 桥、数据仓或配置开关直接注入。
- 由于 x-sgext 参与 x-sign 摘要，不能只在 HTTP 层替换 x-sgext；必须让 native 70102 自己生成一致 blob。
- 仍不发送短信、不伪造 token/签名；下一步只能继续从 native 内部 sgext 字段表/缓存写入路径定位 `id=00` 来源。

### 2026-12-05 native 侧穷举结果（更新边界）
- 精确缺口：真机 count=0x14(20 字段) 独有 `typ=10 id=00`(11B 网络/MAC) 与 `typ=12 id=07`(139B
  指纹 TLV) 两条；本地 count=0x13(19) 完全没有这两条，公共的 id=08/03/05 两边都在。
- 反汇编证实：sgext 由 UVM/AVMP 字节码构造，写热点 `rel=0x17d424/0x186768/0x1849ac` 是
  opcode handler（`x21`=VM PC、`x25`=寄存器文件、`x23`=跳转表），写地址 `0x40c6e260~390`
  是 VM 寄存器文件而非输出 buffer；字段记录以 XOR 编码写入，明文 `1e6e` 不可直接搜。
- 全参数穷举：新增 `SignContext.withAuthCode()` 还原 70102 第 6 参（原版 C0062.m207 str4），
  六个 authCode 候选均只改变 x-sign 摘要，sgext 恒 19 字段。加上 extendParas/miniWua、
  13204 开关、10502 dynamic store、JNI 环境补齐，70102 所有可调输入侧均已排除。
- JNI 全程无 MISS，DeviceInfoCapturer 只读 cmd=122/123；rootfs 里 `.ab394a9964`/`.sf/.uf_wk`/
  `.c49493b420`/SG_INNER_DATA_AVMP/SG_USER_DATA 均存在且被读取，字段缺口不是状态文件缺失。
- 边界：字段数由 native UVM 依据真机运行态因子在字节码层决定，现有 dump 因子不足以产出
  id=00/id=07。继续闭合需要已验证网络字段的真机 `app_SGLib` 完整运行态，或用 IDA MCP
  恢复 UVM 脚本层 id=00 条件后从合法输入满足。禁止 HTTP 替换/patch 输出/伪造签名。
- 本轮新增只读探针：`SgSgextFieldTraceTest`/`SgSgextBufferProbeTest`/`SgSgextByteTraceTest`/
  `SgSgextMagicProbe`/`SgSgextMemScanTest`/`SgAuthCodeMatrixTest`；回归全绿，生产默认
  authCode=null 不变。全程未发短信、未重试。

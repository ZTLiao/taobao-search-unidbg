# unidbg 为什么不像真机：项目证据与摸索方法

> 记录日期：2026-12-04　|　状态：方法论（结论仍有效）
> 一句话结论：只按证据逐项补 JNI/环境；签名健康不等于服务端放行，改可见字段不等于获得真机状态；x-sgext 已证实来自 SG native 内部缓存，补 Java DeviceInfo 无效。

本文按本项目逆向和真实网关实验整理，区分 **补齐模拟环境**、**复刻特定 JNI/native 行为**、**服务端接受请求**三个不同目标。

## 结论先行

**可以修改 unidbg，而且项目已经靠修改 JNI/设备环境修复过真实问题。** 但 unidbg 不是完整 Android 设备：它在宿主 JVM 中模拟 ARM 指令、Android/Linux 与 Dalvik/JNI 的一部分。把 `Build.MODEL`、UA 或几个设备 ID 改成真机值，只会修改可见字段，不会自动得到真机的 OS 状态、App 进程状态、native 运行时状态、设备密钥/硬件能力、完整网络栈和服务端信誉。

本项目当前证据显示：

- unidbg 能加载目标 SecurityGuard SO，执行初始化和 70102 签名；
- 通过 JNI 动态代理及 smali 对照，发现并修复 UTDID、包名、版本等 JNI 回调缺失；
- 修复后签名健康检测通过，真实网关错误从 `FAIL_SYS_ILEGEL_SIGN` 转为 `FAIL_SYS_USER_VALIDATE`；
- 因此签名格式/关键设备输入曾有真实缺陷，补环境可以解决这类具体缺陷；但 USER_VALIDATE 是后续服务端安全策略结果，不能由“签名健康”推导为请求已被完整接受；
- 真机 App 自身也曾遇到验证/风险控制，说明换成真实设备不保证每个账号、网络、时间点都成功。

这里说的“模拟真机”更准确应是：**对指定版本、指定调用路径和指定样本，逐项复现所依赖的运行时行为**。没有一个可通过几项配置开关获得、适用于所有 API 的“真机模式”。

## 为什么 unidbg 与真机有差异

| 差异层 | unidbg 能做什么 | 仍可能不同的部分 | 本项目证据/影响 |
|---|---|---|---|
| CPU / ABI | 执行 ARM/ARM64 指令、加载 ELF、提供部分 syscall | CPU 特性、内存布局、原子指令/时序、线程调度与目标库假设 | 项目曾需选 Unicorn 后端；AKI/libuv 初始化在 unidbg 中遇到原子指令/野指针问题 |
| Android 系统与 Binder | 由 `AndroidResolver`、DVM 对象和自定义 JNI 补一部分 | Android framework 服务、权限、PackageManager、Settings、Keystore、网络状态、传感器等系统上下文不等价于真实系统 | SG 采集 `Build`、包信息和设备信息的 JNI 若未实现，常落空值或异常 |
| JNI / Java 对象 | `AbstractJni` 按签名实现目标回调；可观察、逐条补全 | 重载、静态/实例方法、对象身份、返回类型、异常和回调顺序不匹配 | 70102 的 `DeviceInfoCapturer` 多个回调原先统一返回空，签名退化；动态捕获 199 次 JNI 调用后才定位 |
| 应用状态 | 可按需构造 `Context`、Map、偏好数据和文件 | 真 App 的生命周期、组件初始化顺序、XState、登录态、UMID/SG 插件状态及跨进程状态 | 返回真机 UMT 字符串不等于让 native UMID 组件完成初始化；静态文件/rootfs 注入也未自动恢复全部运行时状态 |
| 文件与数据 | `IOResolver` 映射 APK、SO、插件、资源和 rootfs 文件 | 路径、权限、SELinux、锁文件、加密状态、文件版本和真实写入时序 | 文件映射可解决“读不到文件”类问题，但项目实验证明部分 UMID 状态不是靠拷贝几份文件即可重建 |
| 网络 | unidbg syscall 可转发宿主 TCP；本项目还验证了淘宝 BoringSSL TLS 直连 | App 网络库初始化、异步任务、连接池、代理/DNS策略、服务端会话上下文仍需单独实现/验证 | 原生 TLS 和 socket 通道成功建立，但后端结果仍由业务请求和服务端策略决定；曾有 tnet/AKI 初始化障碍 |
| 设备身份/风控 | 可让一组 JNI 返回值、UA、请求字段内部一致 | 服务端看到的请求行为、账号历史、设备信誉、会话、动态安全状态不能仅靠静态字段复制 | 真机固定的 UTDID/设备字段不能单独保证通过 USER_VALIDATE；本项目记录过账号/验证墙结果 |
| 版本与协议 | 可针对固定 APK/SO/API 构造调用 | App、SG 插件、MTOP、服务端协议升级后，入口和字段可变化 | 项目结论明确绑定淘宝 10.69.x 与当时的 SO；不能外推到所有版本 |

### 一个关键例子：同样叫“UMID 缺失”，不能只改响应头

早期诊断看到 `x-umt` 全零，于是在 `UnidbgMtopSigner` 外层用配置值覆盖。这个只能改**输出字段**，不能修复 native 签名计算时使用的输入/内部状态，因此不保证 `x-sign` 与设备状态一致。

后来通过 JNI 动态代理记录 70102 执行期间的回调，并把命令号逐一对照插件 dex，发现 `DeviceInfoCapturer.doCommandForString(135)`（UTDID）、122（包名）、123（版本）等被模拟器返回空。`SecurityGuardEngine.sign()` 在 70102 前同步当前 `SignContext`，`TaobaoJni` 再对这些调用返回同源值后，x-sign 周期垃圾问题消失、SignHealth 通过，真实网关结果进入 USER_VALIDATE 层。

因此应修**缺失的状态来源和调用语义**，而不是伪造一个表面输出。即使这一步正确，也只证明这一层的特定失败已消失。

## 修改 unidbg 环境，哪些方向值得做

可以按证据逐项补，不要一次性随机伪装：

1. **JNI 契约**：记录完整方法签名、参数、调用次数、线程、返回对象类型及异常；按目标版本实现确切语义。项目的动态 `Jni` 代理探针比只开 `vm.setVerbose(true)` 更容易聚合分析。
2. **同源设备画像**：同一次请求中，`SignContext`、JNI 回调、`x-utdid/x-devid/umt/ttid`、签名输入必须来自同一份 profile。使用可公开测试的本机 profile 做一致性，不混合不同版本/设备快照。
3. **Android API 与应用状态**：只实现目标调用链实际访问的 `Build`、`PackageManager`、`Settings.Secure`、`SystemClock`、`SharedPreferences`、网络状态、Context/文件 API；记录未实现回调，不要静默用空串吞掉。
4. **文件系统**：用 IOResolver 映射确实被读取的文件；用 trace 证明文件被打开、读到且内容/权限合理。不能因为拷贝了真机目录就宣称恢复了硬件密钥或 native 内存状态。
5. **native 初始化**：依据 Java/smali 调用顺序、JNI trace 和 native 调用结果补初始化命令；验证“调用返回成功”与“状态已就绪”是两件事，例如 `initUMID` 返回 1 不必然代表拿到非空 token。
6. **CPU、线程、网络**：仅在 trace 指向这些层时，再测 Unicorn/Dynarmic、原子指令、线程 dispatcher、socket、TLS、HTTP/2 与回调调度。项目已证明 socket/TLS 可打通，也证明它们不是所有业务拒绝的充分解释。
7. **版本固定与回归**：固定 APK 哈希、ABI、SO、插件版本、Android API level 与请求样本；升级任一组件后重新做差分，不能将旧版本 JNI 语义直接套用。

不应把真实用户 Cookie、长期有效设备 token 或其他人的设备数据硬编码进仓库；需要真机对照时只对本人授权设备做最小化、脱敏观察，并保护 `target/` 下的本地证据。

## 推荐摸索流程：先定位层，再决定是否补

### 1. 先建立真机 ground truth

对**本人授权设备**、固定 App 版本和一个固定输入，记录：

- 调用入口与完整 Java/Smali 调用链；
- Java 方法的完整签名、重载和同步/异步边界；
- JNI 方法名、参数类型/值的脱敏摘要、返回类型/状态；
- 请求构造前后的关键字段是否存在、长度、是否为空；
- 业务调用结果和分类（本地异常、签名错误、协议错误、验证要求、业务拒绝、成功商品）；
- 时间戳、App/SO 版本及设备环境版本。

不需要先 dump 全部敏感凭据。用字段存在性、长度、类型、哈希或内存中的短时受控对照，避免把 Cookie/验证码/签名密钥写入日志。

### 2. 在 unidbg 对同一调用做可比 trace

按同一调用点输出 JNI 签名计数与返回类型；出现空值、默认值或 `UnsupportedOperationException` 时，先定位它是否在目标调用的因果路径上。可以使用项目已有：

- `src/main/java/com/taobao/search/jni/TaobaoJni.java`
- `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java`
- `src/test/java/com/taobao/search/probe/JniCallbackTrace.java`
- `src/test/java/com/taobao/search/probe/SignEngineRegression.java`
- `src/test/java/com/taobao/search/probe/DeviceSpoofRegression.java`

其中部分临时研究脚本/探针可能已经清理；以当前文件是否存在为准。

### 3. 每次只改一个因果变量

例：发现 JNI 135 在真机返回 UTDID、unidbg 返回空，则只实现 135，保持其他配置不变；然后比较 native 签名的**结构/健康分类**和下游结果。不要同时换 UA、Build、cookie、TLS 和 API 参数，否则即使结果变化也不知道原因。

### 4. 分层读结果，不跨层下结论

| 观察 | 可得结论 | 不能推出 |
|---|---|---|
| JNI 方法被调用并返回 | 该模拟回调路径可执行 | 返回值语义与真机相同 |
| 签名非空、格式正确、健康探针通过 | 签名输出满足本地格式/启发式检查 | 服务端一定认可签名或设备 |
| 网关不再报 ILEGAL_SIGN，转为 USER_VALIDATE | 本次请求越过了签名/解析关口；2026-12-04 rpc/unidbg 两条路径均已到此 | “签名全真”“设备已仿真成功”或账号验证已完成 |
| sgext 长度/熵接近真机 | 设备指纹采集更完整（当前 unidbg 420B、真机 944–1036B） | 签名自动通过或服务端放行；它只是指纹保真度的一个维度 |
| 网关返回 SUCCESS | 业务 API 报成功 | 有商品、商品相关、分页有效 |
| 非空商品 ID/标题/图片并人工核验 | 此样本取得了可用商品结果 | 全站覆盖、长期稳定、任意图准确 |

### 5. 失败时建立最小差分矩阵

同一图片、相同 API/version/data 结构，比较：

1. 真机 App 自己发出的业务调用；
2. unidbg 仅负责 native 签名、其余走相同请求客户端；
3. unidbg 本地签名自检，不发真实网关；
4. 不同网关返回类别和服务端响应头（脱敏）。

如果真机与 unidbg 的 JNI 输入/输出已经一致但网关结果仍不同，继续盲补 `Build` 字段没有依据；要进一步检查请求构造、传输链、App 状态/会话或服务端策略。若返回验证/风控，应尊重正常 UI 验证，不尝试绕过挑战或通过高频重试“养”出放行。

## 按当前项目的下一步建议

1. **先看代码状态而不是重开旧方向**：`TaobaoJni` 已补过 135/122/123 和设备字段；`SignHealth` 能挡住周期垃圾；`ImageBusinessClient` 能把 App 图片业务链接到 Java。
2. **区分目标**：若目的是“验证 unidbg 是否能模拟指定 JNI/签名路径”，继续做真机—unidbg 差分测试；若目的是“取得淘宝商品”，优先走 App 正常 UI/完整 App 网络链，由业务结果验收。两者不是同一个完成标准。
3. **图搜输入必须复用真实构造逻辑**：项目记录指出普通 Bitmap、URL 图片和结果页多目标裁剪是不同分支；不要把 appId、`strimg/searchimg`、`params`、`imageInfos` 混合猜测。
4. **只有出现具体层级差异才改 unidbg**：例如 JNI 回调错值、系统属性不一致、某文件确定缺失、线程/网络调用未执行。修复后跑现有签名/JNI 回归，再验证真实业务输出。
5. **把 `USER_VALIDATE/RGV587` 当成验证/风险控制结果**：2026-12-04 修正请求形态后 rpc/unidbg 均进入 419，说明签名层已过；不能通过继续换设备字段、手工改返回值或制造 token 来当成功。需要用户本人在淘宝 App 正常完成要求的登录/验证，或使用获授权的官方接口。
6. **x-sgext 不要从 Java DeviceInfo 补**：70102 期间 JNI 追踪只涉及 `getPackageName/getFilesDir/ClassLoader`，其余读写 SG native 缓存；补 `DeviceInfoCapturerFull`/PackageManager/Sensor 均无效。要提升指纹保真度需在 native 网络采集层（MAC/IP/DNS）发力，格式与证据见 [XSGEXT_ANALYSIS.md](XSGEXT_ANALYSIS.md)。

当前图片业务实测边界见 [IMAGE_BUSINESS_PROBE.md](IMAGE_BUSINESS_PROBE.md)，签名与 JNI 历史修复见 [HOOK_GUIDE.md](HOOK_GUIDE.md)，真机登录观察见 [LOGIN_OBSERVATION.md](LOGIN_OBSERVATION.md)。

# 将 App 登录流程迁移到服务端：执行状态与边界

> 记录日期：2026-12-04　|　状态：执行记录
> 当前结论（修正）：纯服务端短信发送尚未验收成功。`419 / USER_VALIDATE` 只能证明请求被拦截或要求验证，不能证明签名通过，更不能归因于出口 IP 限流。真机原生成功不等于纯服务端成功。最新排查与执行方式见 [LOGIN_419_PLAN.md](LOGIN_419_PLAN.md)。
>
> 以下按时间保留历史实验；其中“419=签名层通过”“快照可代替设备态”的推断已撤回，以最新方案和实际业务响应为准。

## 是否可行

**可以把已确认的登录业务逻辑重写到服务端，但不能把反编译后的整个 App 登录目录原样复制到 SpringBoot 就运行。**

原 App 的登录代码依赖 Android Context、Activity、Handler、资源、系统服务、SDK 初始化、MTOP 网络库和 SecurityGuard native 状态。反编译输出还可能丢失类型或控制流信息。服务端需要按方法依赖拆分：

| 部分 | 迁移办法 | 当前项目状态 |
| --- | --- | --- |
| 手机号/地区/验证码输入 | 服务端参数校验，验证码仍由号码持有人接收、提交 | 已实现 |
| Presenter/Task 编排 | 改写为服务方法及明确的状态转换，不搬 Android UI | 短信/密码/扫码/人脸/H5 token 续接均已实现 |
| 请求 DTO 与嵌套 JSON | 按反编译和授权真机观察重建 | `ClientLoginRequest` 已实现短信/密码/二维码/人脸/UCC 结构 |
| 设备静态描述 | 用单份 profile 提供型号、系统版本、locale 等，并核对字段来源 | 已有 profile 适配，本轮修复传递缺陷 |
| WUA、native 签名、设备令牌签名 | 当次由所选后端执行，不能拿旧快照冒充当前执行结果 | 有 unidbg/RPC 接口；能力与真实结果需分别验证 |
| HTTP、Cookie、sid/uid、持久化 | 使用服务端实现并保持签名输入与实际请求一致 | 已实现基础链路；当前为单实例单会话，不是多租户服务 |
| H5/UCC/额外验证 | 打开官方页，回跳 URL 交回服务端续接 token | 已实现 token 回跳续接；其他 IV 动作仍需按返回提示处理 |
| 密码登录 | 内置公钥 RSA 加密后走 `mloginService.login` | 已实现请求与成功会话注册 |
| 二维码登录 | `genQrCode` 生成、服务端存 token、单次 `qrcodelogin` 轮询 | 已实现 14030/14031/3000/H5 分支 |
| 人脸登录 | `preScanFaceLogin` 取 token/rpToken，官方 SDK 验证后 `mloginTokenLogin` | 已实现两次 mtop；活体仍依赖官方 SDK |
| 硬件密钥、App 内存状态、服务端设备信誉 | 不能由 Build/UA/profile 的几个字符串等价替代 | 未复现，不作可用性承诺 |

因此“参数都取真机值”需要拆成两个概念：静态字段可对照；动态安全状态必须现场执行、验证来源。**静态字段一样，不等于运行时环境一样。** 纯 unidbg 后端是否足够，仍要由真实调用差分与网关结果证明；RPC 使用真实设备并不等于已实现纯服务端脱机运行。

## 现有短信主链

```text
prelogininfo（失败不必然阻断发码）
  → smssend
  → 成功返回 smsSid，并绑定目标手机号
  → 用户输入收到的验证码
  → smslogin
  → 检查网关状态、业务码、actionType、会话字段
  → 注册 Cookie / sid / uid，持久化本地会话
  → token.get（附属请求，失败不回滚已注册会话）
```

另有 `autologin` 和 `logout.precheck → logout`。这只是已覆盖的短信分支，不包括完整 App 的密码、扫码、人脸、号码认证等所有登录方式。

代码入口：

- `src/main/java/com/taobao/search/controller/LoginController.java`
- `src/main/java/com/taobao/search/service/LoginService.java`
- `src/main/java/com/taobao/search/service/LoginSession.java`
- `src/main/java/com/taobao/search/login/ClientLoginRequest.java`
- `src/main/java/com/taobao/search/login/RealDeviceProfile.java`

具体反编译类及动态证据见 [LOGIN_CALL_CHAIN.md](LOGIN_CALL_CHAIN.md)。不能把现有 DTO 上的“1:1”注释理解成完整协议已在线验证：例如 `token.get` 当前仍使用 `{}`，自动登录的字段也尚缺本轮真机原文对照。

## 2026-12-03 本轮实际修改

1. 修复 profile 只有 `umt` 时，错误把空的 `umidToken` 写入 `riskControlInfo` 的问题。
2. profile 只有 `umidToken` 时，允许其作为传输 `umt` 的回退值；若两个字段都有值，保留各自字段语义，不擅自断言它们必然相等。
3. 把 profile 的 `locale` 传入请求，避免始终使用默认 `zh_CN`。
4. 签名后端返回非数字、非正数或溢出的 `t` 时本地拒绝请求，不再换成另一个时间戳发送。
5. 不再用 profile 中旧的 `xgst` 覆盖当次签名响应的 HTTP header；当次后端有 `x-gst` 才同时放入 form/header。
6. 修正 profile 和 WUA 注释，明确字段快照不代表 native 状态复现。

新增 9 项本地回归：profile 字段传递、仅 umidToken 的回退、当次 GST 与旧 GST 的边界、非法时间戳拒绝、有效签名时间戳复用、缺失 WUA 拒绝、mock 降级拒绝、USER_VALIDATE 不创建会话/不请求登录 token。

## 2026-12-03 四分支迁移

按反编译入口新增，不复制 Android UI：

| 分支 | 反编译依据 | 服务端实现 | 仍由官方完成 |
| --- | --- | --- | --- |
| 密码 | `UserLoginServiceImpl.buildPwdLoginRequest/addPwd`；`Rsa.encrypt`；`RSAKey.DEFAULT_RSA_KEY` | `POST /api/login/password`，本机 RSA/ECB/PKCS1Padding 分块加密后提交 `com.taobao.mtop.mloginService.login` | 密码正确性、风控判定 |
| 二维码 | `UIHavanaComponent.genQrCode/qrLogin`；`QrLoginTask2`；`QrCodeGenRequest/GenQrData` | `POST /api/login/qr/start`，服务端只存 token；`/qr/poll` 单次轮询；14xxx 与 3000/H5 分支同 App | 淘宝 App 扫码与手机确认 |
| 人脸 | `FaceLoginTask.fetchScanToken`；`buildTokenParam`；`getTokenLoginRpcRequest` | `/face/start` 取 token/scene/rpToken；`/face/confirm` 用 `mloginTokenLogin` 提交 | 活体采集、RP SDK、人脸比对 |
| H5/UCC | `WebViewActivity` 拦截 `com.ali.user.sdk.webview.result`；`UnifySsoLogin.tokenLogin`；`buildUnifySsoTokenLoginRequest` | `/h5/continue` 接收最终回跳 URL/query，按 `testAccountSso`/`unityTrustLogin` 调 `unifyssotokenlogin` | H5 页面渲染、人机/IV 验证 |

关键契约：

- `RpcRequest.setNewMtopApi()` 会把 `com.taobao.mtop.mloginService.login`、`mtop.taobao.mloginService.preScanFaceLogin`、`com.taobao...mloginTokenLogin` 分别映射为 `mtop.alibaba.havana.login.passwordlogin`、`...prescanfacelogin`、`...mlogintokenlogin`；服务端直接使用映射后的 URL，`loginInfo.ext.aFrom` 仍保留原类名。二维码/UCC 的 API 不经该映射。
- 密码请求 `loginInfo` 含 `loginId/password/pwdEncrypted=true`，`riskControlInfo` 为 `getScanFaceWSecurityData`（含 `extRiskData.scanfaceWua`）。密码不落盘。
- 二维码 token 由服务端保存，浏览器轮询不传 token；`pollMilliseconds` 夹在 2–5 秒；15 分钟过期；终态停止由前端执行。
- 二维码成功只认 `code=3000` 且存在 `returnValue`；`actionType=H5/UCC_H5` 或 `h5Url` 只返回继续动作，不建会话。
- 二维码 token 的 `riskControlInfo`、UCC token 登录的 `riskControlInfo` 均使用当次 WUA，不能留空。
- 人脸 token 类型实际是 `mloginToken`（`getTokenLoginRpcRequest` 固定值），`scene` 原样回传。
- H5/UCC 只认回跳中的 `token`；不伪造验证结果。`open_password_logincheck`、`passIVToken`、`consumeIVToken` 未拿到 token 时只回报动作。

新增接口：

```text
POST /api/login/password      {loginId,password}
POST /api/login/qr/start
POST /api/login/qr/poll
POST /api/login/qr/cancel
POST /api/login/face/start
POST /api/login/face/confirm  {token,scene}
POST /api/login/h5/continue   {url} 或 {actionType,token,scene}
```

本地假网关覆盖了密码请求形状与 RSA 密文长度、二维码三码/H5/过期、人脸两段、H5 token 续接和无 token 动作。**仍未发送真实密码、未扫码、未做人脸、未打开真实 H5**，因此只能声明“契约迁移完成”，不能声明四分支已在线成功。

本轮另做了一次在线形状探测：以 `--unidbg.enabled=true` 启动，`POST /api/login/qr/start` 已到达 `acs.m.taobao.com`，网关 HTTP 200 返回 `FAIL_SYS_ILEGEL_SIGN`，未下发二维码。`/api/login/password` 用测试账号、`/api/login/face/start` 也分别到达网关并返回同一签名错误，说明 RSA 加密、人脸请求构造和网关路径没有在本地抛错。这说明新端点、表单编码和网关路径已接通，但当前 unidbg 签名仍未被接受；H5 也还没越过这一层，不能把“接口可达”写成“登录可用”。

验证命令：

```powershell
mvn test
git diff --check
```

结果：全量 **36 tests / 0 failures / 0 errors**，其中登录测试 26 项。`git diff --check` 无空白错误，只有 LF/CRLF 提示。测试使用本地假网关和测试签名后端；没有用真实短信或淘宝网关完成登录。

## 当前阻塞与下一轮验收

本轮检查 `adb devices -l` 没有设备；`login.device-profile` 配置指向的 `target/real-device/profile.json` 不存在。当前 profile 加载器对不存在/无效文件会静默回退到配置字段，所以**服务启动或本地测试通过不代表已加载真机画像**。

下一轮按以下顺序继续，不应直接反复发码：

1. 连接本人授权设备，固定 APK、SO、SDK、ABI 与 App 版本；当前默认配置与历史观察存在 10.69.10/10.69.0 差异，先核实，不能混作同一基线。
2. 使用 [LOGIN_OBSERVATION.md](LOGIN_OBSERVATION.md) 的只读观察器，记录正常 App 登录时的调用顺序、字段存在性、异步回调和成功/验证分支，不保存验证码、Cookie 或密钥原值。
3. 建立每个字段的来源表：配置、系统 API、App 会话状态、native 当次产物、网关响应。对缺少证据的字段先标为未知，不用随机值补齐。
4. 若需要进一步移植 Android 依赖，以实际调用到的 JNI/系统 API 为单位补实现，并增加回归；不要求 unidbg 先模拟整个 Android。
5. 在用户指定本人号码并愿意接收验证码后，再做一次受控在线尝试。先核对发码响应与 smsSid 绑定；验证码确认后核对 smslogin 的实际状态和会话注册；额外验证应由用户正常完成。
6. 用获授权的后续业务请求验证远端会话；若目标仍是图搜，还需非空商品 ID/标题/图片验收，不能以本地 Cookie 存在或签名健康代替。

本轮已完成四分支的契约迁移与本地回归；真机原生栈已真实跑通扫码登录和图片搜索，但**纯 unidbg 无设备登录仍未完成**。

## 2026-12-03 追加：真机原生栈 transport

手工 HTTP 登录 form 仍被 `ILEGEL_SIGN` 拒绝；对比真机 `buildParams` 后确认不是字段或身份问题。改为在真机 App 进程内用其原生 Mtop 栈发送（bridge `/api/search/native`）：

```text
login.transport=auto
sign.rpc.native-search-url=http://127.0.0.1:9191/api/search/native
login.sign-backend=rpc
```

实测：

- `prelogin` → `SUCCESS / 3000 / actionType=SUCCESS`
- `smsSend` → `SUCCESS / 3000`，返回有效 `smsSid`
- `genQrCode` → `SUCCESS / 3000`，返回真实二维码短链；用户扫码后会话真实建立（昵称、`unb/cookie2`、MTOP sid 均已注册）

`qrcodelogin` 轮询成功即写入真实登录态，随后原生图片搜索返回 `SUCCESS` 和 59 条真实商品；服务端 `success=true`，分页由本地按 `page/pageSize` 切片，第 2 页商品 ID 与第 1 页不重复。真机 App 侧自身仍可能间歇报 `ANDROID_SYS_API_41X_ANTI_ATTACK`，但同一 App 会话经 bridge 重放可正常出数据。

因此登录主链已从“签名不过”变成“可真实发码/出二维码/扫码登录并出图搜商品”；手工 HTTP 路径仍因 `SESSION_EXPIRED` 未打通，保留为无桥接回退。

设备身份已从散落的 `mtop.*` 默认值迁到 `config/simulated-device.json` / `.properties`，默认是新生成的 Samsung SM-S9280；轮换方式见 [DEVICE_PROFILE.md](DEVICE_PROFILE.md)。原生 transport 下请求仍由 App 进程发出。

## 2026-12-04 纯服务端登录推进（无桥接）

图搜已可完全纯服务端（unidbg 签名被网关接受，仅缺登录 Cookie）。登录的 SG 初始化进一步补齐：

- `TaobaoJni` 增加 Display/DisplayMetrics/Window/SensorManager/MotionEvent、Build 动态画像、权限、PackageInfo 字段等；
- 开启 `-Dsg.jni.missing=true` 统计后，10103 初始化期的 **JNI missing 已为 0**；
- `70102` 参数顺序按插件反编译复原（appkey/data/useWua/env/api/page/authCode/signKey/miniWua/requestId/bizId/flag）；
- 增加 70103、20102 类型探测、70201 探测和 WUA/`xgst` 快照回退；
- WUA 已能稳定生成（133/157 长度），但 `70102` 仍只返回 4 头 + `wua`，**第五头 `x-gst` 尚未产出**，登录仍为 `FAIL_SYS_ILEGEL_SIGN`。

历史推断（已撤回）：不能确定只差 `x-gst`，更不能认为写入真机快照即可完成脱机登录。最新实现不再用历史 profile 安全字段或 WUA 替代 GST。

### 2026-12-04 真机对照修正

真机 `/api/sign` 对 `prelogininfo` 的 70102 结果实际只有
`x-sign / x-mini-wua / x-sgext / x-umt`，**没有 x-gst**；所以 x-gst 不是登录必需字段。
但真机拍立淘请求的 70102 会返回 `x-gst`（72 字符 base64），说明它由完整采集触发。

真正差异在 SG 采集完整度：

```text
真机:   x-sgext=976  x-mini-wua=293
unidbg: x-sgext=380  x-mini-wua=101
```

真机 x-sgext 解码 732B、高熵；unidbg 解码 282B、含大量重复段。说明设备面仍未采集全。
已尝试：

- 补齐全部 10103 JNI 事件，`sg.jni.missing` 计数为 0；
- 补全 DeviceInfoCapturerFull 0–36 命令号返回值；
- 从真机同步 `app_SGLib`（56 个状态文件）并用 `-Dsg.rootfs=true` 挂载；
- 补 Display/Sensor/Package 等。

结果：unidbg 的 70102 现在能返回 `x-gst`（24 字符），WUA 也可产出，但 x-sign 仍被登录网关判 `ILEGEL_SIGN`。下一步应继续解码 x-sgext/x-gst 的字段来源，直到 unidbg 的 sgext 长度和熵接近真机。

### 2026-12-04 进一步排除

- 真机同一 API 连续三次 sgext 长度在 944–1036 间波动，说明内容含会话/随机段，不是固定模板。
- 把 `DeviceInfoCapturerFull` 0–36 命令全部填充为 200 字符后，unidbg sgext 仍固定 420，证明该适配器返回值**不进入** x-sgext。
- `getInstalledPackages` 返回 200 条并在 List 迭代链补全后，sgext 仍 420，且该 JNI 在 70102 路径中**根本没被调用**。
- 补 `/system/build.prop` 映射、70603 直接注入 100 条 SensorEvent，sgext 仍 420。
- 同步 app_SGLib + `-Dsg.rootfs=true` 后，unidbg 能产出 x-gst（24 字符），但内容格式与真机 base64 不同。

因此 x-sgext 的主体来自 **SG native 内部采集**，不是 Java `DeviceInfoCapturer`/PackageManager。下一步要在真机上 hook 70102 期间的嵌套 native 子命令和内存写入，找出真正被编码的字段；详细二进制对比与追踪方案见 [XSGEXT_ANALYSIS.md](XSGEXT_ANALYSIS.md)。

### 2026-12-04 二进制格式与登录对照

- sgext 序列化已还原：`0x24` magic + 字段数 + 16B nonce + 从 byte 31 起用 `(b2^0x23,b3^0x31)` 双字节 XOR 的记录表；工具 `tools/decode_sgext.py`。
- 70102 的 JNI 追踪只有 `getPackageName/getFilesDir/ClassLoader`，其余全部读 native 缓存，证实补 Java DeviceInfo 无效。
- `UserTrackUFWrapper` 每 30 秒把上一次四头经 `10503/ut-uf-factors` 写入本地 KV；unidbg 已能写入但 70102 sgext 不变。
- **原生传输 `POST /api/login/send-code` 已成功下发短信**（`login.transport=native`）。
- 补齐原生 70102 重签（`useWua=false`）和请求形态后，纯 HTTP rpc 路径曾从 `ILEGEL_SIGN` 变为 `USER_VALIDATE`（419）；不能据此确认验签通过。
- 纯服务端 unidbg 路径也曾返回 `USER_VALIDATE`（419）；`x-sgext` 仍约 420，是否影响签名/设备校验尚未确认。
- 关键修正：
  1. `x-mini-wua` 的 form/header 位置及 URL 编码仍待最终出站抓包确认（历史实现先后改过，不能都当作已验证）；
  2. 不发 `x-pv` header；
  3. profile 快照不再覆盖当次 `x-sgext`/`x-mini-wua`；
  4. 登录 appKey 固定 `21646297`，`m-pv` 跟随 form `pv`；
  5. `loginInfo` 身份与 Mtop 头身份分离（登录 SDK utdid/deviceId/umid/apdId）。
- rpc 与 unidbg 两条 HTTP 路径均未完成短信业务成功验收；419 无法排除签名、设备态、协议或风控因素。
- unidbg 的 sgext 与真机有明显差异，其字段来源与校验影响仍需验证；
  继续补 native 采集的优先级见 [XSGEXT_ANALYSIS.md](XSGEXT_ANALYSIS.md)。

真机 native 流程本轮已实测：prelogin `SUCCESS`、QR `SUCCESS`、登录态图搜返回真实商品。

四分支各自的在线验收条件：

1. 密码：本人账号、可用密码；先看 `mloginService.login` 是否仍返回 `ILEGEL_SIGN`，再区分密码错误/风控。密码只在内存。
2. 二维码：`genQrCode` 必须下发 `qrCodeImgUrl`/token；用官方 App 扫码，轮询应从 14030 → 14031 → 3000（或明确 H5 分支），中途不得被 15 分钟 TTL 截断。
3. 人脸：`preScanFaceLogin` 返回 `scanFaceLoginRPToken` 后必须交给官方 RP SDK；没有 SDK 时不能只调 `/face/confirm` 就宣称人脸通过。
4. H5/UCC：必须由用户完成官方页面；只粘回跳 URL，服务端不解析页面 DOM，也不把“打开了页面”当成功。若回跳只有 `passIVToken/consumeIVToken`，先按动作继续页，再等带 token 的回跳。

另外，`login.page-url/page-name` 目前仍是登录页默认值，密码/扫码/人脸分支是否应使用不同页面名，需在拿到真机调用后按实际字段修正；不能仅凭类名猜。

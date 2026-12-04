# 手机号短信登录代码调用定位

> 记录日期：2026-12-02　|　状态：静态 + 动态分析（结论仍有效）
> 一句话结论：发码/验证码提交调用链已定位并在真机动态观察中对照；服务端复刻以 `LOGIN_SERVER_PORT.md` 为准。

以下包含原版淘宝 10.69.0 本地反编译文件的静态关系和本次动态调用证据，两者分别标注。
第一次登录发生在旧进程退出与新探针就绪之间；扩展探针运行期间又捕获了第二段短信登录。

本地反编译根目录：
`C:/projects/rea-projects/taobao-re/gradle-project/app/src/main/`。
下表行号为 smali 文件物理行号；动态调用栈的行号来自 Java 调试信息。

## 发码和验证码提交

| 层次 | 发码分支 | 短信登录分支 | 静态定位（根目录下） |
| --- | --- | --- | --- |
| Presenter | `sendSMS → newSendSms → newSendSMSAction` | `buildSMSLoginParam → login`（参数准备与提交为不同入口） | `smali_classes3/com/ali/user/mobile/login/presenter/UserMobileLoginPresenter.smali`，L1016/L1127、L262、L130；L344/L438、L655 |
| 登录门面 | `LoginApi.smsSend` | `LoginApi.smsLogin` | `smali_classes3/com/ali/user/mobile/login/LoginApi.smali`，L1277、L1185 |
| 任务调度 | `SmsSendTask` 经 `BaseLoginTask.login`，随后 `invokeLoginRpc` | `SmsLoginTask` 经 `BaseLoginTask.login`，随后 `invokeLoginRpc` | `smali_classes3/com/ali/user/mobile/login/tasks/BaseLoginTask.smali` L1095；`SmsSendTask.smali` L341；`SmsLoginTask.smali` L284 |
| 业务组件 | `LoginComponent.sendSmsByLogin → buildSendSmsByLoginRequest` | `LoginComponent.smsLogin → buildSmsLoginRequest` | `smali/com/ali/user/mobile/data/LoginComponent.smali`，L1982、L948/L988；L2220、L1279/L1319 |
| RPC 服务 | `ServiceFactory.getService(RpcService.class) → remoteBusiness` | 同左 | 上述 `LoginComponent.smali` L2061-L2093、L2299-L2331 |
| RPC 适配 | `MtopRpcServiceImpl.remoteBusiness → MTOPWrapper.remoteBusiness` | 同左 | `smali/com/ali/user/mobile/impl/MtopRpcServiceImpl.smali` L621，转发 L694 |
| MTOP 发送 | `MTOPWrapper.remoteBusiness → MtopBusiness.build → addListener → startRequest` | 同左 | `smali/com/ali/user/mobile/impl/MTOPWrapper.smali` L976、L1051、L1239、L1242 |

Presenter 的 nick 分支会使用 `nickSmsSend`、`NickSmsSendTask`、`sendSmsByLoginWithNick`，
登录则有 `NickSmsLoginTask → smsLoginWithNick`。实际选择需以运行时调用记录为准。
Task 层存在主线程与后台执行器，不能把这张表理解成一个连续同步 Java 栈。

## 动态观察如何对照

当前探针由 `tools/observe_login_redacted.py` 加载
`tools/frida/observe_login_redacted.js`。`trace_installed` 表示观察点安装成功，
`call_enter` 才证明某个方法实际被调用。关键入口的栈可显示未单独挂钩的 UI/Task 调用者。
`request_stage` 记录两个请求构造方法的字段存在状态及调用栈。

每个 `call_enter.id` 对应 `call_exit.id` 或 `call_throw.id`；`parentId` 只表示同线程
已跟踪调用的嵌套。异步回调为独立事件，当前没有跨线程请求关联 ID，不宣称已重建完整因果链。
`source-map.jsonl` 保存本地类对应文件与方法声明，便于进一步逐段查阅。

网关响应事件记录类型结构与状态码；App 本地 `sessionValid=true` 仍需要真实业务请求
验证远端会话。未单独观察的会话磁盘写入及 native 签名执行均保持未验证。

## 本轮实际捕获的第二段短信登录

证据目录 `target/login-observation/20261202-143533/`，时间为本机 UTC+8：

| 时间 | 动态事件 | 结果 |
| --- | --- | --- |
| 14:36:01 | `logout.precheck`、`logout` 网关事件 | 网关 `SUCCESS`，随后本地会话为 false；由手机操作触发，观察器没有发起退出 |
| 14:36:05.553 / .565 | `buildSendSmsByLoginRequest` 两个重载 | CN/86，loginId 存在，smsSid/smsCode 不存在；同调用链重载不是两次发码 |
| 14:36:05.919 | `mtop.alibaba.havana.login.smssend` | `SUCCESS / 3000 / actionType=SUCCESS` |
| 14:36:17.915 / .976 | `buildSmsLoginRequest` 两个重载 | loginId/smsSid/smsCode 均存在；原值未记录 |
| 14:36:18.471 | `mtop.alibaba.havana.login.smslogin` | `SUCCESS / 3000 / actionType=SUCCESS` |
| 登录成功处理 | `MtopRpcServiceImpl.registerSessionInfo`，调用 ID 45 | 栈包含 `LoginDataHelperTask.doInBackground → LoginDataHelper.onLoginSuccess → LoginDataHelper.registerSessionInfo` |
| 最后状态 | 本地会话检查 | `sessionValid=true` |

发码入口（调用 ID 27）实际调用栈包含：

```text
WUATask.onPostExecute
  → SecurityGuardManagerWraper$1.result
  → BaseLoginTask$6.result
  → SmsSendTask.invokeLoginRpc
  → LoginComponent.sendSmsByLogin
```

这证明发码前存在异步安全数据回调，不证明已观察 native 算法或其输入输出。

验证码提交（调用 ID 40）实际调用栈包含：

```text
AliUserSmsCodeViewNew.onKeyDown
  → NewSMSLoginVerification$1.onCompleted
  → NewSMSLoginVerification.submitLoginForm
  → UserMobileLoginPresenter.login
  → LoginApi.smsLogin
  → BaseLoginTask.login
  → SmsLoginTask.buildLoginParam
  → BaseLoginTask.buildLoginParamWithCommit
  → BaseLoginTask$1.onSuccess
  → BaseLoginTask.startLogin
  → SmsLoginTask.invokeLoginRpc
  → LoginComponent.smsLogin
```

补充物理代码定位：`smali_classes3/.../login/newui/NewSMSLoginVerification.smali` L4118，
`NewSMSLoginVerification$1.smali` L47；`.../register/ui/AliUserSmsCodeViewNew.smali` L2988；
`.../login/tasks/BaseLoginTask.smali` L769/L803、L3663；
`smali/com/ali/user/mobile/base/helper/LoginDataHelper.smali` L1324、L2137。

另捕获 `BaseLoginTask$LoginRpcRequestCallback.onSuccess`，代码位于
`smali_classes3/com/ali/user/mobile/login/tasks/BaseLoginTask$LoginRpcRequestCallback.smali` L199。
随后附属 `mtop.alibaba.alsc.ucc.querybind.oauthlogin` 的业务码为 `13060`，
该附属结果不改变已捕获短信登录接口的成功返回；`mtop.taobao.login.token.get` 网关为 SUCCESS，
没有保存其 token 值。不能据此断言所有后续业务都成功。

## 服务端复刻状态

本轮按静态链和返回 schema 补齐了此前缺失的客户端行为，但仍不是“已在线验证”的声明：

- `/api/login/prelogin` 对应 `AppLaunchDataPresenter.fireAppLaunchRequest`；网页在发码前调用，
  失败不阻断；`needLogout=true` 时先执行退出。请求包含 `sdkTraceId`、登录流 ext、
  scanface WUA/riskControlInfo。
- 发码/登录 `ext` 补齐 `sdkTraceId`；`loginInfo.ext.aFrom` 未配置时按
  `mtop:{apiName}/{v}` 生成，并支持 `bx:` 重试分支；补齐可选的指纹和号码认证字段
  （仅配置了真机态时才发送）。
- 登录 `actionType` 必须为 `SUCCESS`；空值、`TOAST`、`H5/UCC_H5` 不再被误判为会话成功。
  `H5/UCC_H5` 与 `loginPostUrl`/`h5Url` 会被返回并引导到官方页；`/api/login/h5/continue`
  接收最终回跳 URL（`testAccountSso`/`unityTrustLogin` + token）后调 `unifyssotokenlogin`。
  H5 页面本身仍由官方渲染，服务端不执行页面脚本。
- 登录响应按 `AliUserResponseData` 解析 `returnValue.data` 的 sid、userId、subSid、nick、
  mobile、site、autoLoginToken、ssoToken、cookies、externalCookies 和顶层 deviceToken，
  模拟 `LoginDataHelperTask → onLoginSuccess → registerSessionInfo`。Cookie、sid/uid
  不完整时不宣称登录成功，也不覆盖上一个有效会话。会话提交前先在内存暂存并过滤删除型
  Cookie；被拒绝的响应不会触发会话持久化副作用。
- 会话字段和 Cookie 写入 Git 忽略目录中的 `target/login-session.json`，对应 App 的
  SessionManager/SharedPreferences 持久化；测试可直接创建无持久化实例。
- 登录后调用一次 `mtop.taobao.login.token.get`，保存 access/refresh token；失败不回滚
  已建立的短信会话。该请求 data 本次未抓字段原文，目前使用 `{}`，仍属待在线核对项。
- `/api/login/autologin` 对应 `AutoLoginBusiness`，用保存的 autoLoginToken、userId、
  设备令牌和 tokenInfo/riskControlInfo 恢复会话；失败不删除本地凭据。
- `/api/login/logout` 改为 `logout.precheck → logout`；预检或注销失败保留本地会话，
  两侧均成功才清空。请求使用当前 sid/uid/subSid、设备态、WUA 和登录 Cookie。
- 后续 MTOP 的 `SignContext`、form 和签名 RPC ctx 使用已注册 sid/uid，并同时携带登录
  Cookie；此前只写请求头、签名上下文仍为空的问题已修正。
- 上次响应存在 deviceToken 时，真实 RPC 后端可调用新增的
  `/api/login/device-token-sign → AlibabaSecurityTokenService.sign(key,TreeMap)`；TreeMap
  参数按登录/自动登录分别包含 appKey/appVersion/havanaId/timestamp/sdkVersion，
  自动登录另带 autoLoginToken。得到的 `deviceTokenKey/deviceTokenSign` 写入后续 loginInfo；
  失败则省略，不伪造。unidbg 暂无 SafeToken 通道，因此该后端下不会发送 deviceTokenSign。

已知边界：密码/扫码/人脸请求与服务端状态已按反编译迁移，但没有本轮真机动态样本，
在线时仍需逐分支核对 API 映射、字段和结果；人脸活体依赖官方 RP SDK，服务端只拿/交 token。
`token.get`、`autologin` 的完整请求字段仍缺抓包原文，autologin 在历史动态证据里 App 自身
曾返回 `FAIL_BIZ_INVALID_TOKEN/13066`；H5/UCC 只续接带 token 的回跳，IV 动作仅回报。
指纹/号码认证态是静态配置；本地 sid/uid 和 Cookie 仍不等于远端复验，`sessionVerified`
保持 false。登录成功必须以真实登录返回及后续业务结果验收，图片搜索另需真实商品结果。

真机 RPC 路由已做烟雾自检：`/health` 为 ready，`/api/login/wua` 返回 285 字符 WUA；
`/api/login/device-token-sign` 路由可达，使用不存在的测试 key 时按预期返回空签名，
未证明真实 deviceToken 能被 SG 接受。桥接进程已停止，未占用 9091/9092。

自动化覆盖：`LoginFlowTest` 验证嵌套身份与 Cookie/deviceToken 解析、actionType 门槛、
请求外显字段和 aFrom、prelogin/autologin/logout 结构、会话原子替换、拒绝响应不写持久化文件、
持久化重载；`LoginServiceFlowTest` 还核对自动登录的 form/Cookie/签名上下文使用同一 sid/uid/Cookie。
用本地假网关串行验证 prelogin → 发码 → 登录 → token.get → autologin → logout，
以及注销失败保留本地会话。共 17 项登录测试通过，全量 25 项通过；
本轮没有向真实号码发码或提交验证码。

## 服务端与 unidbg 准备边界

目前可以据静态关系划分 UI 参数收集、Task 调度、RPC 请求构造、网络发送及响应处理层，
但这些材料不足以声明纯服务端或 unidbg 登录已经可用。下一步应基于实际出现的调用栈定位
JNI 边界与必要 Android 环境依赖；当前探针没有采集 native 函数执行、签名输入输出或设备密钥。
本轮不为补日志退出登录、清空数据或重复提交短信验证码。

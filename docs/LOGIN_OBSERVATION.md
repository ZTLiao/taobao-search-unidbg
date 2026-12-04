# 本人真机登录观察

> 记录日期：2026-12-02　|　状态：观察记录
> 一句话结论：只读观察记录本人真机登录过程，不修改请求/响应；后续会话有效与登录成功回调已记录。

运行 `tools/observe_login_redacted.py --device <当前 ADB ID> --seconds 1200`，
由用户在原版淘宝界面自行操作。脚本不发送短信、不输入验证码、不点击登录，也不改变
请求、响应或校验结果。与旧短信观察脚本共用本地独占端口 19197，避免重复安装响应 hook。

## 记录内容

- 毫秒时间戳、当前进程 Activity 的 `onResume` 事件。
- `LoginComponent.buildSendSmsByLoginRequest/buildSmsLoginRequest` 方法及重载序号，
  `loginId/smsSid/smsCode/countryCode/phoneCode` 的存在状态；区号与国家代码可记录原值。
- 登录/注册/Havana 网关响应的接口名、版本、网关返回码（删除 `::` 后的自由文本）、
  业务 code、actionType，以及经过深度/数量限制的响应字段类型结构。
- 每两秒检查 `Login.checkSessionValid()`，仅在状态变化时记录，保存最新布尔状态。
- 探针断连及是否发生崩溃；不保存可能含调用参数的原始异常信息。
- 关键方法的 `call_enter/call_exit/call_throw`、完整重载类型签名、调用 ID、同线程父调用 ID、
  Java 线程 ID、耗时和异常类型。调用栈最多 48 帧，只含类名、方法名和 Java 调试行号。
- 覆盖 `LoginComponent` 发码/短信登录入口、`LoginApi`、四个登录 Presenter、
  `MtopRpcServiceImpl` 与 `MTOPWrapper` 的 RPC 入口。遇到 `remoteBusiness` 回调参数时，
  尝试对实际回调类的 `onSuccess/onError/onSystemError/onFail/onFailure/onResult` 安装观察点。

输出在 Git 忽略的 `target/login-observation/<时间>/` 下，包含
`events-redacted.jsonl`、`session-status.json`。传入 `--smali-root <app/src/main>` 时额外输出
`source-map.jsonl`，将观察类及调用栈类映射到本地 smali 文件与方法声明所在物理行号。
不保存截图、UI XML、完整手机号、短信码、
密码、Cookie、token、smsSid 原值、请求体、签名或设备密钥。

## 解释边界

`ready` 才表示观察器完成安装。Activity 观察限于当前淘宝进程，不等于系统级完整 UI 录制。
响应观察基于 `MtopResponse.setBytedata`；走其他网络实现、不同进程或方法的调用可能漏记。
方法重载事件可能来自同一调用链，不等于多个网络请求。字段类型结构不代表已验证协议语义。
父调用 ID 只表示同线程内、已安装观察点之间的嵌套关系，不能当作跨线程异步任务的因果 ID。
`call_exit` 是方法返回，不代表异步网络完成。动态回调类无法解析或方法缺失时可能无法挂钩；
以 `trace_installed/trace_unavailable` 与实际调用事件判断覆盖范围。当前不跟踪 native 指令或
每一条 Java 方法；调用栈中的调试行号与 smali 文件物理行号是两种不同坐标。

发码 `SUCCESS/3000` 不代表登录成功；`sessionValid=true` 仅为 App 本地状态检查，仍需
后续真实业务请求确认远端会话是否有效。后续可将脱敏时序和字段路径用于服务端状态机、
错误处理以及 unidbg 的 JNI/环境依赖分析；本记录本身不提供可重放登录凭据或签名算法。

本轮 Python `py_compile` 与 JavaScript `node --check` 已通过。真机启动参数为
`--device 192.168.13.1:38825 --seconds 1200`；无线 ADB 端口后续可能变化。

## 2026-12-02 本次覆盖范围

- 第一轮 `target/login-observation/20261202-143232/` 仅观察到初始 `sessionValid=false`，
  后收到 `process-terminated`、`crashed=false`。未捕获用户本次成功登录的请求及返回。
- 用户随后报告已登录。扩展调用链探针附加新进程后，
  `target/login-observation/20261202-143533/` 的 `ready` 与 `session_state` 均确认
  `sessionValid=true`。第一次登录仍没有全过程证据。
- 扩展探针运行期间又观察到退出登录及新的短信登录流程：14:36:05 发码
  `smssend` 返回 `SUCCESS/3000`，14:36:18 `smslogin` 返回 `SUCCESS/3000`，
  实际捕获短信登录调用栈、成功回调与会话注册，最新本地状态为 `true`。
  因此第二段短信流程已有动态证据，不能与第一段未记录登录混淆。
- 本次快照记录 62 个安装成功的重载观察点、45 次方法进入和对应 45 次返回、
  7 条网关事件、4 条请求构造事件，映射 61 个本地类；汇总保存为同目录
  `login-flow-summary.json`。事件不是网络请求去重计数。
- 后续观察窗口为 1200 秒；进程退出则结束观察，不自动重启 App 或重登。
- 代码调用定位见 [LOGIN_CALL_CHAIN.md](LOGIN_CALL_CHAIN.md)。

本轮会话状态采样的时间戳在 RPC 之前求值，可能比实际状态读取时间早约一次 RPC 耗时；
不能用它声称本地状态先于登录响应变为有效。版本号 `1.0` 等带点值被当前 `code()`
过滤成 `<redacted>`；没有在本次网关事件中保留可核验的版本原值。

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

# 中国大陆手机号注册发码实测与服务端复核

2026-12-02，按用户要求改用中国大陆号码。原版淘宝 `10.69.0`，包名 `com.taobao.taobao`。

## 号码和接收页

- 来源：`https://sms24.me/en/countries/cn`，候选脱敏为 `+86 131****8377`。
- 详情页最初要求观看广告。正常点击 `Show SMS messages` 后，页面随后可以显示公开消息。刷新后再次点击该按钮可加载消息。
- 发码前可见消息中未发现淘宝相关内容；这不能证明号码未注册淘宝，也不能证明该平台能够及时接收本次短信。
- 仅在正常注册流程中尝试一次；如出现已有账号信息，停止使用该号码。

## 真机流程和响应

1. 注册页选择“中国大陆”，确认 UI 显示 `+86`。
2. 清空此前英国号码，输入大陆本地号码。UI 自动显示为 `131 6667 8377`；读取 UI XML 核对数字，并确认协议已勾选。
3. 只读探针就绪后，再核对手机号、区号、协议状态和按钮状态，点击“立即注册”一次。
4. 捕获 `buildSendSmsByLoginRequest`：`countryCode=CN`、`phoneCode=86`、无 `smsSid`、无短信验证码。两个重载事件来自同一调用链，网关响应仅一条。
5. `mtop.alibaba.havana.login.smssend` v1.0 返回：

   ```json
   {
     "ret": ["SUCCESS::验证码已发送成功，如有延时，请耐心等待"],
     "data": {
       "actionType": "SUCCESS",
       "code": "3000",
       "returnValue": {
         "extMap": {
           "sendType": "sms",
           "codeLength": "4",
           "smsSid": "<redacted>"
         },
         "site": "0",
         "transparent": "false"
       }
     }
   }
   ```

6. App 进入验证码页，提示“验证码已发送到 …，15分钟内填写有效”，并显示重发倒计时。
7. 发码后两次正常加载收件页，截至北京时间 11:15:38（发码约 4 分钟后），仍只显示发码前已存在的消息，未发现淘宝短信。第二次加载有短暂 `Loading messages...`，随后恢复显示原消息。未提交验证码、未补发。观察结束时 `sessionValid=false`，最终 UI XML 和截图仍为验证码页。

原始事件、发码前 UI 及会话状态位于忽略目录 `target/overseas-login/sms-20261202-111105/`。其中包含完整号码和短信会话，不应提交。

网关发码成功不代表短信实际送达，也不代表已完成新账号注册或登录；当前尚未获得有效 App 会话。

## 服务端复核

- 现场证实大陆参数为 `CN/86`，与 `LoginPhone` 的大陆默认值一致。
- 发现成功发码响应把挑战放在 `data.returnValue.extMap.smsSid`。原解析只读取 `data.smsSid` 和 `data.returnValue.smsSid`，会把这次真实成功发码判为失败，且无法绑定后续确认。
- `LoginService.parseResponse` 已补充读取上述明确的 `smsSid` 路径，仍要求网关 `SUCCESS` 和业务码 `3000`，不猜测其他 ID。
- 新增脱敏响应回归，覆盖嵌套挑战解析、同号绑定及发码成功仍未登录的边界。
- `observe_sms_login.py` 支持 `--expected-phone-code 86`，仅忽略号码的显示空白；点击前核对协议勾选和按钮可用性，按当前 UI 按钮边界计算点击位置。

验证：`mvn.cmd '-Dtest=LoginFlowTest,ImageBusinessClientTest' test`，`LoginFlowTest` 6 项、`ImageBusinessClientTest` 4 项全部通过，`BUILD SUCCESS`。Python 观察脚本通过 `py_compile`。

其余挑战关联和会话边界见 [海外短信复核记录](OVERSEAS_SMS_LOGIN.md)。服务端 Cookie 与 App 会话分别保存；后续仍需取得有效 App 会话，再以同一图片连续两次验证真实商品搜图。

后续按用户要求核验市面上的淘宝号码供应商，发现 Grizzly SMS 大陆淘宝 API 项目等候选；价格、库存和取号前置条件见 [TAOBAO_NUMBER_PROVIDERS.md](TAOBAO_NUMBER_PROVIDERS.md)。尚未购买新号码。

## SMSOnline 免费候选实测

用户要求“使用一下，试试”后，于 2026-12-02 使用原版淘宝正常注册页测试两个免费大陆候选，各发码一次、没有补发。

| 候选（脱敏） | 发码时间（本机 UTC+8，约） | 网关与业务结果 | App 状态 |
| --- | --- | --- | --- |
| `+86 162****2664` | 11:57 | `SUCCESS::验证码已发送成功，如有延时，请耐心等待`，`data.code=3000` | 验证码页提示发送至对应号码，15 分钟有效 |
| `+86 162****3729` | 12:00 | 同上，业务码 `3000` | 验证码页提示发送至对应号码，15 分钟有效 |

1. 真机最初锁屏、前台为淘宝 Lite；正常唤醒解锁后切回原版淘宝 `com.taobao.taobao` 注册页。
2. 每个候选均核对 `+86`、完整本地号码、协议勾选及注册按钮可用状态后，由观察工具点击一次“立即注册”。捕获正常 App 请求和响应，没有修改网关返回。
3. 两个响应均包含 `data.returnValue.extMap.smsSid`，`codeLength=4`；未将挑战原值写入文档。
4. 第一个候选发码前收件页最新消息为 `11:44:12`；第二个为 `11:48:30`。页面均标记 ACTIVE，但该标记为网站声明。
5. 截至 `12:03:26` 再次刷新并完成异步加载后的检查，两页最新消息时间仍为上述值，均未发现淘宝/阿里巴巴短信。因此没有可对应本次请求的验证码可提交。第一次发码已观察约 5 分钟，第二次约 3 分钟；这是有限观察窗口，不能据此断言永远无法送达。
6. 未出现已有账号信息或图形验证。每次探针结束时 `sessionValid=false`；没有验证码提交、注册成功或登录成功证据，无法继续要求有效 App 会话的真实商品搜图验证。

私密原始证据（Git 忽略目录）：

- `target/overseas-login/sms-20261202-115746/`
- `target/overseas-login/sms-20261202-120022/`

两目录均保存 `events-private.jsonl`、`before-private.xml`、`after-private.xml`、`after-private.png`、`session-status.json`、`inbox-check-summary.json`。公开文档仅记录脱敏号码和响应结构。

## 继续探索：核验实时收件与其他号段

用户要求继续研究后，对已测试号码的收件机制和两个新来源做了对照：

- SMSOnline 页面实际调用公开的 `checkNewMessage` 接口；不是只展示静态首页时间。`162****3729` 的接口于 12:08 返回新增消息数 1，刷新后出现 `12:08:21` 的其他服务短信，仍没有淘宝短信。这支持“该页面能更新”的判断，不能证明淘宝短信路由可用。
- [云短信候选收件页](https://www.yunduanxin.xyz/message/8619195555004.html) 有一条发码前约 33 分钟的淘宝消息。旧消息标称 2 分钟有效，与当前 App 的四位码、15 分钟提示不同，不能拿它证明本次挑战可接收，更不能提交旧码。
- [超级云短信候选收件页](https://www.supercloudsms.com/message/8615651173020.html) 免费可访问，刷新可见其他服务的新消息。两站均声明号码来源于网络，是否直接持卡没有核实。

| 候选（脱敏） | 发码时间（UTC+8，约） | 网关/业务 | 协议和 UI | 探针会话 |
| --- | --- | --- | --- | --- |
| `+86 191****5004` | 12:10 | `SUCCESS` / `3000` | `CN/86`、`sendType=sms`、`codeLength=4`、有 `smsSid`；进入对应号码验证码页 | `sessionValid=false` |
| `+86 156****3020` | 12:14 | `SUCCESS` / `3000` | 同上 | `sessionValid=false` |

两号各点击注册一次，未补发，未出现已有账号信息或图形验证。截至 12:15:48 检查，191 候选仅见旧淘宝记录，156 候选未见淘宝消息。原始证据分别保存于 Git 忽略目录 `target/overseas-login/sms-20261202-121049/` 和 `sms-20261202-121444/`。另启动 3 分钟有界只读观察，将服务名称及消息 SHA-256 写入各目录 `inbox-fingerprints.jsonl`；不会提交验证码或保存其他用户的短信正文。

有界观察于 12:19:32 完成，两号各读取 5 次、每次解析 15 条消息，没有发现新增淘宝消息指纹。结合此前网页检查，191 候选观察约 9 分钟，156 候选约 5 分钟，均未取得可提交的新验证码。旧淘宝记录持续存在，不计为本次送达。抓屏时发现普通 shell 的 `screencap` 失败且先前 `exec-out` 可能输出空文件，因此这两个目录的 PNG 不作为有效证据；UI XML 和网关事件仍可用于核对。后续使用 root 抓屏并校验文件长度。

### 134 号段对照：遇到滑块验证

12:18，继续测试 SMSOnline `+86 134****0961`，收件页发码前最新短信时间为 `12:00:59`，未见淘宝短信。核对 UI 和 `+86` 后点击注册一次，探针仅记录两个正常调用链参数事件，没有捕获 `smssend` 成功响应。

随后前台为 `com.alibaba.wireless.security.open.middletier.fc.ui.Ext2ContainerActivity`。root 抓屏确认页面提示“亲，请拖动下方滑块完成验证”“向右滑动验证”。已保留该页面交用户手动完成，未自动拖动或跳过验证。当前状态应记为“发码前验证待完成”，不能记为已发送。

证据目录：`target/overseas-login/sms-20261202-121808/`，含注册前 UI、请求事件、验证页 UI XML、有效截图 `after-private.png`（353293 字节）和 `session-status.json`（`sessionValid=false`）。没有提交短信验证码，没有注册或登录成功证据。

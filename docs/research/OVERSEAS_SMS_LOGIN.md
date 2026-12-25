# 海外手机号注册/登录实测与服务端复核

> 记录日期：2026-12-02　|　状态：实测记录（未取得会话）
> 一句话结论：海外手机号发码返回地区未开放，未取得会话。

2026-12-02，原版淘宝 10.69.0，包名 `com.taobao.taobao`。截至当前尚未取得有效会话，尚未完成验证码提交或真实商品搜图成功验证。

按用户要求后续改用中国大陆号码，已实际发码成功并进入验证码页；响应证实 `CN/86` 和 `returnValue.extMap.smsSid`，详细记录见 [MAINLAND_SMS_LOGIN.md](MAINLAND_SMS_LOGIN.md)。短信送达和登录尚未成功验证。

## 号码来源与接收条件

- Quackr 英国、美国列表可访问；号码详情要求先登录才能查看完整号码及短信。未绕过登录限制，未向这些号码发码。
- receive-smss.com 显示 Cloudflare 安全验证，没有可用的短信收件页。
- SMS24 美国列表 `https://sms24.me/en/countries/us` 可访问，选取当时标为 New、0 SMS 的候选 `+1 732***1129`。该标记不能证明号码没有淘宝账号，也不能证明平台当前能接收短信。
- SMS24 短信详情要求观看广告才能显示消息；点击正常的 Show SMS messages 后仍显示解锁提示。未确认接收能力。
- SMS24 新加坡目录返回 410。

公共号码仅用于受控的新账号注册流程。如果出现已有账号信息，停止该号码的测试。

## 已实际执行的美国号码流程

1. 启动 App 注册页 `com.ali.user.mobile.register.ui.AliUserRegisterActivity`。
2. 点击地区，选择美国，注册页显示 `+1`。
3. 输入不含国际区号的十位号码，勾选注册协议，点击“立即注册”一次。
4. 单实例只读 Frida 探针记录 App 自身的请求参数和网关返回，没有修改网关响应。
5. `buildSendSmsByLoginRequest` 现场参数为 `countryCode=US`、`phoneCode=1`、`smsSid=null`、没有短信验证码。同一调用链触发两个重载观察事件，不能据此认为发出两次网络请求。
6. `mtop.alibaba.havana.login.smssend` 返回：

   ```json
   {
     "ret": ["FAIL_BIZ_SYSTEM_ERROR::抱歉，我们暂不开放该地区的服务"],
     "data": {
       "actionType": "TOAST",
       "code": "1",
       "codeGroup": "other",
       "message": "抱歉，我们暂不开放该地区的服务"
     }
   }
   ```

7. App 留在手机号注册页，没有进入验证码页；没有补发、提交验证码或登录成功证据。

原始请求/响应保存在忽略目录 `target/overseas-login/sms-20261202-105743/events-private.jsonl`。原始文件可能包含号码、短信会话及后续登录敏感字段，不应提交。

此响应只证明当前 App、设备和请求下该地区被拒绝，不能推广为所有淘宝版本或所有美国号码均不可用。

## 英国对照

- 来源：`https://sms24.me/en/countries/gb`，候选 `+44 757***6051`，列表当时标为 New、0 SMS。
- 第一次替换输入框时 ADB 输入结果不正确，实际请求号码为 `+44 776***0515`。该次同样返回地区未开放，但不计入所选候选的有效测试；没有得到短信会话或登录态。
- 随后清空并重新输入，读取 UI XML 确认本地号码完全一致，探针在点击注册前再次校验输入框。正确号码仅点击一次。
- 参数：`countryCode=GB`、`phoneCode=44`、没有验证码及 `smsSid`。
- 返回仍为 `FAIL_BIZ_SYSTEM_ERROR::抱歉，我们暂不开放该地区的服务`、业务 code `1`，未进入验证码页。
- 正确号码证据：`target/overseas-login/sms-20261202-110335/events-private.jsonl`；前置核验 UI 为同目录 `before-private.xml`；退出前 `session-status.json` 为 `sessionValid=false`。误输入尝试单独保存在 `sms-20261202-110121`。

美国和英国各一个候选均已实际触发正常发码请求，但都被地区服务限制拦截，无法继续记录验证码提交和登录成功流程。没有循环补发或尝试修改服务端返回。

## 服务端复核及修正

- `LoginPhone`：显式接收 ISO 地区和电话区号；大陆请求省略时默认 `CN/86`，海外必须明确 `countryCode`。仅做基础长度/数字检查，不承诺运营商或号码可用性。
- `ClientLoginRequest`：`countryCode` 与 `phoneCode` 分开传递。静态代码存在 `CN/+86` 分支，但本次真实注册发码参数是 `US/1`，当前服务端使用不带 `+` 的数字区号，海外实测优先于静态示例。
- `LoginController` 和登录页：同时传递 `countryCode`、`phoneCode`、本地号码；单会话内串行发码/确认，防止并发替换短信挑战。
- `smsSid`：只读取明确的 `smsSid`（包括 `data.returnValue.smsSid` 及大陆现场证实的 `data.returnValue.extMap.smsSid`），不再把 `traceId`、`sid` 等猜测为短信会话。成功发码后绑定国际号码；确认拒绝其他号码、旧挑战或本地超过 15 分钟的挑战。本地时限不保证网关实际有效期。
- 成功判定：网关 `SUCCESS` 与业务 code `3000` 同时满足才算业务成功；发码还要求有 `smsSid`。登录凭据要求至少 `cookie2` 和 `unb` 同时存在；`sessionVerified=false` 明确表示尚未远端验证。App 返回其他 token 但没有这些 Cookie 时，不会误报服务端已登录。
- Cookie 删除响应会删除本地值，避免继续保留已经被清除的认证字段。
- 删除 `USER_VALIDATE/RGV587` 代表“签名层已通过”的误导提示。

示例（仅展示接口格式，不会自动发送）：

```json
{"phone":"7700900123","countryCode":"GB","phoneCode":"44"}
```

确认时需要相同地区和号码，并带 `code` 以及本次成功发码的 `smsSid`。

## 观察工具

```powershell
python tools/observe_sms_login.py --device 192.168.13.1:43252 --seconds 180
```

探针默认只观察正常 UI 操作；可显式指定 `--tap-register --expected-phone <本地号码>`，先核验 UI 输入再点击现有注册按钮一次。独占本地端口 19197，与邮箱探针互斥；事件实时写入新建的时间戳目录，退出时 detach。不能与其他登录 hook 同时运行。

## 验证结果与待验证项

`LoginFlowTest` 覆盖海外字段、挑战绑定、网关/业务成功区分和 Cookie 删除，`ImageBusinessClientTest` 覆盖既有搜图桥接响应。根据实测修正数字区号后再次运行，合计 9 项通过，Maven 编译成功。观察脚本通过 Python/JS 语法检查，登录页内联脚本通过 Node 语法检查。

全仓 `git diff --check` 仍报告既有 `SecurityGuardEngine.java:291` 尾部空白；本次未修改该文件。

短信确认和成功响应字段仍缺少本次海外成功对照。服务端保存的 Cookie 与真机 App 内会话是独立状态，服务端注入 Cookie 不会自动登录 App 的 `app-business` 搜图。获得真机有效会话后，还需用同一图片连续两次得到真实商品或有效结果页。

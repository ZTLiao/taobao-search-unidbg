# 海外版与邮箱登录实测（2026-12-02）

> 记录日期：2026-12-02　|　状态：实测记录（未取得会话）
> 一句话结论：海外邮箱注册邮件发送成功，但未完成登录。

本轮目标是通过正常邮箱注册/登录取得 App 会话，再验证图片搜索。截至当前，邮件发送成功，尚未取得有效会话。

后续海外手机号实测及服务端复核见 [OVERSEAS_SMS_LOGIN.md](OVERSEAS_SMS_LOGIN.md)：美国、英国候选的原版 App 发码均返回地区暂未开放，尚未取得有效会话。

## 海外安装包

- 官方 Lite 介绍页：`https://world.taobao.com/wow/oversea/act/taobaolitedownloadpc`。
- 官方页的二维码解码为 `http://click.alibaba.com/apprd/m5hfpo31?pid=msite016`，该下载跳转目前返回错误展示页。
- 实际下载来源：`https://www.ddooo.com/softdown/217116.htm` 的安卓版链接。
- APK：`target/overseas-login/taobao-lite.apk`，69,735,539 字节。
- 包名 `com.taobao.htao.android`，版本 `4.37.2`，versionCode `272`。
- 文件 SHA-256：`8ab2be1b60fca7489986eca400a5d40b2316501dd757a2c2a16eaa1b0206c1c3`。
- `apksigner verify --print-certs` 通过；证书 DN 为 `CN=*.taobao.com, OU=Alibaba Globle Taobao Research Center, O=Alibaba Inc., L=Hangzhou, ST=Zhejiang, C=CN`。
- 证书 SHA-256：`1b9a6abab688c79335081f0ed8add7ab765161411bd6299bd8ff11ce5dcfd3df`。
- 证书名称及签名验证不独立证明发行来源；本轮未与可信发行渠道的证书指纹完成交叉核验。

Lite 已在真机成功安装，与原版淘宝 `10.69.0` 并存。注册页选择美国 `+1` 后仍是手机号与短信验证码流程。首页提供全球、新加坡等地区设置；选择新加坡并确认后进入登录页，尚未独立核实地区持久化状态。

海外官网 `https://world.taobao.com/markets/all/sea/register` 当前跳转到海外注册外壳，内嵌 `reg.taobao.com/havanaone/register/register.htm`；观察到的表单同样是手机号注册。

## 原版淘宝的邮箱入口

原版 `10.69.0` 内置 `com.ali.user.mobile.register.ui.EmailRegActivity`。通过 root 启动该 Activity，可以展示邮箱页面；这属于直接启动内置页面，不能当作默认海外入口可见性的证据。

测试在线邮箱通过 `https://api.mail.tm` 创建。邮箱凭据和邮件只保存在被忽略的 `target/overseas-login/`，不写入源码或本文。

实测调用：

```text
AliEmailFragment.onClickLoginAction()
  -> RecommendLoginPresenter.getLoginFlow()
  -> mtop.alibaba.havana.login.getloginflow
```

返回 `SUCCESS::成功`，业务 code `3000`，`recommendLoginFlow=PASSWORD`，没有 `otherLoginFlows`。因此邮箱页面自动转到密码登录。

随后调用内置 `AliEmailFragment.onSendEmailAction()`，由 App 自行组装、签名和发送：

```text
mtop.alibaba.havana.login.emailsend
ret = SUCCESS::验证码发送成功
code = 3000
returnValue.extMap.emailSid = <本次邮件会话>
```

在线邮箱收到 `service@notice.alibaba.com` 发来的“阿里巴巴集团会员邮箱验证”，验证码以邮件图片形式展示。App 进入 `EmailCodeActivity`；图形验证码交给用户本人读取和输入。

第一次人工输入后观察到“缺少手机号”对话框，但当时未挂响应观察点，不能确定原始返回码或根因。之后在已有输入状态重提 `AliEmailCodeFragment.submitRegisterForm()`，抓到：

```text
emailLoginParam:
  loginIdPresent=true
  emailSidPresent=true
  emailCodePresent=true
  phoneCodePresent=false
  countryCodePresent=false

mtop.alibaba.havana.login.emaillogin
ret = FAIL_BIZ_SYSTEM_ERROR::校验码已失效
code = 1
```

该重提结果不能证明第一次验证码错误；验证码可能已被首次提交消费。后续补发邮件，并在人工输入前安装响应观察点，等待首次提交返回。

补发期间探针最初匹配到多个存活 Fragment，触发了两次发送调用（一次失败、一次成功）；临时脚本已增加 `isActive()` 和单次选择限制。没有修改网关返回、登录校验或风控处理。在线邮箱 API 曾返回 `429`，需避免密集读取。

后续恢复观察时，旧探针尚未退出便启动了新探针，两者同时 hook `MtopResponse.setBytedata`，出现密集重复响应记录并导致进程崩溃。crash buffer 中可见重复 Frida/ART 调用栈；日志条数不能作为实际网络请求数量。两份探针均已退出，App 已重新启动。临时 runner 已增加进程间独占端口锁、断连唤醒和在 Python 端增量保存事件；Fragment 选择同时检查 `isActive()` 和 `isResumed()`。

修复后单探针发送一次，得到单条网关结果：`FAIL_BIZ_IV_BIZ_ERROR::短信发送失败`，业务 code `14100`（即使请求 API 是 `emailsend`，服务端消息仍使用“短信”一词）。此次没有取得新的成功发码结果，已停止补发，避免把旧验证码当作新验证码。响应本身没有解释失败原因，尚不能归因为频控、邮箱域名或地区限制。runner 现仅在发码成功后等待人工验证。

随后独立执行只读会话检查：`Login.checkSessionValid()=false`；runner 正常 detach，`crashed=false`。证据为 `target/overseas-login/email-status-result.json`。JS `node --check`、Python `py_compile` 通过；本轮没有新增真实商品成功证据。

静态代码还显示邮箱注册分支与直接发送登录邮件的路径不同：`EMAIL_REG_LOGIN` 分支要求密码，再走私有 `sendEmailCode(password)`；本轮的 `onSendEmailAction()` 使用 `buildEmailLoginParam(email, null)`。因此发出登录验证邮件不能等同于已走完整的新邮箱注册流程。服务端对测试邮箱给出的正常推荐仍是 `PASSWORD`，未返回 `EMAIL_REG_LOGIN`，没有修改推荐返回值来强制进入注册分支。

## 图片搜索基准

邮箱验证尝试后的 `Login.checkSessionValid()` 仍为 `false`。原图搜索再次返回 `FAIL_SYS_USER_VALIDATE::登陆成功后请点击重试获得查询结果!`，证据：

`target/image-business/result_20261202_103116_660926.json`。

尚无登录态图片搜索成功结果。后续须先核实有效会话，再以同一张图片连续两次取得真实商品或有效结果页。

## 证据与临时工具

- `target/overseas-login/email-flow-result.json`：登录方式查询结果。
- `target/overseas-login/email-send-result.json`：首次邮件发送结果。
- `target/overseas-login/email-submit-result.json`：已有验证码重提后的失效结果。
- `target/overseas-login/email-events.jsonl`：补发及人工验证期间的网关事件。
- `target/overseas-login/device_ui.py`：当前 UI 树，配套 `latest-ui.xml`。
- `target/overseas-login/email_probe.py`、`email_probe.js`：临时观察与调用脚本。

这些证据位于忽略目录，包含测试邮箱地址及邮件会话标识，分享前应脱敏。临时脚本绑定本轮设备 ID 和 App 类名，未作为通用登录实现发布。

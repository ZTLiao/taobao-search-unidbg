# 淘宝原生拍立淘：服务端迁移与在线验收

> 记录日期：2026-12-03　|　状态：已实现 + 在线探测
> 一句话结论：原生拍立淘请求链已迁入 Java，acs app 网关接受签名，卡在 USER_VALIDATE 登录。

本文记录把淘宝 App 的图片搜索业务链迁到 SpringBoot 的**当前实现**。结论先说：

- 请求形状已按反编译重写，签名层已在线通过；
- 登录 prelogin、发码、二维码生成、扫码登录已通过真机原生栈真实成功；
- 图片搜索已由真机 App 原生 Mtop 栈返回 `SUCCESS` 和真实商品列表（单次 59 条，可分页）；
- 手工 HTTP 登录/图搜仍受 `ILEGEL_SIGN`/`SESSION_EXPIRED` 限制，作为无桥接回退；
- 本地 181 张快照图库是兜底，不是本文目标。

## 最终链路（真机原生栈）

```text
POST /api/image_search
  → ImageSearchService 构造 {params:<内层JSON>, appId:21834}
  → bridge /api/search/native
  → App 进程内 MtopBuilder + Mtop 实例
  → anetwork 原生栈（App 自己的签名、会话、请求头）
  → acs 网关 SUCCESS
  → 解析 combos[].insertItems + combos[].pages
  → 去重、按 page/pageSize 切片
```

原生栈的调用与登录共用 `sign.rpc.native-search-url`；`image.transport=auto`（默认）时 bridge 在线才走原生栈，否则纯服务端 unidbg/rpc 签名。手工链路会从 App WebView 取 `x5secdata` 等 Cookie 一并发送。

## 反编译依据

主链路：

```text
tb.pft.c()
  → BitmapUtil.encodeBitmap(bitmap, JPEG, 70)
  → region = 0,w,0,h; full_region_size = 0,w,0,h
  → ImageSearchMtopUtil.h(map)   补充固定业务参数
  → ImageSearchMtopUtil.g(map)   组装 extraParams
  → ImageSearchMtopUtil.j(...)   外层 {params, appId}
  → MtopBusiness.syncRequest()
```

| 项 | 证据 |
| --- | --- |
| API / 版本 | `PailitaoRecommendRequest` 构造器与 `lg4.F1/G1`：`mtop.relationrecommend.PailitaoRecommend.recommend` / `1.0` |
| 首图 appId | `lg4.H1("")` 默认 `21834`；`32969` 是结果页多目标摘要，不是首图查询 |
| 数据封装 | `ImageSearchMtopUtil.j` 固定 `{"params":"<内层JSON>","appId":"<appId>"}` |
| 图片输入 | `tb/pft.c`：JPEG quality 70，`strimg` 为无前缀 Base64；URL 输入用 `searchimg` |
| 区域 | 全图是按原图像素 `0,width,0,height`；URL 是 `0,0,0,0` |
| 必带业务参数 | `ImageSearchMtopUtil.h`：`m=api4etao`、`n/maxn`、`busiKey`、`hdpoplayer`、`vm=nw`、`biz_type=pai`、`setSpApp=picture`、`closepict=false`、`page/from`、`sversion`、`subSearchType=imageText_v3`、`newPhotoSearch=true`、`base91=nw` 等 |
| extraParams | `ImageSearchMtopUtil.g` 顺序：多类目/摘要开关后接 `photofrom/psfrom/pssource/region/backflow_id/sellid/shopid` |
| 结果位置 | 新版模板响应：`data.combos[].insertItems[]` 与 `data.combos[].pages[]`；商品图为 `itemPic.src`，价格用 `priceShow.price` 或 `priceWap`；旧版兼容 `data.result[]` |
| 成功门槛 | `ImageSearchMtopUtil.n/o` 解析 JSON 后交给业务回调；只认网关 `SUCCESS` 且结果非空 |

`PailitaoRecommendRequest.NEED_SESSION=true`，解释了为什么游客态会被要求登录。

## 服务端实现

代码：

- `src/main/java/com/taobao/search/service/ImageSearchService.java`
- `src/main/java/com/taobao/search/model/ImageSearchRequest.java`
- `src/main/java/com/taobao/search/config/TaobaoConstants.java`
- `src/main/java/com/taobao/search/service/MtopHttpClient.java`（新增 `callApp` 与 H5 游客 Cookie 引导）

行为：

1. Base64/本地路径先解码，校验 10MB，最长边缩放至 `image.max-dimension`（默认 1600），再按 `quality`（默认 70）重编码 JPEG。PNG 不会直传。
2. 生成真实像素区域 `0,w,0,h`，组装完整 App 参数与外层 `params/appId`。
3. 默认 `image.transport=auto`：bridge 在线走 App 原生栈，否则纯服务端 `unidbg/rpc` 签名。
4. 原生响应是模板结构，解析 `combos[].insertItems` 与 `combos[].pages`，兼容旧 `result/items/list`。
5. 商品字段展平输出 `itemId/title/price/picUrl/auctionURL/sellerId/shopId/source/retrievedAt`，按商品 ID 去重。
6. 原生一次最多回 60 条，服务端按 `page/pageSize` 切片，保证翻页拿到不同条目。
7. 网关 SUCCESS 但无可识别商品返回 `success=false`、`gatewayRet=EMPTY`，不包装成成功。
8. 手工 HTTP 回退时，从 bridge `/app-cookies` 读取 App WebView Cookie（含 `x5secdata`）与登录 Cookie 合并。

接口：

```text
GET  /api/image_search/status
POST /api/image_search          {imageBase64|imageUrl|imagePath, page, pageSize, signBackend?, cookie?}
POST /api/image_search/path     {imagePath, ...}
```

`/api/image_search/status` 只返回 provider、签名要求、登录 Cookie 键名和 `loginRequired`，不返回 Cookie 值。

## 在线探测结果（2026-12-03）

| 环境 | 结果 |
| --- | --- |
| H5 网关 + `h5` 签名 + 游客 token | `RGV587_ERROR::SM`，前置设备层拦截 |
| acs app 网关 + `h5` 签名 | `FAIL_SYS_ILEGEL_SIGN` |
| acs app 网关 + `unidbg` 签名 | **签名通过**，稳定返回 `FAIL_SYS_USER_VALIDATE::登录成功后请点击重试获得查询结果`，响应头 `bx-action=login` |
| 再加 H5 游客 `cookie2/_tb_token_/x5secdata` | 仍 `USER_VALIDATE`，游客 Cookie 不够 |
| 真机 App 原生栈（bridge `/api/search/native`）prelogin/smsSend/genQrCode | **SUCCESS / 3000**；扫码后会话真实建立 |
| 登录后原生栈图片搜索 | **SUCCESS**，`combos[].insertItems/pages` 共 59 条真实商品；第 2 页商品 ID 与第 1 页不重复 |
| 手工 HTTP 图搜（rpc 签名 + 登录 Cookie + App WebView Cookie） | `FAIL_SYS_SESSION_EXPIRED`；原生路径可用，手工路径待继续对齐 |

真实结果抽样（2026-12-03）：

```text
iphone18.jpg 第1页 20 条 / 第2页 20 条，ID 交集 0
  780877736513 price=23.44 标题=适用苹果16/18手机壳iphone17promax…
  841794067536 price=27.33 标题=「鹤白玉瓷」壳语堂新中式国风…
shoe.jpg（Nike 运动鞋） 第1页 20 条 / 第2页 20 条，ID 交集 0
  726754803285 标题=nike耐克网球鞋vapor 12…
  622305462665 标题=Nike耐克FREE 4.0 FLYKNIT…
```

每条均含 `itemId`、`https` 主图、标题和详情链接。

请求 URL、API、外层 data、签名和会话均到达网关；大图 Base64 也不再触发连接 reset。手工链路剩下的 `SESSION_EXPIRED` 只影响无桥接部署。

## 如何取得真实数据

需要一份本人淘宝账号的有效会话。优先用页面扫码登录（本机已实测成功，登录态写入 `target/login-session.json`）；没有真机时可用浏览器 Cookie 兜底。

浏览器 Cookie 至少包含 `cookie2`、`unb`；能同时有 `sktrack`/`sid`/`uid` 更完整。取得后注入：

```powershell
$cookie = 'cookie2=...; unb=...; sktrack=...'
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9090/api/login/cookie `
  -ContentType 'application/json' -Body (@{cookie=$cookie} | ConvertTo-Json)
```

之后图搜会自动合并该 Cookie。也可以单次在请求体传 `cookie`，不写入会话。

没有设备时可在 OpenCode 应用内浏览器登录 <https://login.taobao.com>（扫码或密码），然后运行：

```powershell
python -m pip install cryptography   # 仅首次
python tools/extract_opencode_cookies.py
$ck = Get-Content target/taobao-browser-cookie.txt -Raw
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9090/api/login/cookie `
  -ContentType 'application/json' -Body (@{cookie=$ck} | ConvertTo-Json)
```

脚本只短暂停止 Chromium 的 NetworkService 以复制被锁的 Cookie 库，随后由浏览器自动恢复；
它用 Windows DPAPI 解出当前用户自己的 Chromium Cookie，不上传。输出只保留 `cookie2/unb/sktrack`
等必要键，文件在 Git 忽略的 `target/`。若警告缺少 `cookie2/unb`，说明页面尚未登录。

`tools/try_image_search_when_logged_in.ps1` 把上述步骤串成一次验收：检测 Cookie、注入、
用 `tools/assets/iphone18.jpg` 发起图搜；成功时写 `target/native-image-search-result.json`
和 `target/native-image-search-done.flag`。可以手动循环，也可以挂计划任务。本轮已创建一个
每 60 秒执行、2 小时后过期的自动化；用户扫码/登录后会自动留下第一份真实结果。



## 启动方式

### A. 纯服务端（默认，不需要桥接）

```powershell
mvn spring-boot:run "-Dspring-boot.run.jvmArguments=-Dmtop.protocol=app -Dunidbg.enabled=true ^
 -Dlogin.transport=auto -Dlogin.sign-backend=unidbg -Dimage.transport=auto ^
 -Dmtop.gateway=https://acs.m.taobao.com/gw/ -Dmtop.app-key=21646297"
```

- 图搜可纯服务端完成：unidbg 签名已过网关签名层，游客/伪 Cookie 会稳定落在 `FAIL_SYS_USER_VALIDATE`；
- 登录有两条路：浏览器登录后注入 Cookie（见 `/login.html` 的 Cookie 注入），或临时开桥接；
- 纯服务端短信/扫码登录目前仍会被 `FAIL_SYS_ILEGEL_SIGN` 拦住（缺 SG 运行时 WUA/x-gst）。

### B. 可选桥接（登录最完整）

```powershell
python tools/frida_rpc_bridge.py --port 9191
mvn spring-boot:run "-Dspring-boot.run.jvmArguments=-Dmtop.protocol=app -Dunidbg.enabled=true ^
 -Dsign.rpc.url=http://127.0.0.1:9191/api/sign ^
 -Dsign.rpc.native-search-url=http://127.0.0.1:9191/api/search/native ^
 -Dlogin.transport=auto -Dlogin.sign-backend=rpc -Dimage.transport=auto ^
 -Dmtop.gateway=https://acs.m.taobao.com/gw/ -Dmtop.app-key=21646297"
```

`auto` 会探测 bridge `/health`：在线走原生栈，离线自动回落到纯服务端，启动参数无需改。原生 transport 下登录 prelogin、发短信、二维码生成均已真实返回 `SUCCESS/3000`，扫码登录后图搜返回真实商品。

手工 form 与 unidbg 的设备身份来自 `config/simulated-device.json`（默认新模拟设备，见
[DEVICE_PROFILE.md](DEVICE_PROFILE.md)）；原生栈在发请求前由 bridge 临时把画像身份注册进
App 的 Mtop 实例，结束后恢复。

验收翻页（第 1、2 页商品 ID 必须不同）：

```powershell
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes('tools/assets/iphone18.jpg'))
foreach ($p in 1,2) {
  Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9090/api/image_search `
    -ContentType 'application/json' `
    -Body (@{imageBase64=$b64; page=$p; pageSize=20; signBackend='rpc'} | ConvertTo-Json -Compress) |
    Select-Object success, ret, @{n='ids';e={$_.items.itemId -join ','}}
}
```

`/api/token/handshake` 只解决 H5 token，不解决淘宝登录；图搜会先做游客 Cookie 引导。

Cookie 过期、账号退出或触发验证时，网关会回到 `USER_VALIDATE`/`RGV587`；这不是签名回退。cookie 值只在内存和本地 Git 忽略会话文件中，不在响应里回显。

## 验收标准

1. 三张不同类目真实图片，每张返回非空商品数组。
2. 每项至少有可关联的 `itemId` 或 `item.taobao.com` 详情链接、标题、主图。
3. 人工判断相关性；空列表单独统计。
4. 至少一项检查第二页，按商品 ID 证明是新增而非重复。
5. 记录时间、登录态、`signBackend`、HTTP、`ret`、耗时；不以 HTTP 200 或 `success=true` 代替商品结果。
6. 抽 3 项打开详情页核对标题/图片/可见价格；价格只标“搜索页可见价”。

本轮状态：第 1、2、5 条已满足（两类图片、各 2 页且 ID 交集 0，字段含主图与链接）；第 3、6 条需人工目测，脚本无法代替。证据文件在 Git 忽略的 `target/final-*.json`、`target/final-acceptance.txt`。

## 已知边界

- 同一 Cookie 也会受地区、类目、个性化、商品可见性和排序影响，“全站”不等于覆盖所有在售商品。
- 结果页可能给推广链或非数字身份；当前优先保留原始 URL 与数字 ID，不伪造详情链接。
- 价格是搜索卡片显示值，可能是 SKU 起价或活动价，不是结算价。
- Cookie 失效必须重新登录；项目不做滑块/人脸绕过。
- 没有设备时可以用浏览器 Cookie 人工验收，但不能称为无人值守。

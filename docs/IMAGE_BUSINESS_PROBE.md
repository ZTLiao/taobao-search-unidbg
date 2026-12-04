# 图片业务链验证（2026-12-02）

> 记录日期：2026-12-02　|　状态：实测记录（未验收商品结果）
> 一句话结论：App 图片业务链已可调用并接入 HTTP，但真实商品结果尚未验收。

当前完成了完整 App 图片业务链的调用及 HTTP 接入，尚未完成真实商品结果验收。

## 已验证的事实

真机淘宝版本 `10.69.0`，`Login.checkSessionValid()` 返回 `false`。使用
`tools/assets/iphone18.jpg`（800 × 1200）调用：

```text
tb.pft(Bitmap, Map, ImageSearchMtopUtil$a).c()
  -> ImageSearchMtopUtil.h/g/j
  -> tb.u7j.a
  -> MtopBusiness.startRequest
```

运行时选择的 API 为 `mtop.relationrecommend.PailitaoRecommend.recommend`，版本 `1.0`，
`lg4.H1("sy")` 返回 `21834`。App 自行生成 JPEG quality 70、Base64、动态业务参数、签名及网络请求。
位图的 `region` 和 `full_region_size` 均为 `0,800,0,1200`。

发起请求时 `needSession=false`、`needEcode=false`，随后观察到原始响应字节：

```json
{
  "api": "mtop.relationrecommend.PailitaoRecommend.recommend",
  "ret": ["FAIL_SYS_USER_VALIDATE::登陆成功后请点击重试获得查询结果!"],
  "data": {}
}
```

App 显示登录页，业务回调未返回。初版探针因此只报告超时。现通过观察
`MtopResponse.setBytedata` 保存原始 JSON，能在业务回调被中间件接管时返回
`outcome=gateway_rejected`。不修改返回码、登录检查、请求签名或验证处理。

普通整图调用重复得到了同一拒绝；将入口参数设为 `pssource=sy, from=album`，也得到同一拒绝。
这些结果不证明所有设备或入口都要求登录，也不证明签名通过。没有成功商品结果作为对照。

证据（位于忽略目录 `target/`，需自行保留）：

- `target/image-business/result_20261202_100129_764827.json`：原始拒绝、请求标志和 18 秒回调超时。
- `target/image-business/result_20261202_100330_123396.json`：同一拒绝，约 2 秒内返回 `gateway_rejected`。
- `target/image-business/http_result.json`：Java HTTP 接口返回 `success=false`、`gatewayRet=VALIDATION_REQUIRED`。
- `target/image-business/result_20261202_100739_835229.json`：最新版独立探针再次确认同一网关拒绝，未出现脚本异常。
- `target/surefire-reports/com.taobao.search.service.ImageBusinessClientTest.txt`：响应转换测试。

## appId 与旧实现的问题

`32969` 来自 `IrpV2Presenter.smali:12644` 的多目标分支。该分支内层参数是
`imageInfos/imgWidth/imgHeight/imageBase64/scene=multiObject/_sid_=69148/source=crop_digest_card`，
然后调用 `ImageSearchMtopUtil.p()`。

`tb.pft` 普通搜索使用 `strimg/searchimg`，由 `lg4.H1(pssource)` 动态决定外层 appId。
不能把这两条分支拼成同一请求。旧 `ImageSearchService.buildParams()` 将普通图片参数与
多目标参数混合，且使用 `region="full"`、`full_region_size="full"`，未执行真实 JPEG 重编码。
本次新增的 `app-business` 模式让 App 生成参数，避免在没有成功基准时继续猜测。
旧 h5/app/native 参数分支仍需后续修正，本次没有将它们标记为可用。

## 多目标/裁剪结果分支（静态复核）

继续复核 `IrpV2Presenter.smali` 后，确认 `appId=32969` 不是可替换普通整图请求
`appId=21834` 的另一种号码，而是结果页针对“图中摘要/裁剪卡片”触发的独立请求：

1. 结果页先从 `IrpDatasource` 取得区域摘要信息，并排除 `regionScan` 条目。
2. 将有效目标的矩形按当前图片尺寸换算成像素坐标，组成 `imageInfos` JSON 数组；
   每项至少有 `imageId` 和 `region`（`left,right,top,bottom`）。
3. 请求参数另带 `imgWidth`、`imgHeight`、`sversion`、设备 `utd_id`、`debug`、
   `imageBase64`、`scene=multiObject`、`_sid_=69148`、`source=crop_digest_card`。
4. 内层 `params` 序列化后，外层 `appId=32969`，仍调用
   `ImageSearchMtopUtil.p("mtop.relationrecommend.PailitaoRecommend.recommend", "1.0", ...)`。

这说明该分支依赖已有图片搜索结果页及服务端返回的区域摘要数据，不能仅把任意图片
和普通分支的 `region` 参数改写成 `imageInfos` 来等价触发。探针目前只调用 `tb.pft`
整图路径，没有观察或重放 `IrpV2Presenter` 的多目标回调；因此该分支的真实请求、
会话要求及结果均未验证。当前设备前台已回到淘宝 `Welcome`，并且已有状态记录显示
未登录；本轮不从探针伪造结果页上下文，也不尝试构造该分支请求。

静态证据：

- `C:/projects/rea-projects/taobao-re/gradle-project/app/src/main/smali_classes4/com/etao/feimagesearch/newresult/base/IrpV2Presenter.smali`，约 L12160-L12659。
- 同目录 `.../util/ImageSearchMtopUtil.smali`，`p()` 约 L1539-L1644；`j()` 约 L1371-L1537。

下一步若获得本人登录后的有效业务结果，可在 App UI 中进入结果页并观察用户主动选择
摘要/裁剪卡片所产生的请求；只有在该流程自然提供有效 `imageInfos` 时，才适合用探针
记录并比较两条分支。当前没有证据证明该多目标分支能够绕开普通请求遇到的验证。

## 运行

需要已启动的淘宝 App、匹配的 Frida server 与 Python frida 环境。每次使用
`adb devices -l` 获取当前设备 ID；无线 ADB 端口会变化。

```powershell
python tools/image_business_probe.py --device <ADB-ID> --image tools/assets/iphone18.jpg

# 本地桥接服务
python tools/image_business_probe.py --device <ADB-ID> --serve 9193
```

桥接端点：

```text
GET  http://127.0.0.1:9193/health
POST http://127.0.0.1:9193/api/image-search/business
{"imageBase64":"<base64>"}
```

也可传 `imageUrl`。该 URL 构造器路径已按反编译实现，尚未完成真实 URL 搜索验证。
直接探针可以传 `params`；未提供时为 `{"pssource":"sy"}`。
每次调用保存结果 JSON，不保存输入图片的 Base64 或 `utd_id`。

Spring Boot 启动参数：

```text
--mtop.protocol=app-business
--image.business-url=http://127.0.0.1:9193/api/image-search/business
--image.business-timeout-ms=35000
```

原有 `POST /api/image_search` 支持 `imageBase64/imageUrl/imagePath`。
本地路径仍受 `image.allowed-dir` 和 10MB 大小限制。
该模式只支持整图、JPEG quality 70；非空 region 或其他 quality 会明确报错。
App 使用自身的当前会话，HTTP 请求的 token/cookie 不会导入 App。

`app-business` 仅为图片分支增加能力；文本搜索没有对应业务桥接。

## 结果边界与下一步

- `business_success` 要求收到成功业务回调及 `retCode=SUCCESS`，仍需检查真实商品或结果页，不能仅凭此标志验收。
- `gateway_rejected` 表示观察到该图片 API 的失败响应，接口优先返回网关原文。
- `callback_timeout` 表示期限内没有完整业务回调；仅此状态不能推出网络、登录或签名根因。
- 成功数据保留在 `rawData`；只从已知商品列表字段提取 items，不将任意模块数组当成商品。
- 探针一次只运行一个任务。验证期间不要同时从 App UI 发起另一条拍立淘搜索，因为原始响应观察点目前按 API 关联。
- 超时或返回网关拒绝不会取消 App 内已发出的请求；App 登录/验证中间件可能仍等待用户操作。
- 探针加载 Java bridge 时移除了 `require_agent()` 入口，避免附带安装无关的 native hook。

用户本轮选择先验证未登录链路，因此没有发送登录短信，也没有输入或提交验证码。
下一项能够区分“当前会话限制”和“图片业务实现缺失”的实验，是本人在 App 内完成登录后，
以同一图片、同一入口调用两次，并核实商品结果。纯服务端登录复刻及免登录可用方案仍未证实。

## URL 输入分支的单次探针（2026-12-02）

本轮用 `tb.pft(String, RectF, String, Map, listener)` 输入 URL，检查 URL 分支是否
确实以 `searchimg` 进入 App 搜图请求，而不是误走 Bitmap 的 `strimg` 路径。探针状态为
淘宝 `10.69.0`、`sessionValid=false`，调用后约 1.8 秒观察到：

- API/version/appId 仍为 `PailitaoRecommend.recommend` / `1.0` / `21834`。
- 请求含 `searchimg=http://127.0.0.1:8765/iphone18.jpg`，不含图片 Base64 `strimg`；
  `full_region_size` 为 URL 构造器路径给出的 `0,0,0,0`。
- 原始网关响应仍是 `FAIL_SYS_USER_VALIDATE::登陆成功后请点击重试获得查询结果!`、
  `data={}`，`outcome=gateway_rejected`；`needSession=false`、`needEcode=false`。
- 未得到业务回调、商品数据或成功结果页。因此这只验证 URL 被放入 App 请求参数及该次
  网关拒绝，不验证服务端能否读取该 loopback URL，也不证明任意公网 URL 的链路行为。

完整原始探针记录（忽略目录，需自行保留）：
`target/image-business/result_20261202_142030_932259.json`。

实验使用的 `adb reverse tcp:8765` 映射已移除；临时 Python HTTP 服务已停止。

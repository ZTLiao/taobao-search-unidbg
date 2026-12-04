# 淘宝识图：国内外公开方案核验（2026-12-03）

> 记录日期：2026-12-03　|　状态：资料核验
> 一句话结论：国内外公开方案已核验；官方联盟版不等于淘宝原生全站范围。

针对后续明确的“淘宝原生范围、实时搜图”要求，选型以 [实时搜图方案判断](TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md) 为准。
下文“官方优先”以接受联盟商品库范围为前提，不代表联盟版可以满足淘宝原生全站范围。

已检索中文社区、GitHub、英文服务文档与海外社区线索，并下载 **25 份公开文档、源码和元数据**，逐项记录 URL、抓取时间、HTTP 状态和内容哈希。
当前最值得评估的新路线是 **阿里云图像搜索“淘宝联盟版”**：官方明确写明无需自建商品库，已有图片搜索及 Java SDK。
第三方也有可接入合同，但本轮尚未取得可验收的淘宝图片匹配商品；免费网页候选 Fatkun 三次返回空商品。

这里的“核验”分为文档核验、源码核验和本机业务实测；供应商提供的成功样例不计作本机成功。
完整原生网页/App 路线和前次拒绝证据见 [IMAGE_SEARCH_ROUTES.md](IMAGE_SEARCH_ROUTES.md)。

## 方案对照

| 来源 / 方案 | 已核实的内容 | 当前限制 | 对本项目的判断 |
|---|---|---|---|
| 阿里云官方：淘宝联盟版 | 官方图库、`SearchByPic/SearchByUrl/GetProductInfoByIds`、Java 示例 | 审核、实名账号、联盟 PID、AccessKey；图库覆盖及商品 ID 形态须实测 | **官方图库可满足需求时，优先验证** |
| 国内 Onebound：`tglobal` | 有 `upload_img → item_search_img` 上传搜索链及字段说明 | key/secret、接口权限、费用；海外接口与国内原生结果不可假设一致 | 商业供应商候选，可独立适配 |
| 海外 Apify：`dev00/taobao-reverse-image-search` | 图片 URL/Base64 输入，商品 JSON 输出和 API 调用示例 | 未运行；样例为推广链接和非数字商品 ID；性能/价格宣称待验 | 可小样本对比，不作性能背书 |
| 海外 Apify：`apivault_labs/1688-image-search` | 披露通过 Fatkun 公共网页搜图，支持选择淘宝/1688 | 依赖单一上游；明确淘宝丰富详情当前不可用 | 与 Fatkun **不能算独立上游** |
| Fatkun / Fiktu 网页 | 实际上传样图并观察 `POST /api/taobao/search-by-pic` | 三次 HTTP 200 + `success=true`，但商品均为空 | **本轮未通过淘宝取数验收** |
| AiPrice（原 AliPrice） | 网页批量搜图支持淘宝选项；公开 API 合作文章提供 1688 图片上传/搜索 | 未发现该文章给出淘宝图片 API 合同；未登录运行 | 适合人工比对候选，API 能力待确认 |
| GitHub 老淘宝 Selenium 项目 | 2016/2019 年旧页面自动上传、页面源码解析 | 页面元素与当前业务链不同，无本轮成功证据 | 可借鉴正常页面上传思路，不直接移植 |
| GitHub `image_search_products` | 1688 主流程；另有旧淘宝 `WorldTaobao` / `34850` 源码 | 最后推送 2023；没有当前 `46006` 成功证据 | 历史接口线索，不能作为当前修复补丁 |

若业务必须覆盖淘宝全站、提供原生数字 itemId 与完整 SKU，联盟版和推广链接型第三方都需要额外验收，不能仅凭“淘宝搜图”名称选型。

## 阿里云官方联盟版：本轮最重要的新发现

一手资料：

- [产品介绍：什么是淘宝联盟版](https://help.aliyun.com/zh/image-search/user-guide/what-is-image-search-taobao-alliance-edition)
- [开通服务](https://help.aliyun.com/zh/image-search/user-guide/activate-image-search-1)
- [SearchByPic](https://help.aliyun.com/zh/image-search/user-guide/api-imagesearch-2021-05-01-searchbypic)
- [SearchByUrl](https://help.aliyun.com/zh/image-search/user-guide/api-imagesearch-2021-05-01-searchbyurl)
- [Java SDK](https://help.aliyun.com/zh/image-search/user-guide/java-sdk-2)
- [计费说明](https://help.aliyun.com/zh/image-search/user-guide/billing-1)

产品介绍原文：“通过淘宝联盟商品库……您无需再自建商品库”。支持相似商品推荐、推广链接转换、优惠信息关联；
文档称图库覆盖服饰、电器、玩具、书籍等类目。这证明有官方现成图库路线，**不证明与淘宝 App/PC 全站结果一致**。
前次报告仅讨论了需要自建图片库的通用版，覆盖不完整；本轮已修正。

接入顺序：

1. 注册并实名阿里云账号，注册淘宝联盟账号并取得 `mm_账户ID_渠道ID_推广位ID` 格式 PID。
2. 在资格申请页填写企业名称、联系人、手机号等，提交审核；文档没有承诺任何个人账号都能开通。
3. 审核后开通产品，在控制台绑定 PID。
4. 通过有权限的 AccessKey / SDK 调用图片搜索，保存原始响应与请求 ID。

本轮打开资格申请页后进入阿里云登录页，未提交申请，未确认该账号当前是否可获批。
开通文档更新于 2026-07-22，`SearchByPic` 更新于 2026-11-19，Java SDK 页更新于 2026-10-09。
计费页仍写“公测期间免费”，但更新时间是 **2023-07-18**；不能据此承诺当前可免费开通或永久免费，应以当前控制台/协议为准。

接口合同中对项目有用的部分：

| 项目 | 官方文档内容 / 接入注意 |
|---|---|
| 调用环境 | Java 示例 endpoint `imagesearch.cn-shanghai.aliyuncs.com`，region `cn-shanghai` |
| Maven | `com.aliyun:imagesearch20210501:1.2.2`；先独立验证最小依赖，不照抄页面所有其他 SDK 依赖到主项目 |
| 本地图片 | `SearchByPicAdvanceRequest.picContentObject` 使用原始二进制 `InputStream`，调用 `searchByPicAdvance`；已有 Base64 应先解码 |
| URL 图片 | `SearchByUrl`，图片 URL 与本地二进制是不同输入方式 |
| 图片 / 限流 | 图片不超过 4 MB；默认查询 5 QPS |
| 分页 | 请求参数 `Start=0..499`、`Num=1..20`；错误码表另写单次最多 100，文档不一致，初次按 20 以下验证 |
| 默认字段 | `PicUrl,ReservePrice,Title,Url,ZkFinalPrice`；`Fields` 可申请额外字段，如 `ItemId,ShopTitle,SellerId` 等 |
| 返回位置 | `Data.Auctions[].Result`；同级 `RankScore` 为排名分数，不当成“同款概率” |
| 商品身份 | `ItemId` 是 string，样例为非数字字符串；`Url` 是推广链接，不能默认可作为原生数字 ID 调详情 |
| 资格错误 | 文档列出 `InvalidPid`、`NotRegisterBeforeInvoke`、`NoPermission`；成功签名不等于产品授权成功 |

建议以独立 provider 接入，先验证标题、图片、价格、推广链接能否满足需求；若必须补详情，继续验证 `GetProductInfoByIds` 的 ID 合同。
本轮未新增主服务依赖或切换默认 provider，也未调用已认证业务接口。

## GitHub：有代码，但必须分清年代和实际覆盖

| 仓库 | 元数据 `pushed_at`（UTC） | 源码核验 |
|---|---|---|
| [ZiangYan/taobao_image_search](https://github.com/ZiangYan/taobao_image_search) | 2016-04-16 | Python 2 / Selenium；定位 `J_IMGSeachUploadBtn` 上传，等待 `collection-title`，正则抽页面标题 |
| [taylorguo/Call_taobao_image_search](https://github.com/taylorguo/Call_taobao_image_search) | 2019-04-10 | Selenium 点击 `drop-wrapper`，调用 `load_image.exe`，再 `requests.get` 页面并抽 `raw_title/pic_url/view_price`；上传/无返回问题在 README 中已有记录 |
| [Carmenliukang/image_search_products](https://github.com/Carmenliukang/image_search_products) | 2023-02-10 | README 明确主支持 1688；`lib/ali1688/ali1688.py` 另含 `WorldTaobao` 类，旧 `appId=34850`、`pcGraphSearch=true`、`strimg` |
| [hackun666/taobao-picsimilar](https://github.com/hackun666/taobao-picsimilar) | 本轮未以推送时间作判断 | 仓库内容是商业接口说明，要求 `api_key/img_src`，不是可自建的服务源码；样例 `result.itemId=null` |

`pushed_at` 为 GitHub 仓库元数据，不等同于已经审查全部提交或确认作者停止维护。
本轮读取了核心源文件，未运行旧仓库、未执行其二进制，也未对这些仓库完成 issue/全部历史审计。

其中 `WorldTaobao` 与我们当前观察到的 `mtop.relationrecommend.wirelessrecommend.recommend` v2.0 属于相同 API 家族，
是有价值的历史佐证。但其 `34850` 与本轮 PC 原生的 `46006` 不同，代码还删除 Base64 的 `==`，不能照搬为正确图片编码。
当前前端的 `pcSign/random/timestamp`、登录环境仍需按真实页面验证；本轮没有找到已验证能解决当前 `46006/RGV587` 的开源补丁。

## 海外服务：有完整输入输出，仍需用自己的图片验收

[Apify dev00](https://apify.com/dev00/taobao-reverse-image-search) 提供 `imageUrl/imageBase64`、`num/start`，输出 `products`。
公开样例的 `productId` 不是数字，链接为 `s.click.taobao.com`，与推广商品结果形态相近；没有足够证据确定它的具体上游。
页面声称 200–400 ms、全球边缘网络等性能，本轮没有运行验证。页面标价起于 $5/1000 query events，
正文又区别免费账户 $0.10/run 与付费会员 $0.005/query，另有平台计算费；实际试用前需核对账户计费页。

[Apify apivault_labs](https://apify.com/apivault_labs/1688-image-search) 披露搜图通过 **Fatkun public web interface**，
并要求 Apify 身份与 Proxy。它明确写着 **Taobao details currently unavailable**，不能从其丰富的 1688 详情字段推断淘宝也能返回图库、SKU 或库存。
公开说明还指出部分淘宝结果为无法解析原生商品 ID 的推广链接，两个市场共享同一个搜图 provider。
因此购买包装后的 Actor 不一定能解决本轮 Fatkun 的空列表问题；也不能据本机网页空列表断言该 Actor 在所有网络和图片上不可用。

[AiPrice 批量搜图](https://www.aliprice.com/img/search) 可作为人工工具候选。
但其 [API 合作说明](https://www.aliprice.com/independent/detail?article_id=2069&category_id=604) 实际列出的图片接口是 1688 的
`POST /items/imageUpload`、`POST /items/imageSearch`；本轮没有取得公开淘宝图片 API 合同。

另检索了 RapidAPI 和 Reddit。搜索结果出现 `OPEN Taobao 1688` 的 `GET /v1/taobao/img-products`、旧 AliPrice 插件经验帖等线索，
但跳转后的原始页面在本环境未能加载，因此只保留为后续线索，不引用为当前可用性证据。
[JustOneAPI 淘宝目录](https://docs.justoneapi.com/zh/api/taobao-and-tmall/) 本轮列有关键词搜索、详情等，未找到该目录下的图片搜索合同；
导航中的“商品图片搜索 V1”实际指向 1688，不能据此认定支持淘宝图片搜索。

## 免费网页实测：Fatkun 三次空淘宝结果

入口：[Fatkun / Fiktu 搜同款](https://www.fatkun.net/image-search)。
通过正常页面上传本项目 `tools/assets/iphone18.jpg`，并另用网站自带运动鞋示例进行对照：

| 尝试 | 输入 / 操作 | HTTP / `success` | 商品数 | 请求耗时 |
|---|---|---|---:|---:|
| 1 | 样图先走默认 1688，再点“淘宝同款” | 200 / true | 0 | 1125 ms |
| 2 | 打开 `?platform=taobao` 后直接上传同一张样图 | 200 / true | 0 | 288 ms |
| 3 | `?platform=taobao` 页面点击“运动鞋履”示例 | 200 / true | 0 | 841 ms |

均观察到 `POST https://www.fatkun.net/api/taobao/search-by-pic`，响应结构为：

```json
{"success":true,"provider":"taobao-global","imageId":"...","products":[],"data":{"auctions":[]}}
```

页面均显示“暂未找到符合条件的同款商品”。两次样图响应使用相同 imageId，不能将它们解释为两次独立上游检索或据此计算成功率。
`provider` 是服务自身报告的标签，本轮未证实其底层来自何处。

默认 1688 分支曾返回结构化记录，源端报告 `totalRecords=700/pageSize=40`，但首条是驾驶证皮套，与手机样图无关。
这既不能证明图像匹配合格，也不能把 700 写成实际已抓到的商品数。该响应早先只读取了截断片段，稍后完整 body 已不可取，报告按此限制保存。
样图文件名含 `iphone18`，图片本身是苹果手机背面照片，不能根据文件名认定具体型号。

## 中文社区资料的误导点

[腾讯云社区文章：淘宝图片搜索 API 落地实战](https://developer.cloud.tencent.com/article/2756521)
声称使用“官方 TOP `taobao.item_search_img`”，但接入网关是短链并引导联系私人账号，未提供可核实的淘宝开放平台原始接口文档。
社区托管域名不证明接口为腾讯或淘宝官方提供。类似博客可提供关键词，但本轮选型以实际网关、凭据要求、原始文档和响应为准。

国内商业候选优先保留 [Onebound 当前图片搜索文档](https://open.onebound.cn/help/api/tglobal.item_search_img.html) 与
[上传文档](https://open.onebound.cn/help/api/tglobal.upload_img.html)，其上传—搜索链比只有宣传文案的资料更便于联调。
仍缺 key/secret，未取得真实业务返回；商品身份、价格时效、分页与收费边界均未验收。

## 本项目下一步与复现

建议按目标分两条推进：

- **需要可交付的结构化商品数据**：先验证官方联盟版是否能开通及图库是否符合需求；有现成第三方凭据时，并行对比 Onebound 或一个 Apify 候选。
- **需要淘宝原生全站搜图及现有 unidbg 研究**：继续当前 PC 正常会话业务链和真机 App 桥接；本轮公开资料没有提供可直接替代登录/正常业务环境的当前成功补丁。

首批验收统一使用至少 3 张不同类目图片；保留原始响应、来源、时间和请求 ID；人工检查商品图与输入相关性，检查详情链接、商品身份和价格语义。
对一张图片验证第二页，比较去重后 ID，确认实际翻页。空结果应报告为空，不因 HTTP 200 或 `success=true` 算成功。

本轮来源清单：[tools/image_route_sources.json](../tools/image_route_sources.json)。复现公开资料抓取：

```powershell
python tools/research_image_routes.py --direct --targets-file tools/image_route_sources.json --output-dir target/image-routes/web-research-20261203
```

`--direct` 仅对本次 Python 请求忽略代理，不修改全局代理。抓取脚本默认不带任何账户凭据，不运行收费接口。
本机证据目录：`target/image-routes/web-research-20261203/`，包含 `summary.json`、25 份公开资料及 `browser-observation.json`。
观察文件是按浏览器工具结果整理的摘要，未保存 Cookie、认证头或完整 HAR；`target/` 属忽略目录，需本地保留。
重新抓取只更新公开文档，不会自动重放浏览器上传或更新历史观察摘要。

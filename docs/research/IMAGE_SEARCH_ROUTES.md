# 淘宝识图取数路线研究（2026-12-03）

> 记录日期：2026-12-03　|　状态：调研 + 实测
> 一句话结论：PC 网页与第三方取数路线已核验；原生实时搜图以 IMAGE_SEARCH_NATIVE.md 为准。

2026-12-03 更新：App 原生拍立淘已迁入 Java，签名被 acs app 网关接受，当前稳定卡在 `USER_VALIDATE`（登录）。实现见 [原生迁移](IMAGE_SEARCH_NATIVE.md)。

本轮已验证 **PC 网页确实会发出图片搜索业务请求**，并恢复了其输入格式、API 和返回列表位置。
当前未登录浏览器两次均返回验证拒绝，尚未取得可验收的图片匹配商品。
后续国内外检索发现官方“淘宝联盟版”可直接搜索联盟商品库，建议以资格和覆盖验证作为数据交付优先路线；
原生搜图研究继续推进正常网页会话与现有 App 业务桥接。详见 [国内外方案核验](IMAGE_SEARCH_WEB_RESEARCH.md)。暂不把新参数加入服务默认配置。

## 路线选择

| 路线 | 当前证据 | 适合本项目的用途 | 主要依赖 / 优先级 |
|---|---|---|---|
| 阿里云图像搜索淘宝联盟版 | 官方明确无需自建图库；有图片/URL 查询与 Java SDK；未调用业务接口 | 需要结构化淘宝商品时，先确认联盟图库与商品 ID 合同是否满足需求 | 实名账号、资格审核、联盟 PID、AccessKey；**数据交付优先验证** |
| PC 网页“搜同款” + 浏览器会话 | **实测到图片 POST**；已定位 `46006` 和 `strimg`；返回 `RGV587_ERROR` | 先获得一个成功基准，再评估浏览器常驻 worker 与现有 HTTP 服务衔接 | 有效网页登录及正常页面安全环境；**优先 1** |
| 当前 App 完整业务链 | 已有 `app-business` 桥接；旧未登录请求被拒；后续登录观察有本地有效会话记录 | 连回同一真机，复用 `tb.pft.c()` 及 App 自身网络层 | 本轮 `adb devices -l` 无设备；**优先 2** |
| 第三方图片搜索 API | 当前 Onebound `tglobal` 文档可访问；上传、搜索、分页和商品字段有定义 | 若目标是尽快服务化取数，可作为独立数据供应商适配器 | 需用户已有 key/secret、接口权限及实测预算；**有凭据后并行评估** |
| 图像理解 → 多关键词召回 → 视觉重排 | 文本 CDN 三组样本非空；图像理解和重排本轮未执行 | 允许“相似款”的降级能力，搜索结果必须标注来源 | 模型、可靠的候选商品来源、准确率标注；优先 3 |
| 自建商品图片索引 | 阿里云图像搜索文档有创建实例、添加图片及搜索流程 | 有自有 / 已取得商品目录时可用，适合垂直类目 | 先取得并维护商品图库；长期路线 |
| 老 H5 拍立淘入口 | HTTP 200，但内容是介绍页并引导手机淘宝 | 保留历史入口证据 | 当前没有网页搜索业务证据，不优先投入 |

PC/App 优先级按“取得一条可验证的淘宝原生搜图结果”排序，与官方联盟图库的数据交付路线分别评估。若第三方已经有可用授权和预算，商业交付顺序可以提前，
但须先用自己的图片实测，不能根据供应商样例认定成功率、时效或大陆/海外结果一致性。

## PC 网页路线：静态与动态交叉确认

入口：<https://s.taobao.com/search?tab=imgsearch>。本轮页面引用：

- `https://g.alicdn.com/main-search/pc-search-2024/1.8.63/js/main.js`
- `https://g.alicdn.com/main-search/new-search-suggest/2.14.8/bundle.js`

公开代码还原出的主路径：

```text
用户选图 → 前端压缩 / 预览 → 点击图片面板“搜索”
  → 当前页业务动作，或新页面通过 postMessage 接收图片
  → securitySDK.sign({pageFrom, imgFrom})
  → mtop.relationrecommend.wirelessrecommend.recommend v2.0，POST
      data.appId = "46006"
      data.params = JSON.stringify({...页面参数, m:"pc_picture_search", strimg, ...安全参数})
  → 原始 response.data.itemsArray → 页面商品卡片
```

关键区别和实证：

1. `strimg` 的辅助函数明确删除 `/^data:image\/\w+;base64,/` 前缀。
   因而本分支发送图片 Base64；不能直接把公网图片 URL 当作该字段的等价输入。
2. 主页面组装 `page:1,pageSize:60,strimg,ttid,imgFrom,pageFrom`。请求函数另外合并 `m:"pc_picture_search"`、
   `n:"48"` 等页面默认字段；`pageSize=60` 不是服务端保证的返回数量。
3. `securitySDK.sign()` 的返回值合并进内层参数；前端有一秒超时后以空对象继续的降级逻辑。
   本轮动态观察实际包含 `pcSign/random/timestamp`，只保存字段名及签名是否存在。
4. 页面仍使用 H5 MTOP 的 token/签名环境，但网页安全参数、登录态和商品业务成功是不同层面的条件。
   本轮没有验证“只移植 H5 签名到 Java 就能成功”，也没有验证这些字段的具体拒绝原因。
5. `ImageSpaceUploader({appkey:"tblife2_ugc"})` 属于建议组件的 CDN 跳转分支，
   对应先上传再把 `imgSearchUrl` 放进 URL。本轮实测走本地图片的页面业务链，没有必要先调用该上传器。

实际上传项目样图 `tools/assets/iphone18.jpg` 并点击图片面板的“搜索”，共两次：

| 观察项 | 第二次结果 |
|---|---|
| UTC 时间 | `2026-12-03T03:31:05.956Z` |
| 会话 | 页面显示“亲，请登录”；本轮未进行网页登录 |
| API/version/appId | `wirelessrecommend.recommend` / `2.0` / `46006` |
| 图片字段 | `strimgLength=44500`；无 `data:image/...` 前缀 |
| 安全参数 | `pcSign` 存在，另有 `random/timestamp` |
| HTTP | `200` |
| 业务返回 | `RGV587_ERROR::SM::哎哟喂,被挤爆啦,请稍后重试!` |
| 商品结果 | 无商品列表，响应含登录引导 URL |

HTTP 200、存在 `pcSign`、页面进入加载状态均不等于搜图成功。
第一条响应由浏览器网络工具直接读取；工具未保留 POST body，第二条通过页面内只读 XHR 观察取得字段摘要。
上传后需要再点击图片面板的“搜索”；出现预览图本身不会发出搜图业务请求。

可保留浏览器常驻会话并从成功业务响应提取商品，避免现阶段重造网页的所有环境。
后续若接入 Spring Boot，建议沿用 `ImageBusinessClient` 的“业务桥接 → 原始返回保留 → 已知列表提取”模式，
另设 PC provider，不与 Android `21834/32969` 参数混合。浏览器 worker 目前只是设计建议，未实现或验收。

## App 路线：优先补登录后的业务复测

项目已有更接近真实流程的 `tb.pft(Bitmap,...).c()`，普通搜索实测选择
`PailitaoRecommend.recommend` v1.0 / `appId=21834`。
`32969` 属结果页多目标摘要/裁剪分支，依赖有效 `imageInfos`，不作为换一个 appId 就能成功的方案。

[LOGIN_OBSERVATION.md](LOGIN_OBSERVATION.md) 已有后续 `sessionValid=true` 及第二次短信登录成功回调记录；
早期“未登录”探针结论不能覆盖后续状态。本地会话有效也仍需搜图结果验证。本轮无 ADB 设备，无法确认当前会话是否仍有效。

设备接回后执行已有探针，核实回调、原始返回和商品列表：

```powershell
adb devices -l
python tools/image_business_probe.py --device <当前ADB-ID> --image tools/assets/iphone18.jpg
```

只在取得成功业务结果后，才比较网页、App 的商品 ID、图片相关性、分页和字段完整度。

## 第三方取数：上传与搜索分别验收

本轮有效文档为：

- [tglobal.item_search_img](https://open.onebound.cn/help/api/tglobal.item_search_img.html)
- [tglobal.upload_img](https://open.onebound.cn/help/api/tglobal.upload_img.html)

旧 `www.onebound.cn/taobao/...` 页面重定向到首页，旧 `taobao.item_search_img` 文档重定向到 `tglobal.readme`。
因此旧博客中的接口示例需要重新核对。

| 步骤 | 文档约定 | 验证重点 |
|---|---|---|
| 上传非淘宝图片 | `https://api-gw.onebound.cn/tglobal/upload_img`，`imgcode` 为图片 Base64；文档限制 JPG/PNG/WEBP、上限 3 MB | 成功状态及返回 `item.name` 图片 ID 的实际结构；大小限制的具体计量以服务返回为准 |
| 搜图 | `https://api-gw.onebound.cn/tglobal/item_search_img`，`imgid`、`page` | 使用上传结果继续查询，不仅测试供应商自带样图 |
| 认证 | 两个接口均列出必填 `key/secret`；key 要在 URL | 账户是否已开通相应 API、额度及延迟 |
| 商品字段 | 文档列出 `item` 下商品数组、`title/pic_url/price/promotion_price/item_id/sales` 等 | 真实响应与文档是否一致、ID 可否关联详情 |
| 时效 | `cache` 默认 `yes`；文档提供 `yes/no` | 缓存命中、价格采样时间及失败是否计费，需供应商实测/确认 |

文档版本日期为 `2026-11-13`。本轮没有授权凭据，未调用收费接口、注册账号或取得该供应商真实商品响应。
这些是接入合同线索，不是供应商能力背书；上传返回的数字 ID 与搜图文档中的 URL 示例之间仍需实际联调。

## 相似款降级与自建图库

可做一个独立的相似款 provider：图像理解/OCR 提取类目、颜色、品牌和外形 → 组合 3–5 个关键词 →
汇总文本搜索候选并按商品 ID 去重 → 下载候选缩略图 → 用 CLIP/SigLIP 等视觉向量相似度重排。
输出应包含 `source/matchType/retrievedAt` 和分数，不将向量相似度解释为同款概率。

本轮仅复测了已有 watchcat 文本 CDN：

| 查询 | 第一轮条数 | 最新复测条数 |
|---|---:|---:|
| iphone18 | 16 | 16 |
| 连衣裙 | 11 | 16 |
| 白色运动鞋 | 10 | 10 |

这些只是返回的候选记录数量。尚未逐个核实商品真实存在、链接可访问、价格时效和图片相关性；
两轮内容/条数也会变化。不能把该 CDN 当作任意查询全覆盖、稳定分页或实时商品数据源。
本轮没有运行图像模型或视觉重排，不能据此宣称已经实现图片搜索降级。

[阿里云图像搜索概述](https://help.aliyun.com/zh/image-search/getting-started/overview) 的流程是购买/创建实例、添加图片、再搜索。
它适用于自己建立的商品图库。后续核验确认另有官方“淘宝联盟版”，无需自建图库，但检索的是联盟商品库，不能默认覆盖淘宝全站；
开通条件、返回字段和国内外候选见 [IMAGE_SEARCH_WEB_RESEARCH.md](IMAGE_SEARCH_WEB_RESEARCH.md)。
若已有某类商品目录，可离线建向量索引或使用托管图像搜索，再按商品 ID 从已有数据源补详情。

## 本轮交付与复现

公开资料取证脚本只使用 Python 标准库；保存重定向、状态码、内容哈希、公开页面及 JS 上下文：

```powershell
python tools/research_image_routes.py --direct --check-watchcat
# 不联网，从已保存页面重新提取关键上下文
python tools/research_image_routes.py --analyze-only --output-dir target/image-routes/20261203-112949
node --check tools/browser/pc_image_observer.js
node tools/browser/test_pc_image_observer.cjs
```

`--direct` 仅对本次 urllib 探测忽略代理环境；不修改系统代理。bundle 版本固定为本轮取证版本，
未来页面升级需核对新 script URL；`pc-evidence.json` 中 `found=false` 表示对应标记需要重新定位。

浏览器观察脚本：[tools/browser/pc_image_observer.js](../tools/browser/pc_image_observer.js)。
在淘宝搜索页开发者工具控制台安装后，通过页面正常选图并点击搜图，再运行：

```javascript
__pcImageObserver.report()
// Chrome DevTools 导出：copy(JSON.stringify(__pcImageObserver.report(), null, 2))
// 停止观察：__pcImageObserver.stop()
```

脚本观察当前 XHR 分支、限定 `appId=46006`，最多保留 20 条摘要；不发起额外请求，不保存 Cookie、
签名值、输入 Base64 或跳转 URL 查询参数。返回商品 URL 也只保留 origin/path，商品 ID 单独保留；
原始响应中的字段将来可能变化。页面升级改用 fetch 时需要扩展观察器，不能用“没有记录”推断没有请求。

最新证据在 `target/image-routes/20261203-112949/`（忽略目录，需本地保留）：

- `summary.json`、公开 HTML/JS：本轮完整公开取证与文本样本。
- `pc-evidence.json`：静态代码上下文及字符偏移。
- `browser-observation.json`：根据工具结果整理的脱敏实测摘要，非原始 HAR。
- `aliyun-workflow.png`：阿里云概述页的流程图，确认先图片入库、再相似图片查询。

下一阶段验收标准：至少 3 张不同类目图片；每张均有成功业务返回、非空商品 ID/标题/图片、
可检查的详情链接及人工相关性判断；对其中一张再验第二页并按 ID 比较是否实际翻页。
记录成功率、耗时、验证失败类型和可见价格来源，不把 HTTP 成功或空列表包装为已打通。

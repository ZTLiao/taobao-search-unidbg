# 本地商品识图：运行与验收

> 记录日期：2026-12-03　|　状态：已实现 + 端到端实测
> 一句话结论：本地 181 张淘宝快照图库识图已打通，但不覆盖全站实时结果。

2026-12-03 已完成真实图片 → 视觉向量 → 商品排序 → Java API → 上传页面的端到端验证。
最初种子图库有 191 张商品图，来自 15 个关键词的淘宝公开 watchcat 快照。
按淘宝商品来源和详情链接校验后，当前可检索 **181 张**；另外 10 条缺少详情链接，已排除。
只接收 `cdn-watchcat.s.taobao.com` 的记录、`a.m.taobao.com` 的源商品链接和
阿里图片 CDN 的商品图，返回链接统一为 `item.taobao.com`，结果标记 `marketplace=taobao`。
此约束在采集与索引加载阶段执行；不接入其他购物网站的商品。
检索时只使用图片像素，不把图片文件名或关键词传入搜索。

## 直接使用

本机准备完成后，PowerShell 在项目根目录运行：

```powershell
.\tools\start_visual_search.ps1
```

打开 <http://127.0.0.1:9095/image-search.html>，选择图片并点击“开始识图”。
启动脚本使用 Java 端口 9095 和 Python 端口 9194，均绑定回环地址；可用
`-Port 9096 -VisualPort 9196` 指定其他端口。端口已占用时会提示，不会终止其他进程。
脚本先编译 Java 并等待视觉服务就绪，再启动网页服务；Ctrl+C 退出时清理它创建的 Python 子进程。

默认 `image.provider=mtop` 保留原有运行方式。启动脚本通过命令行选择
`--image.provider=local-visual`，不需要淘宝账号、ADB 设备或 API 密钥。

## 首次准备或重建

要求 Python 3.10+（本机实测 3.11.9）、JDK 8+、约 2GB 可用磁盘空间；CPU 可运行。

```powershell
python -m pip install -r tools/requirements-visual.txt
python tools/prepare_visual_model.py
python tools/visual_image_search.py --build
.\tools\start_visual_search.ps1
```

模型权重约 756MB。下载脚本固定模型 revision、校验 SHA-256，支持中断续传；
仅加载权重，不下载执行模型仓库代码。模型为
[Chinese-CLIP ViT-B/16](https://modelscope.cn/models/iic/multi-modal_clip-vit-base-patch16_zh)，
模型卡标注 Apache License 2.0；视觉编码器按 CLIP 架构实现。

采集与下载仅在准备阶段联网；每次检索计算在本机完成。
页面显示商品图会从 AliCDN 加载图片。网络请求使用系统证书库，并仅在脚本的 HTTP session
中忽略环境代理，不更改系统代理设置。

数据位于 `target/visual-search/`，不进入 Git。**不要执行 `mvn clean` 后直接启动**：
clean 会删除模型、图库、索引和验收证据，需要重新准备。更新 `QUERIES` 后运行 `--build`
可以扩展种子类目；重建后需重启 Python 服务才能加载新索引。重建前应先停止服务并保留旧数据。

## API

`POST http://127.0.0.1:9095/api/image_search`，JSON 请求体：

```json
{"imageBase64":"data:image/jpeg;base64,..."}
```

也接受纯 Base64，或由 `image.allowed-dir` 允许目录内的 `imagePath`。
本地视觉 provider 不接受 `imageUrl` 和局部 `region`，需先下载或裁剪后上传。
图片上限 10MB、2500 万像素。返回统一的 `ApiResponse`，主要字段：

| 字段 | 含义 |
|---|---|
| `signBackend` | `local-chinese-clip`，标明使用本地视觉服务 |
| `items[].title / price / picUrl` | 商品快照标题、价格、图片 |
| `items[].itemId / auctionURL` | 从源 `auctionURL` 解析的商品 ID 和去掉会话参数的链接 |
| `items[].sourceRecordId` | 原 `uniqpid`，不作为淘宝商品 ID |
| `items[].visualScore` | 归一化向量余弦相似度，不是同款概率 |
| `items[].source / sourceUrl / retrievedAt` | 来源和本次采集时间，非源快照生成时间 |
| `rawData.catalogSize / scope` | 本次检索图库大小和范围 |

每次最多返回 10 个候选，当前没有经过准确率标定的拒识阈值。
图库外或无商品图片也可能返回不相关候选，不能仅以 `success=true` 判断识图正确。
空结果、服务错误会返回失败；源响应内的原始会话和跟踪参数不会随商品项返回。

## 实测证据

```powershell
python tools/verify_visual_search.py
python -m unittest discover -s tools -p test_visual_source.py
# 服务启动后同时检查 Java API 和错误输入：
python tools/verify_visual_search.py --api-url http://127.0.0.1:9095/api/image_search
tools/maven/bin/mvn.cmd -q '-Dtest=VisualImageClientTest,ImageBusinessClientTest' test
```

| 用例 | 观察结果 | 证据边界 |
|---|---|---|
| 项目 `iphone18.jpg`，检索未传文件名 | 前列均为苹果手机；首项快照标题“苹果iPhone 18 Pro 256GB 国行全新未激活”，余弦 0.831754 | 标题来自源数据，不能用它认定输入图片型号 |
| 鞋、裙、杯子缩放、填边、JPEG 压缩 | 原商品均进入前五 | 验证变换后回查，不代表独立图片准确率 |
| 鞋、裙、杯子从候选中排除查询商品及余弦 ≥0.98 的近重复图 | 第一名分别为其他老爹鞋、连衣裙、保温杯 | 小样本跨商品相关性检查，不是完整评测集 |
| 浏览器选图并点击识图 | 10 张卡片，10 张结果商品图均加载成功 | 实际经过 Java API 和 Python 服务 |
| Java API 手机请求 | HTTP 200、10 项；本机一次预热后约 0.172 秒 | 单次 CPU 测量，非性能承诺 |

本地证据：`target/visual-search/iphone-result.json`、`java-api-result.json`、
`java-api-errors.json`、`verification.json`、`verification.jpg`。这些文件包含实际响应与输入/前五名对照图。
Java 测试还覆盖服务 HTTP 错误、假成功空列表以及范围和分数字段保留。

淘宝详情链接的匿名浏览实测跳转登录，未核验商品当前在售、价格、库存或商家真实性。
源价格可能过期、对应某个 SKU 或不完整，页面按快照展示。

## 范围

这套实现完成的是**已有图库内的淘宝商品外观相似检索**。181 张可检索图片无法覆盖淘宝全站，
也不能保证任意商品同款命中。图片可直接上传体验；扩大实际业务覆盖需要持续入库商品及其图片。
原生淘宝、AiPrice 等路线的限制见 [路线研究](IMAGE_SEARCH_WEB_RESEARCH.md)。

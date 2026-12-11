# 文档索引与规范

> 记录日期：2026-12-04　|　状态：文档索引（持续维护）
> 一句话结论：收录 20 篇主题文档的分类、状态术语与写作约定；新增文档须同步加入本索引与根目录 README。

本目录收录项目的逆向分析、实现说明、实测记录与调研结论。根目录 [`README.md`](../README.md) 是工程总览；本文是文档层的导航与写作约定。

## 一、文档分类

按性质分为四类，文件名前缀即类别：

| 前缀 | 类别 | 含义 | 示例 |
|---|---|---|---|
| `CHAIN_` / `HOOK_` / `UNIDBG_` / `XSGEXT_` | 逆向与研究 | 链路分析、补环境日志、方法说明、二进制格式 | `CHAIN_ANALYSIS.md`、`HOOK_GUIDE.md`、`XSGEXT_ANALYSIS.md` |
| `TOKEN_` / `DEVICE_` | 核心机制 | 签名握手、设备身份等可复用机制 | `TOKEN_HANDSHAKE.md`、`DEVICE_PROFILE.md` |
| `IMAGE_` / `LOCAL_VISUAL_` | 搜索实现 | 图搜链路、取数路线、本地识图 | `IMAGE_SEARCH_NATIVE.md` |
| `LOGIN_` / `OVERSEAS_` / `MAINLAND_` / `TAOBAO_` | 会话与实测 | 登录流程、号码与供应商实测 | `LOGIN_SERVER_PORT.md`、`MAINLAND_SMS_LOGIN.md` |

## 二、文档清单（20 篇）

### 核心机制（先看这些）
| 文档 | 主题 | 状态 |
|---|---|---|
| [`TOKEN_HANDSHAKE.md`](TOKEN_HANDSHAKE.md) | 两套签名体系、有效 token 握手、排错表 | 已验证 |
| [`DEVICE_PROFILE.md`](DEVICE_PROFILE.md) | 模拟设备身份统一配置、生成与优先级 | 现行配置 |
| [`UNIDBG_REAL_DEVICE_GAP.md`](UNIDBG_REAL_DEVICE_GAP.md) | unidbg 与真机的差异、补环境方案、摸索方法 | 方法论 |
| [`UNIDBG_REAL_DEVICE_HARDENING.md`](UNIDBG_REAL_DEVICE_HARDENING.md) | 可定制 unidbg fork、环境审计与同源属性基线 | 实现记录（2026-12-05） |

### 逆向与研究日志
| 文档 | 主题 | 状态 |
|---|---|---|
| [`CHAIN_ANALYSIS.md`](CHAIN_ANALYSIS.md) | 首页搜索 / 拍立淘 smali 链路逆向 | 静态分析 |
| [`HOOK_GUIDE.md`](HOOK_GUIDE.md) | unidbg 补环境完整研究日志（§28、§44 为当前结论） | 历史记录，结论仍有效 |
| [`XSGEXT_ANALYSIS.md`](XSGEXT_ANALYSIS.md) | x-sgext 二进制格式、数据来源与追踪计划 | 二进制分析 + 追踪方案（2026-12-04） |

### 搜索实现与取数
| 文档 | 主题 | 状态 |
|---|---|---|
| [`IMAGE_SEARCH_NATIVE.md`](IMAGE_SEARCH_NATIVE.md) | 原生拍立淘请求契约、服务端实现、在线验收 | 已实现 + 在线探测 |
| [`LOCAL_VISUAL_SEARCH.md`](LOCAL_VISUAL_SEARCH.md) | 本地淘宝快照图库识图、来源校验、启动与验收 | 已实现 + 端到端实测 |
| [`TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md`](TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md) | 原生实时搜图方案判断与落地路径 | 方案决策，验收未完成 |
| [`IMAGE_SEARCH_ROUTES.md`](IMAGE_SEARCH_ROUTES.md) | PC 网页搜图实测、第三方接口与相似款路线取舍 | 调研 + 实测 |
| [`IMAGE_SEARCH_WEB_RESEARCH.md`](IMAGE_SEARCH_WEB_RESEARCH.md) | 国内外公开方案、官方联盟版、GitHub 源码核验 | 资料核验 + 网页实测 |
| [`IMAGE_BUSINESS_PROBE.md`](IMAGE_BUSINESS_PROBE.md) | App 图片业务链验证与 callback 语义 | 实测记录，未验收商品结果 |

### 登录与会话
| 文档 | 主题 | 状态 |
|---|---|---|
| [`LOGIN_CALL_CHAIN.md`](LOGIN_CALL_CHAIN.md) | 短信登录调用链定位与服务端复刻状态 | 静态 + 动态 |
| [`LOGIN_SERVER_PORT.md`](LOGIN_SERVER_PORT.md) | App 登录迁移服务端的分层方案与真机原生栈验收 | 执行记录 |
| [`LOGIN_OBSERVATION.md`](LOGIN_OBSERVATION.md) | 本人真机登录只读观察记录 | 观察记录 |
| [`OVERSEAS_EMAIL_LOGIN.md`](OVERSEAS_EMAIL_LOGIN.md) | 海外版 / 邮箱登录实测 | 实测，未取得会话 |
| [`OVERSEAS_SMS_LOGIN.md`](OVERSEAS_SMS_LOGIN.md) | 海外手机号发码实测（地区未开放） | 实测，未取得会话 |
| [`MAINLAND_SMS_LOGIN.md`](MAINLAND_SMS_LOGIN.md) | 中国大陆号码发码与滑块验证实测 | 实测，发码成功未登录 |
| [`TAOBAO_NUMBER_PROVIDERS.md`](TAOBAO_NUMBER_PROVIDERS.md) | 测试号码供应商核验 | 调研 |

## 三、写作约定

1. **标题**：每篇以单个 `#` 一级标题开头，不使用多个一级标题。
2. **状态标注**：标题下用引用块写明「日期 + 结论状态」，让读者一眼判断时效性。示例：
   ```
   > 记录日期：2026-12-03　|　状态：已验证 / 调研中 / 历史记录
   > 一句话结论：……
   ```
3. **日期**：正文内出现的时间统一 `YYYY-MM-DD`；证据文件名中的时间戳保留原样。
4. **路径**：仓库内路径一律用反引号包裹，且相对仓库根（如 `target/real-device/`）；跨目录引用用相对 Markdown 链接。
5. **验证状态**：结论区分「已验证」「推断」「未验收」，分别记录网关响应、商品数据和签名检测结果。
6. **敏感信息**：真实手机号、验证码、Cookie、设备 token 一律脱敏；原始凭据只留在 `target/` 忽略目录，不写进文档。
7. **脚本引用**：引用 `tools/` 脚本前确认文件仍存在；一次性探针的历史记载保留，但不表示当前可用。
8. **交叉链接**：提到同类主题时链接到对应文档，避免复制结论造成多处不一致。

## 四、状态术语

| 状态 | 含义 |
|---|---|
| 已验证 | 有本地测试或真机实测证据，结论可复现 |
| 现行配置 | 描述当前代码/配置的实际状态 |
| 执行记录 | 记录某轮修改与观察，结论受时间限制 |
| 实测记录 | 真机/网关实测，附带验证状态 |
| 调研 | 外部资料核验，未在本项目验证 |
| 历史记录 | 研究日志，结论仍有效但部分引用的脚本已清理 |
| 二进制分析 | 对抓取样本的格式还原与来源判定，附离线工具 |
| 方案决策 | 判断与建议，尚未完成验收 |

## 五、维护检查清单

新增或修改文档时确认：

- [ ] 文件名的类别前缀与内容一致
- [ ] 标题下有日期与状态标注
- [ ] 结论明确区分已验证 / 推断 / 未验收
- [ ] 仓库内路径用反引号，跨文档引用用相对链接
- [ ] 无真实手机号、Cookie、token 等敏感信息
- [ ] 已加入本文索引与根目录 README 的文档索引表
- [ ] `grep` 检查引用的脚本/探针文件仍存在

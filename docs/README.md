# 文档总索引

本目录按「**最终规格 → 系统架构 → 研究报告 → 专项推导 → 历史研究日志**」五层组织。
所有主线结论以 [`../README.md`](../README.md)、[`algorithms/FOUR_HEADERS_SPEC.md`](algorithms/FOUR_HEADERS_SPEC.md)
与 [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md) 为准；`research/` 为阶段性过程记录，存在历史术语与已被后续实验证伪的假说，阅读时请注意每篇标注的状态。

## 一、总览与入口

| 文档 | 定位 | 状态 |
|---|---|---|
| [`../README.md`](../README.md) | 项目总览、验收判据、快速开始、工具清单 | **现行生产** |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 系统架构、模块职责、HTTP API 全表、部署与运维 | **现行生产** |
| [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md) | 学术级研究报告：方法、形式化推导、A/B 实验、结果与局限 | **最终归档** |
| [`../deploy/README.md`](../deploy/README.md) | Docker / Kubernetes 部署与 k8s 清单说明 | **现行生产** |
| [`../CONTRIBUTING.md`](../CONTRIBUTING.md) | 开发、验证与文档写作约定 | **现行生产** |

## 二、四头算法（主线规格与专项推导）

| 文档 | 内容 | 状态 |
|---|---|---|
| [`algorithms/FOUR_HEADERS_SPEC.md`](algorithms/FOUR_HEADERS_SPEC.md) | **四头统一规格**：70102 契约、22 槽 `a1`、`c434`、各头明细、页面上下文、H3 通道、失败模式 | **最终规格** |
| [`algorithms/X_SIGN.md`](algorithms/X_SIGN.md) | `x-sign`：`a1` 22 槽、`APPENDED`、`c434`、PROG/TBL/OUT/XTMPL、`setPreferredUmt` | 已更新至 209B 链路 |
| [`algorithms/X_SGEXT.md`](algorithms/X_SGEXT.md) | `x-sgext`：2 字节 XOR、`body_key=(k0^0x12,k1^0x12)`、550B `_N_` 字段表、三类 fidelity 补丁 | 已更新至 209B 链路 |
| [`algorithms/X_MINI_WUA.md`](algorithms/X_MINI_WUA.md) | `x-mini-wua`：101→209B 长短协议、112B M1g、`key20` 硬件派生、原生 AVMP、H3 登录与图搜闭环（§0、§5.16–§5.27） | **核心推导，已收敛** |
| [`algorithms/X_UMT.md`](algorithms/X_UMT.md) | `x-umt`：`preferredUmt`、22302、SG_NET 服务端 `ck` 采纳链、22301 证伪 | 已更新至 209B 链路 |
| [`algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md`](algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md) | 四头排查全过程复盘：时间线、假说—实验—证伪总表、方法论与复现清单 | 历史复盘（含短 wua 阶段结论） |

## 三、历史研究日志（`research/`）

按主题分组，供溯源与复盘；其中被后续实验证伪的结论已在对应位置标注或由 `algorithms/` 覆盖。

### 3.1 设备画像与 unidbg 补环境

| 文档 | 内容 |
|---|---|
| [`research/DEVICE_PROFILE.md`](research/DEVICE_PROFILE.md) | 模拟设备身份配置与生成 |
| [`research/UNIDBG_REAL_DEVICE_GAP.md`](research/UNIDBG_REAL_DEVICE_GAP.md) | unidbg 与真机差异、补环境方法论 |
| [`research/UNIDBG_REAL_DEVICE_HARDENING.md`](research/UNIDBG_REAL_DEVICE_HARDENING.md) | unidbg fork、环境审计与同源属性基线 |
| [`research/TOKEN_HANDSHAKE.md`](research/TOKEN_HANDSHAKE.md) | 签名握手与排错 |
| [`research/CHAIN_ANALYSIS.md`](research/CHAIN_ANALYSIS.md) | 早期调用链分析 |

### 3.2 `x-sign` / `x-sgext` 专项追踪

| 文档 | 内容 |
|---|---|
| [`research/XSIGN_PURE_SOURCE_TRIAGE.md`](research/XSIGN_PURE_SOURCE_TRIAGE.md) | `x-sign` 源码级还原与 PROG 资产抽取 |
| [`research/XSGEXT_ANALYSIS.md`](research/XSGEXT_ANALYSIS.md) | `x-sgext` 完整追踪日志（续一~续九十八） |
| [`research/XSGEXT_MISSING_FIELDS_FIX.md`](research/XSGEXT_MISSING_FIELDS_FIX.md) | 550B `_N_` 字段表缺失定位与修复 |
| [`research/XSGEXT_SERVER_FIX_VERIFICATION.md`](research/XSGEXT_SERVER_FIX_VERIFICATION.md) | 字段表修复后的网关验证 |

### 3.3 登录链路与风控排查

| 文档 | 内容 |
|---|---|
| [`research/LOGIN_CALL_CHAIN.md`](research/LOGIN_CALL_CHAIN.md) | 客户端短信登录调用链 |
| [`research/LOGIN_OBSERVATION.md`](research/LOGIN_OBSERVATION.md) | 登录形态观察记录 |
| [`research/LOGIN_SERVER_PORT.md`](research/LOGIN_SERVER_PORT.md) | 登录服务端口与协议模式 |
| [`research/LOGIN_419_PLAN.md`](research/LOGIN_419_PLAN.md) | 419 排查计划与阶段性实验（含已被证伪的假说） |
| [`research/MAINLAND_SMS_LOGIN.md`](research/MAINLAND_SMS_LOGIN.md) | 中国大陆短信通道调研 |
| [`research/OVERSEAS_SMS_LOGIN.md`](research/OVERSEAS_SMS_LOGIN.md) | 海外短信通道调研 |
| [`research/OVERSEAS_EMAIL_LOGIN.md`](research/OVERSEAS_EMAIL_LOGIN.md) | 海外邮箱登录调研 |
| [`research/TAOBAO_NUMBER_PROVIDERS.md`](research/TAOBAO_NUMBER_PROVIDERS.md) | 公开接码平台调研（号码已脱敏） |
| [`research/HOOK_GUIDE.md`](research/HOOK_GUIDE.md) | Frida / unidbg Hook 手册与实验记录 |

### 3.4 图搜 / 商品业务链

| 文档 | 内容 |
|---|---|
| [`research/IMAGE_SEARCH_ROUTES.md`](research/IMAGE_SEARCH_ROUTES.md) | 图搜接口路径调研 |
| [`research/IMAGE_SEARCH_NATIVE.md`](research/IMAGE_SEARCH_NATIVE.md) | 原生拍立淘栈分析 |
| [`research/IMAGE_SEARCH_WEB_RESEARCH.md`](research/IMAGE_SEARCH_WEB_RESEARCH.md) | Web 图搜调研 |
| [`research/IMAGE_BUSINESS_PROBE.md`](research/IMAGE_BUSINESS_PROBE.md) | 图片业务探针 |
| [`research/TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md`](research/TAOBAO_LIVE_IMAGE_SEARCH_DECISION.md) | 实况图搜决策记录 |
| [`research/LOCAL_VISUAL_SEARCH.md`](research/LOCAL_VISUAL_SEARCH.md) | 本地视觉兜底检索 |

## 四、推荐阅读路径

1. **快速理解最终系统**：`../README.md` → `ARCHITECTURE.md` → `algorithms/FOUR_HEADERS_SPEC.md` §0–§5。
2. **复现 209B 长 wua 推导**：`algorithms/X_MINI_WUA.md` §0 → §5.16–§5.24 → `RESEARCH_REPORT.md` §5–§7。
3. **排查登录 / 图搜失败**：`algorithms/FOUR_HEADERS_SPEC.md` §7 失败模式表 → `algorithms/X_MINI_WUA.md` §5.25–§5.27 → `../deploy/README.md` 验收判据。
4. **容器化部署**：`../deploy/README.md` → `deploy/k8s/01-configmap.yaml` → `deploy/Dockerfile`。
5. **了解走过的弯路**：`algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md` → `RESEARCH_REPORT.md` §8 方法论反思。

## 五、写作与脱敏约定

1. 每篇以单个 `#` 一级标题开头，标题下用引用块写明状态与验收判据。
2. 唯一验收判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + 真实 `smsSid` / 真实商品条目；
   `EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` / `PRELOGIN_REJECTED` 均不算通过。
3. 不提交真机身份、真机 `build.prop`、QUIC ticket/token、Cookie 或明文手机号；
   需要填写手机号的位置统一使用 `<手机号>` 占位符或 `LOGIN_PHONE` 环境变量。
4. 新增实验结论时，必须标注**单变量 A/B** 条件与目录产物路径，避免把相关性误写为因果。

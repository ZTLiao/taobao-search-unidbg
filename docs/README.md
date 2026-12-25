# 文档索引

本目录分为「四头算法文档」与「历史研究日志」两部分：

## 四头算法（主线交付）

| 文档 | 内容 |
|---|---|
| [`algorithms/X_SIGN.md`](algorithms/X_SIGN.md) | `a1` 22 槽、`APPENDED`、`c434`、PROG/TBL/OUT/XTMPL、70102 现场同源调用 |
| [`algorithms/X_SGEXT.md`](algorithms/X_SGEXT.md) | 2 字节 XOR 编码、`body_key=(k0^0x12,k1^0x12)`、550B `_N_` 字段表、AVMP 坐标与 fidelity 补丁 |
| [`algorithms/X_MINI_WUA.md`](algorithms/X_MINI_WUA.md) | 101B 短 wua 生成链、与 `data.riskControlInfo.wua` 的区别、261B 长 wua 边界 |
| [`algorithms/X_UMT.md`](algorithms/X_UMT.md) | `preferredUmt`、22302 回调、SG_NET 服务端 ck 采纳链、独立 native token 边界 |
| [`algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md`](algorithms/FOUR_HEADERS_RESEARCH_JOURNEY.md) | **四头算法排查全过程复盘**：时间线、假说—实验—证伪总表、正确摸索方法论、最终架构、复现清单 |

## 工程与设备

| 文档 | 内容 |
|---|---|
| [`research/DEVICE_PROFILE.md`](research/DEVICE_PROFILE.md) | 模拟设备身份配置与生成 |
| [`research/TOKEN_HANDSHAKE.md`](research/TOKEN_HANDSHAKE.md) | 签名握手与排错 |
| [`research/UNIDBG_REAL_DEVICE_GAP.md`](research/UNIDBG_REAL_DEVICE_GAP.md) | unidbg 与真机差异、补环境方法论 |
| [`research/UNIDBG_REAL_DEVICE_HARDENING.md`](research/UNIDBG_REAL_DEVICE_HARDENING.md) | unidbg fork、环境审计与同源属性基线 |

## 历史研究日志

`research/` 下其他文档为逆向过程中的阶段性记录（链路分析、补环境、图搜调研、风控排查等），仅供溯源参考；其中真机身份、手机号、短信 sid 等已脱敏。当前主线结论以根目录 [`README.md`](../README.md) 与 `algorithms/` 为准。

## 写作约定

1. 每篇以单个 `#` 一级标题开头。
2. 标题下用引用块写明状态与验收判据；`EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` 均不算通过，唯一判据是 `SUCCESS + smsSid + 有效会话`。
3. 不提交真机身份、真机 build.prop、QUIC ticket/token 或真机截图。

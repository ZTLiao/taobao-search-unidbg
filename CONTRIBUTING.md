# Contributing

欢迎提交协议还原、补环境、部署与文档改进。为保证主线始终可复现，请遵守以下约定：

## 1. 验收口径

- 唯一通过判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + 真实 `smsSid` / 真实商品条目 + 有效会话。
- `EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` / `PRELOGIN_REJECTED` 均不算通过；
  「419 表示签名已通过」是已废弃的旧口径。
- 设备身份必须纯服务端模拟（在线 `repTg/dt` 注册 + 硬件派生 key20）；
  严禁复用真机运行态文件、真机 `build.prop`、真机 QUIC ticket/token 或真机抓包头。
- 实验结论必须标注**单变量 A/B** 条件与产物路径，避免把相关性误写为因果。

## 2. 提交前检查

```bash
mvn -o -B test
python -m py_compile tools/*.py tools/xsign/*.py
python tools/verify_pure_server_pipeline.py 3 <手机号>
kubectl kustomize deploy/k8s          # 若修改 deploy/
```

若修改四头任一算法，请同步更新：

- [`docs/algorithms/FOUR_HEADERS_SPEC.md`](docs/algorithms/FOUR_HEADERS_SPEC.md)（统一规格）
- 对应专项文档 `X_SIGN.md` / `X_SGEXT.md` / `X_MINI_WUA.md` / `X_UMT.md`
- 说明 `APPENDED` / `c434` 的同源影响与 70102 `extendParas` 页面上下文约束

## 3. 敏感信息与脱敏

- 不要提交真实手机号、验证码、Cookie、短信 sid、真机设备 ID、真机系统属性、QUIC 会话票据或真机截图。
- 需要填写手机号的位置统一使用 `<手机号>` 占位符或 `LOGIN_PHONE` 环境变量，不要硬编码任何 11 位号码。
- 登录授权缓存仅保存在 `config/login-auth/`（`.gitignore`）或 k8s PVC；
  短时效 `x5secdata` 等挑战票据绝不落盘。
- 研究夹具需先脱敏（见 `config/smssend-template.json`、`tools/verify_pure_server_pipeline.py` 的泄漏检测）。

## 4. 一次性脚本与文档

- 临时诊断/逆向探针不要进入主线；如确需归档，在 `docs/research/` 写文字结论，不保留失效脚本。
- 文档结构、状态标注与阅读路径见 [`docs/README.md`](docs/README.md)；
  写作约定见该文档「五、写作与脱敏约定」。

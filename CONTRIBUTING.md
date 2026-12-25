# Contributing

欢迎提交协议还原、补环境与文档改进。为保证主线始终可复现，请遵守以下约定：

## 验收口径

- 唯一通过判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` + 有效会话。
- `EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` 均不算通过。
- 参数必须全新未使用过；严禁复用真机身份、真机 `build.prop`、真机 QUIC ticket/token 或真机抓包头。

## 提交前检查

```bash
mvn -q -DskipTests test-compile
python -m py_compile tools/*.py tools/xsign/*.py
python tools/verify_pure_server_pipeline.py 3 18819343562
CP="target/classes;target/test-classes;$(tr ':' ';' < target/cp.txt)"
java -cp "$CP" org.junit.runner.JUnitCore com.taobao.search.sign.XsignProgSignerTest
```

若修改四头任一算法，请同步更新 `docs/algorithms/` 中对应文档，并说明 `APPENDED` / `c434` 的同源影响。

## 敏感信息

不要提交真实手机号、验证码、Cookie、真机设备 ID、真机系统属性、QUIC 会话票据或真机截图。研究夹具需先脱敏（见 `config/smssend-template.json`、`tools/verify_pure_server_pipeline.py` 的哈希黑名单检测）。

## 一次性脚本

临时诊断/逆向探针不要进入主线；如确需归档，放入 `docs/research/` 作为文字结论，不保留失效脚本。

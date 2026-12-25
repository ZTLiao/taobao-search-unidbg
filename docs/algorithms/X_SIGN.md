# `x-sign` 算法与生成链路

> 状态：**已还原并通过真实网关验收**。生产路径为 unidbg 内 `doCommandNative(70102)` 现场同源四头；另有一条文章式纯算 PROG 资产路径（`XsignProgSigner`），可在固定静态态下脱离 native 直接生成 `x-sign`。
> 唯一验收判据：`x-retcode=SUCCESS` + `x-aserver-sret=SUCCESS` + `smsSid` + 有效会话。`EXPIRED` / `419` / `14100` / `FAIL_SYS_ILEGEL_SIGN` 均不作为通过证据。

## 1. 输入构造（a1 / 70102 INPUT）

`SignContext.buildInput(appKey, dataMd5, t, api, version)` 按 `&` 拼接 22 个字段，前 120 字符实测形态：

```text
<utdid>&&&21646297&<md5(data)>&<t>&mtop.alibaba.havana.login.smssend&1.0&&<ttid>&<deviceId>&&&&&&&&
```

| 槽 | 字段 | 说明 |
|---|---|---|
| 0 | `utdid` | 与 HTTP `x-utdid`、data `loginInfo.utdid` 严格同源 |
| 1 | `uid` | 游客态为空 |
| 2 | `reqbiz-ext` | 空 |
| 3 | `appKey` | `21646297` |
| 4 | `md5(data)` | 本次 HTTP body 中 `data` 的 UTF-8 MD5（32 位小写 hex） |
| 5 | `t` | 秒级时间戳，与 `x-t` 一致 |
| 6 | `api` | 如 `mtop.alibaba.havana.login.smssend` |
| 7 | `v` | `1.0` |
| 8 | `sid` | 空 |
| 9 | `ttid` | 如 `231200@taobao_android_10.69.0` |
| 10 | `deviceId` | 与 `x-devid`、data `loginInfo.deviceId` 同源 |
| 11–12 | `lat` / `lng` | 空 |
| 13 | `extdata` | `openappkey=DEFAULT_AUTH` |
| 14 | `x-features` | `27` |
| 15–21 | 保留空位 | 7 个空槽 |

`SecurityGuardEngine.sign()` 在调用前先执行 `TaobaoJni.configureDevice(...)`，确保 native `DeviceInfoCapturer` 的 cmd 135（UTDID）/ 122（包名）/ 123（版本名）回调与 payload 同源，否则签出的 `x-sign` 周期填充且 `x-umt` 全零。

## 2. APPENDED 与 c434

`x-sgext` 与 `x-mini-wua` 不是独立头，它们直接进入 `x-sign` 的摘要输入：

```text
APPENDED = '&' + x-mini-wua + '&&' + x-sgext
c434     = MD5(a1 || APPENDED)          # 16 字节
x-sign   = XTMPL 模板，由 OUT 把 PROG(_transform(c434)) 的结果填入动态位
```

因此单独替换 `x-sgext` 或 `x-mini-wua` 中任一值而不重算 `x-sign`，必然导致 `FAIL_SYS_ILEGEL_SIGN`。生产路径由 70102 一次调用把四头与 `x-gst` 同步产出，保证同源。

## 3. 文章式 PROG / TBL / OUT / XTMPL 纯算路径

沿 AVMP/UVM 指令级依赖图（起点 `so+0x18f774: bl #0x170d1c`，外层 dispatch `so+0x1867e4`，内层 dispatch `so+0x187608`，内层指令 stride 16B）符号化归约得到：

- 资产：`target/xsign-prog-c434-finalT.json`（8558 节点）
- 入口 `in` 全部落在 c434 的 16 字节上（10 个 `in`），`memld=13`、`unsupported=0`
- A/B/C 三组决定性实验 13/13 闭环
- Java 实现：`src/main/java/com/taobao/search/sign/XsignProgSigner.java`
- Python 实现：`tools/xsign/pure_xsign_generator.py`（与 Java 逐字符等价）
- 单元测试：`XsignProgSignerTest` 5/5 通过

**边界**：PROG 资产是特定静态态（固定设备态 / 计数 / sgext 形态）的常量折叠结果；当设备画像或 `x-sgext` 形态变化时须重新抽取对应资产，否则签出的值不被网关认可。当前严格纯服务端验收走的是 70102 现场同源路径，而非固定 PROG 资产。

## 4. 生产调用

```java
doCommand(70103, new ArrayObject(DvmInteger.valueOf(vm, 0))); // bizId
ret = doCommand(70102, new ArrayObject(
    appKey, payload, useWuaArg, 0, api, ctx.buildExtendParas(),
    authCode, null, ctx.getMiniWua(), effectiveRequestId, 0, 0));
```

`effectiveRequestId` 与 `x-c-traceid` 同源（8 位串，形如 `7i6b2da7`）；`x-sign` 长度 102 字符（base64 形态）。

## 5. 验收记录

```text
t=1798157356  phone=18819343562  utdid=FCFq4UdAEBL51omOuoTEOzUo
x-sign=102  x-sgext=940(count=0x14)  x-mini-wua=101  x-gst=60
:status=200  x-retcode=SUCCESS  x-aserver-sret=SUCCESS
smsSid=sm2_ym48je8rgojlqdl9svqbi3x1uddcc2xi
```

## 6. 相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/sign/SignContext.java` | `buildInput` 构造 a1 |
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | 70102 现场调用与 fidelity 补丁 |
| `src/main/java/com/taobao/search/sign/XsignProgSigner.java` | 文章式 PROG 解释器 |
| `tools/xsign/pure_xsign_generator.py` | Python 等价实现 |
| `tools/xsign/avmp_prog_extract.py` | 从 trace 抽取 PROG/TBL/OUT/XTMPL |
| `docs/research/XSIGN_PURE_SOURCE_TRIAGE.md` | 源码级还原研究日志 |

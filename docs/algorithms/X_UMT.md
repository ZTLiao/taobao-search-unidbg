# `x-umt` 算法与 UMID token 链路

> 状态：**生产路径已通过真实网关验收**（32 位 hex 服务端下发 ck 与模拟设备身份绑定）；2026-12-25 已实测证伪 22301 独立生成路径，`x-umt` 正式依赖定为 SG_NET 服务端 ck（见 §4）。

## 1. 角色与参与位置

`x-umt` 是 UMID / AMDC 体系下的设备会话 token，在 70102 中作为设备态参与签名生成，但**不进入 `c434` 的 `APPENDED`**（`APPENDED` 只含 `x-mini-wua` 与 `x-sgext`）。

`x-umt` 必须与其他身份严格同源：

- `SignContext.withUmt(umt)` 写入 `TaobaoJni.setPreferredUmt(ctx.getUmt())`
- `SecurityGuardEngine.configure(ctx)` 在任何 SG 调用前先写入，避免 WUA 初始化阶段读到空值
- `TaobaoJni` 的 22302 / `preferredUmt()` 向 native 提供该 token
- HTTP `x-umt` 与 native 实际产出的 `x-umt` 一致（实测 32 位 lowercase hex）

## 2. 服务端 ck 采纳链

`TaobaoJni` 的 `[SG_NET]` 在 SG 初始化链中请求：

```text
http://cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi?pn=com.taobao.taobao&pv=10.69.0&pt=1&nv=3.0&os=0&os2=a&sv=142
```

响应 JSON 中的 `"ck":"<32 hex>"` 被解析并覆盖 `preferredUmt`：

```java
if (url.contains("ynuf.aliapp.org")) {
    Matcher ck = Pattern.compile("\"ck\"\\s*:\\s*\"([0-9a-fA-F]{32})\"").matcher(response);
    if (ck.find()) preferredUmt = ck.group(1);
}
```

该 ck 由 UMID 服务端按本次模拟设备身份签发，因此是**纯服务端自产会话 token**，不来自真机抓包；每次全新模拟设备身份会得到不同的 ck。生产链路始终采纳该 ck（无关闭开关）。

## 3. 设备画像内的静态 UMID 字段

`config/pure-server-device.json` 中同时保存模拟设备自身的 `umt` / `umidToken`（32 字符 base64，格式对齐 `tools/generate_simulated_device.py`），用于 `data.riskControlInfo.umidToken` 与 `SignContext` 初始值；真实发出的 HTTP `x-umt` 以 SG_NET 签发的 32 hex ck 为准。两者格式/职责分离，与真机样本一致（真机 `data.riskControlInfo.umidToken` 与 `x-umt` 同样不同值）。

## 4. 已知边界

- 尚未在 unidbg 内独立从零生成「网关直接认可、无需服务端 ck 下发」的 32B native UMID token；`initUmidAndGetToken` 路径（`-Dexport.umid=true`）仍属研究态。
- 当前生产验收使用 `sg.token.getter.hook=true` + SG_NET ck 采纳，已在全新模拟设备身份下通过 `SUCCESS + smsSid`。

### 2026-12-25 收口实验：22301 独立链证伪，SG_NET 定为正式依赖

命令（仅本地出签，不发包）：

```bash
T=$(date +%s)
java -cp "target/test-classes;target/classes;$(cat target/cp.txt)" \
  -Dexport.profile=config/pure-server-device.json -Dexport.data=target/pure-server-data-sim.json \
  -Dexport.t=$T -Dexport.out=target/pure-server-sign-umid.json -Dexport.umid=true -Dsg.calllog=true \
  com.taobao.search.sign.PureServerSignExport
```

实测结果（`target/umid-exp.log`）：

| 阶段 | 日志/产物 | 结论 |
|---|---|---|
| SG 初始化 | `[SG_NET] ... 采纳服务端 ck 作为本次 UMID len=32` | 32 hex ck 来自 ynuf 服务端签发 |
| 22301 初始化 | `SG UMID 22301 init ret=1` | native 初始化返回成功 |
| token 读取 | `SG UMID result token len=32 plausibleFormat=true callbackCode=-1` | 读到的是 SG_NET ck（`preferredUmt`），非本地新生成 |
| 关 hook 后 70102 | `x-umt == utdid`（`yvvbYhilDibDCTHqH1iHEKVn`，24B），`x-mini-wua=101B` | **`sg.token.getter.hook=false` 时 native 直接回显 UTDID**，22301 链不能独立产出网关认可的 token |

**定性**：`initUmidAndGetToken` 独立生成路径证伪；`x-umt` 正式依赖 = SG_NET 服务端 ck（`preferredUmt` → 22302）。生产代码固定采纳该 ck，不保留关闭开关；该边界按「用 SG_NET 服务端作为正式依赖」关闭，不再投入独立生成。

## 5. 最终生产链路定位（2026-12-26）

- `x-umt` 与 `x-mini-wua` / `x-gst` 必须由**同一次 70102 调用**产出并与设备画像 `umt` 同源；
  `H3ImageSearchClient`、`H3LoginReloginClient` 均固定 `PURE_FRESH=0 / SG_ROOTFS=true`，
  确保 SG_NET 采纳的服务端 ck 与当前登录授权、209B 长 wua 一致。
- 在线注册链路现包含两个 SG_NET 端点：`cdn.ynuf.aliapp.org/u6vr/g9m6/1gkepoi`（UMID ck）
  与 `mum.alibabachengdun.com/repTg.json`（`dt` → `SG_INNER_DATA_AVMP`/`sdfsd-0`）；
  两者均发送 3116B 加密硬件上报请求体，`ck`/`dt` 由服务端按设备身份签发。
- 在 Spring 路径中再次确认 `SecurityGuardEngine.sign()` 每次 70102 前调用
  `TaobaoJni.setPreferredUmt(ctx.getUmt())`，生产实测 `preferredUmtLen=32`、`x-umt` 32 hex。

## 6. 相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/jni/TaobaoJni.java` | `preferredUmt`、22302 回调、SG_NET ck 解析 |
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | `configure()` 与 `sign()` 中的 UMT 注入 |
| `src/main/java/com/taobao/search/sign/SignContext.java` | UMT 上下文 |
| `tools/generate_simulated_device.py` | 32B64 模拟设备 `umt` 生成器 |
| `tools/build_pure_server_data.py` | 纯服务端设备画像与 data 中 `umidToken` 同步 |

# `x-umt` 算法与 UMID token 链路

> 状态：**生产路径已通过真实网关验收**（32 位 hex 服务端下发 ck 与模拟设备身份绑定）；独立从零纯本地生成网关认可的 32B native UMID token 仍未完成（见 §4 边界）。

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
if (url.contains("ynuf.aliapp.org") && !"false".equalsIgnoreCase(
        System.getProperty("sg.umid.adopt-ck", "true"))) {
    Matcher ck = Pattern.compile("\"ck\"\\s*:\\s*\"([0-9a-fA-F]{32})\"").matcher(response);
    if (ck.find()) preferredUmt = ck.group(1);
}
```

该 ck 由 UMID 服务端按本次模拟设备身份签发，因此是**纯服务端自产会话 token**，不来自真机抓包；每次全新模拟设备身份会得到不同的 ck。可通过 `-Dsg.umid.adopt-ck=false` 关闭采纳。

## 3. 设备画像内的静态 UMID 字段

`config/pure-server-device.json` 中同时保存模拟设备自身的 `umt` / `umidToken`（32 字符 base64，格式对齐 `tools/generate_simulated_device.py`），用于 `data.riskControlInfo.umidToken` 与 `SignContext` 初始值；真实发出的 HTTP `x-umt` 以 SG_NET 签发的 32 hex ck 为准。两者格式/职责分离，与真机样本一致（真机 `data.riskControlInfo.umidToken` 与 `x-umt` 同样不同值）。

## 4. 已知边界

- 尚未在 unidbg 内独立从零生成「网关直接认可、无需服务端 ck 下发」的 32B native UMID token；`initUmidAndGetToken` 路径（`-Dexport.umid=true`）仍属研究态。
- 当前生产验收使用 `sg.token.getter.hook=true` + SG_NET ck 采纳，已在全新模拟设备身份下通过 `SUCCESS + smsSid`。

## 5. 相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/jni/TaobaoJni.java` | `preferredUmt`、22302 回调、SG_NET ck 解析 |
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | `configure()` 与 `sign()` 中的 UMT 注入 |
| `src/main/java/com/taobao/search/sign/SignContext.java` | UMT 上下文 |
| `tools/generate_simulated_device.py` | 32B64 模拟设备 `umt` 生成器 |
| `tools/build_pure_server_data.py` | 纯服务端设备画像与 data 中 `umidToken` 同步 |

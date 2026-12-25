# `x-mini-wua` 算法与生成链路

> 状态：**生产所需短形态（101 字符）已还原并通过真实网关验收**；261B 长 wua 分支尚未在 unidbg 复现（见 §4 边界）。
> `x-mini-wua` 与 `x-sgext` 共同参与 `c434 = MD5(a1 || '&' + x-mini-wua + '&&' + x-sgext)`，不能独立替换。

## 1. 生成入口

`SecurityGuardEngine.sign()` 在 `doCommandNative(70102)` 内同步产出 `x-mini-wua` 与 `x-sign / x-sgext / x-gst / x-umt`：

- 上层客户端对齐 `getSecurityBodyDataEx(style=8)` 调用链
- 70102 参数 2 `useWua`：固定 `DvmBoolean(false)`（真机 dump 的空串形态在 unidbg 内会触发 native `BackendException`，不可用）
- 70102 参数 8 `miniWua`：默认 `null`（由 native 自产），受控探针可注入真机值做 A/B
- 生产产出长度 **101 字符**（base64 形态），已经网关 `x-aserver-sret=SUCCESS` 验收

## 2. 与设备态的耦合

`x-mini-wua` 的 native 采集与 `TaobaoJni` 的 Build 指纹、`SecurityGuardEngine` 注入的系统属性同源：

- Build 常量：`Google / google / Pixel 2 / walleye / 8.1.0 / OPM1.171019.011`
- 纯服务端模式加载 `config/pure-server-build.prop`（196 键，无真机 serialno/model/fingerprint）
- `TaobaoJni.deviceInfoString()` 覆盖 cmd 0..147；`prctl(PR_GET_NAME=16)` 返回 `SG_Worker`；TIGA `TigaJniBridge` 补环境已就位
- `utdid / deviceId / umt` 由 `SignContext` 与 HTTP 头、data 严格同源

## 3. 与 `data.riskControlInfo.wua` 的关键区分（踩坑记录）

`x-mini-wua` HTTP 头与 `data` 内的 `riskControlInfo.wua` 是**两个不同字段**：

- 真机 `riskControlInfo.wua` 是 285 字符的长 wua token
- 纯服务端模拟设备没有该历史 token，**必须留空 `""`**
- 曾把上一轮 101B 的 `x-mini-wua` 填入 `riskControlInfo.wua`，业务侧判为异形 wua，稳定返回 `14100 FAIL_BIZ_IV_BIZ_ERROR::验证码发送次数过多`
- 清空 `data.wua=""` 后，同一套纯服务端身份与出口立即 `SUCCESS + smsSid`

该结论已固化在 `tools/build_pure_server_data.py` 与 `tools/pure_server_login_test.py` 中。

## 4. 已知边界（未还原部分）

- **261B 长 wua 分支**：曾以 `0xbfffd648` 的 `x1` 为起点跟踪 `so+0x11b7c8` 白盒变换与 XOR 写出点，并逆向 `SGSAFETOKEN_IN` 二级解密 key 构造（`xxxxx-型号-com.taobao.taobao-inode` 中的 `xxxxx`）；尚未在 unidbg 精确复现 70102 从状态文件解出 `M1g` 开头 eeid 并产出 261B 长 wua。
- 该长 wua 并非当前 `mtop.alibaba.havana.login.smssend` 纯服务端验收的必要条件：101B 短 wua 路径已通过真实网关与业务层。

## 5. 相关文件

| 路径 | 作用 |
|---|---|
| `src/main/java/com/taobao/search/sign/SecurityGuardEngine.java` | 70102 现场生成、系统属性注入 |
| `src/main/java/com/taobao/search/jni/TaobaoJni.java` | Build 指纹、DeviceInfo cmd、TIGA 补环境 |
| `config/pure-server-build.prop` | 纯服务端 Pixel 2 系统属性（196 键） |
| `tools/build_pure_server_env.py` | 生成纯服务端 build.prop |
| `docs/research/XSGEXT_ANALYSIS.md` | 与 `x-sgext` 同源采集的研究日志 |

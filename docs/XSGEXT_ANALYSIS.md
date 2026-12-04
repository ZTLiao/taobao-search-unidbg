# x-sgext 组成分析与追踪计划

> 记录日期：2026-12-04　|　状态：二进制分析 + 追踪方案
> 一句话结论：格式已还原、来源锁定 SG native 内部缓存；登录签名层已随请求形态修正通过（419），sgext 仅剩设备指纹保真度问题。

目标：把 unidbg 的 `x-sgext` 从固定 420 字符提升到真机 944–1036 字符的熵水平，进一步逼近设备指纹保真度（登录签名层已在 2026-12-04 通过，见下方「登录链路对照」）。

## 已确认事实

- 真机同一接口连续三次 `x-sgext`：944 / 968 / 960，长度随会话/随机段波动。
- 真机解码后 732B，高熵、无 ASCII 明文；unidbg 解码 282B，含大量重复段（如 `8fd48fd4`）。
- 两者开头均为 `24 13`，其后为加密/编码数据，无简易 XOR 特征。

## 二进制格式（2026-12-04 解出）

真机与 unidbg 样本使用同一序列化器，格式已可离线还原：

```
byte 0      magic 0x24
byte 1      字段数（真机 0x13/0x14，unidbg 固定 0x13）
byte 2..17  16 字节 nonce；该段逐字节 XOR 恒为 0xcc
byte 2..29  头部剩余部分（前 16 字节参与校验）
byte 2..3   XOR key 派生：key = (b2 ^ 0x23, b3 ^ 0x31)
byte 30..   数据；从 byte 31 起按 key 交替 XOR
明文        1e 6e <type> <id> 7c <value> 的记录表
```

字段语义包括设备 id、分辨率、传感器、**网络接口/MAC/IP/DNS**、时间戳与 nonce。
真机 20 个字段且网络记录完整；unidbg 19 个字段，缺 MAC 记录（`id=00`），IP/DNS 记录明显更短。

工具：`python tools/decode_sgext.py target/real-sgext-3.bin`。

## 70102 的真实数据来源

JNI 全量追踪证明 70102 几乎不调用 DeviceInfo/PackageManager，而是：

1. 读 `files/0a231bd8575dcf72.txt`（自定义分页 KV，存 `ut-uf-factors`）；
2. 读 `app_SGLib/.sf/.uf_wk`；
3. 直接使用 native 内已缓存的设备/网络字段。

`ut-uf-factors` 由 `UserTrackUFWrapper` 每 30 秒通过 `10503` 写入，内容是**上一次四头**：
`x-sign&x-mini-wua&x-sgext&x-umt&x-us`。unidbg 已能成功 `10503`（返回 true），
但注入真机 blob 后 70102 的 sgext 仍是 420，说明它只是 UT 链路缓存，不是 sgext 的直接输入。

## 登录链路对照（关键）

- 真机原生传输 `POST /api/login/send-code` 成功（bridge + `login.transport=native`）。
- 用真机成功四头 + 补齐 `m-*` 协议头回放，返回 `FAIL_SYS_REQUEST_EXPIRED`（旧时间戳，仅证明请求形态）。
- 2026-12-04 修复 rpc 请求形态后，**纯 HTTP + 真机 70102 重签已从 `ILEGEL_SIGN` 推进到 `FAIL_SYS_USER_VALIDATE`（419）**，签名层通过。
- 修复点：
  1. rpc 的 `x-mini-wua` 只放 form，不能再发同名 HTTP header；
  2. `x-pv` header 必须省略（form `pv` 照常发）；
  3. profile 快照不得覆盖当次签名的 `x-sgext`/`x-mini-wua`；
  4. `m-pv` 跟随 form `pv`，登录 `appKey` 必须为 `21646297`；
  5. `loginInfo` 使用登录 SDK 身份（`login-utdid/device-id/umid/apdId`），与 Mtop 头身份分离。
- 同样修正请求形态后，纯 unidbg 路径也进入 `USER_VALIDATE`（419），签名层通过；sgext 只剩设备指纹保真度问题。
- `x-mini-wua` 只发 form 不发 header；`x-pv` header 省略。这两条对 rpc/unidbg 都成立。


## 已排除的 Java 来源

以下改动均未改变 unidbg `x-sgext`（始终 420）：

| 尝试 | 结果 |
| --- | --- |
| `DeviceInfoCapturerFull` 0–36 全命令填 200 字符 | 无变化 |
| `getInstalledPackages` 返回 200 条并补 List 迭代 | 无变化，70102 路径未调用 |
| `/system/build.prop` 映射完整属性 | 无变化 |
| 70603 直接注入 100 条 SensorEvent | 无变化 |
| `app_SGLib` 状态同步 + `-Dsg.rootfs=true` | 可产出 x-gst，sgext 不变 |
| 补 Display/Window/Package/Telephony JNI | 无变化 |
| 真机 10503 注入完整 `ut-uf-factors`（1283B） | 10503 返回 true，sgext 仍 420 |

结论：x-sgext 主体来自 **SG native 内部采集与本地缓存**。70102 期间 JNI 追踪只有
`getPackageName/getFilesDir/ClassLoader`，随后全部读写 native 缓存，因此补 Java DeviceInfo 不会生效。

## 下一步

1. 在 unidbg 补齐网络采集：`NetworkInterface.getHardwareAddress` 稳定 MAC、WifiInfo/BSSID、
   DHCP IP/gateway/DNS、`/sys/class/net` 与 `/proc/net` 映射，再比对 sgext 字段增长。
2. 让 70102 读到真实 `ut-uf-factors` 分页 KV：抓取 `0a231bd8575dcf72.txt` 的页写
   （pwrite64 offset+data），在 rootfs 预置可读 DB。
3. 用真实手机号复测 rpc / unidbg 两条路径的 419：完成一次 App 内验证后，把 punisher Cookie 回填，
   观察是否能直接下发短信。这是**风控/账号验证**验收，不是签名层复测。
4. ~~把 rpc 的“正确请求形态”同步到 unidbg 发送层~~ **已完成**：unidbg 路径同样不发
   `x-mini-wua`/`x-pv` header，已从 `ILEGEL_SIGN` 进入 `USER_VALIDATE`（419），见「登录链路对照」。

## 当前工具

- bridge：`GET /trace-start`、`GET /trace-stop`、`GET /trace`、`GET /debug/replaySuccess`
- `tools/frida/rpc_sign.js`：`installCmdTrace`、`attachNative70102`、`sign70102`
- `tools/decode_sgext.py`：离线还原 sgext 头部 key 与字段记录
  （`python tools/decode_sgext.py target/real-sgext-3.bin`）
- `tools/sync_sg_state.py`：把真机 `app_SGLib` 状态目录同步到 unidbg rootfs，用于让 10103 初始化
  读到真实 SG 状态文件（默认跳过 `*.lock`；可产出 `x-gst`，但不改变 sgext 长度）
- 样本：`target/real-sgext.bin`、`target/unidbg-sgext.bin`、`target/real-sgext-3.bin`

## 已知阻碍

- Java 层 `doCommandNative` hook 在当前 APSE 环境会让 App 很快重启。
- Router 类在当前插件 ClassLoader 下 `ClassNotFoundException`，需要继续从 `JNIEnv` / 插件 loader 反查。
- 必须优先使用 spawn 捕获的 native 指针，避免 attach 后 RegisterNatives 已执行、指针为空。

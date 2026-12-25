# 模拟设备配置（统一管理）

> 记录日期：2026-12-03　|　状态：现行配置
> 一句话结论：设备身份集中在 `config/simulated-device.json` / `.properties`，由生成器同源产出，可安全轮换。

模拟设备身份集中放在两个由生成器同源产出的文件里，不再散落在
`application.properties` 或 Java 默认值中：

```text
config/simulated-device.properties   Spring 启动时 import 的标量配置
config/simulated-device.json         登录/搜索使用的完整设备画像
```

当前默认设备是**Google Pixel 2（walleye / Android 8.1.0 / OPM1.171019.011）**，
不是仓库里旧的 TrebleDroid 真机抓包值，也不是 Xiaomi 22081212C 默认值。

## 使用

```powershell
# 生成一套全新设备（自动写上面两个文件）
python tools/generate_simulated_device.py --force

# 重启服务使配置生效
mvn spring-boot:run "..."
```

生成器每次随机产生：

- `utdid`：24 位 base64
- `deviceId`：44 位 base64url
- `umt` / `umidToken`：32 位 base64
- `apdId`：64 位 base64

并固定外观字段：品牌/型号/系统版本/屏幕/UA/ttid/appVersion。改机型时修改
`tools/generate_simulated_device.py` 顶部的 `MODEL/BRAND/OS_VERSION` 等常量再执行。

## 读取优先级

1. `device.profile` 指向的 JSON 是唯一画像来源；
2. `config/simulated-device.properties` 通过
   `spring.config.import=optional:file:./config/simulated-device.properties`
   导入，覆盖 `application.properties` 中的空占位；
3. `HumanBehaviorSimulator.init()` 从画像取 utdid/deviceId/umt/ttid；
4. `LoginService` 与 UA 生成都从 `DeviceProfileService` 取同一份画像；
5. 健康检查 `GET /api/health` 的 `deviceProfile` 字段可确认当前画像。

覆盖画像顺序：`mtop.utdid` 等显式启动参数 > 画像 > 随机生成。

## 与真机 bridge 的关系

`sign.rpc.sync-device=false`（默认）时，bridge `/device` 不再把真机
utdid/deviceId/umt 覆盖到请求上。

- 手工 RPC：`signRequest` 用画像 INPUT 重新生成 x-sign，form/header 全用画像值；
- 原生栈：bridge 在 `syncRequest()` 前临时调用 App 的
  `Mtop.registerUtdid/registerDeviceId/registerTtid` 写入画像身份，请求结束立即恢复，
  App 自身的后续请求不受影响；
- 登录 `data` 里的 utdid/deviceId/umt 也来自同一画像，避免 data 与签名各用一套身份。

需要完全跟随真机时改回：

```properties
sign.rpc.sync-device=true
```

此时设备身份以 bridge 返回值为准，但 UA 等外观仍来自画像。

## 注意

- `login.wua-source=live` 时 WUA 由真机 SG 现场生成；`snapshot` 需要画像自带
  `wua/wuaT`，新生成的画像默认没有 WUA。
- 若要在**无桥接**下跑登录，可将真机一次 70102 产出的 `x-gst` 写入画像 `xgst`、
  `wua`/`wuaT` 写入同一次 WUA，并设置 `login.wua-source=snapshot`；服务端会优先使用画像快照。
- SG 的 10103 初始化还依赖 `app_SGLib` 状态目录。真机启动后可用
  `python tools/sync_sg_state.py` 把状态同步进 `target/rootfs/default`（默认跳过锁文件），
  补齐 unidbg 侧的 IO 条件。
- 换设备会改变签名身份，旧登录会话 Cookie 仍可用，但部分风控分数会重新计算。
- 画像文件不含 Cookie、短信验证码或密钥。

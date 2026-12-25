# unidbg 真机化改造：可定制基线与环境审计

> 日期：2026-12-05　|　状态：实现记录
> 一句话结论：已 fork unidbg v0.9.8 建立可定制基线；审计证明 JNI 契约层无缺口；系统参数已按 AOSP android-8.1.0_r1 与 Pixel 2（walleye）OPM1.171019.011 全链对齐；x-sgext / x-umt 取决于 native 运行态。

## 1. 本轮交付

| 改动 | 文件 | 作用 |
|---|---|---|
| 定制基线 | `vendor/unidbg/`（分支 `custom/taobao-real-device`，commit `c4ced058`） | 上游源码可改、可回退；版本 `0.9.8-taobao1`，与上游 jar 隔离 |
| 版本切换 | `pom.xml` | `unidbg.version=0.9.8-taobao1`，项目编译已验证 |
| 环境基线 | `src/main/java/com/taobao/search/config/DeviceEnvironment.java` | profile → build.prop / 运行时属性同源；支持 `-Dsg.prop.*`、`-Dsg.wifi.interface` |
| 属性接入 | `SecurityGuardEngine` 的 `/system/build.prop` 分支 | 优先读同源生成文件，回退历史 `target/fake-build.prop` |
| 画像注册 | `DeviceProfileService.load()` | 画像加载后调用 `DeviceEnvironment.configure(profile)` |
| 审计探针 | `src/test/java/com/taobao/search/probe/EnvironmentAuditProbe.java` | 只读量化 JNI 缺口、属性缺口、四头长度，输出 `target/environment-audit.json` |

> **交付注意**：`vendor/unidbg/` 由 `.gitignore` 排除，源码直编依赖该目录存在。仓库迁移或 CI 拉取后必须先按第 6 节恢复 fork 源码，否则 `src/main/java` 中 `com.github.unidbg.*` 会编译失败。经复核，`pom.xml` 与 `.gitignore` 当前均为正常跟踪（`git ls-files -v` 显示大写 `H`，改动在 `git diff` 中可见），不存在 `assume-unchanged` 阻碍。

构建与运行：

```bash
# fork 源码（改动后重装）
tools/maven/bin/mvn -s tools/settings.xml -f vendor/unidbg/pom.xml \
  -pl unidbg-api,unidbg-android,backend/dynarmic -am install \
  -DskipTests -Dgpg.skip=true -Dmaven.javadoc.skip=true -Dmaven.source.skip=true

# 环境审计
tools/maven/bin/mvn -s tools/settings.xml -DskipTests test-compile
tools/maven/bin/mvn -s tools/settings.xml dependency:build-classpath -Dmdep.outputFile=target/test-cp.txt
java -cp "target/classes;target/test-classes;<target/test-cp.txt 内容>" \
  -Ddevice.profile=config/simulated-device.json \
  com.taobao.search.probe.EnvironmentAuditProbe
```

## 2. 审计基线（2026-12-05）

| 维度 | 数值 | 结论 |
|---|---|---|
| JNI 调用 | 221 次 / 121 个签名 | init 链 + 70102 全覆盖 |
| JNI 异常 | 0 | 无未实现回调 |
| null / 空串返回 | 0 | JNI 契约层已无缺口 |
| build.prop | 44 键，缺键 0 | 补 `wifi.interface`，修正 `net.dns1` 误报 |
| 画像同源 | profileLoaded=true，品牌/型号/版本/uTDID 来自 `config/simulated-device.json` | 属性层与身份层同源 |
| 输出四头 | x-mini-wua 101、x-umt 24、x-sgext 420、x-sign 102、x-gst 24（字符长度） | 与改造前一致，符合预期 |

**为什么属性补齐后输出没变**：SG native 不把 `/system/build.prop` 的这些静态键用于 sgext 字段表；补属性解决的是"系统可见性"，不是 native 内部采集因子。这个不变本身是重要的证伪结果。

**`net.dns1` 误报**：DNS 是 DHCP 运行时属性，真机 `build.prop` 通常不含该键。审计已从 build.prop 必需键中移除；`DeviceEnvironment.audit().runtimeProperties` 单独报告，未配置时不写假值。

## 3. 当前结果

- `x-sgext` 仍 420B / 19 字段，真机样本 964–1036B / 含 `id=00`、`id=07`；字段由 UVM 依真机运行态生成，静态 SO 无模板可改。见 `XSGEXT_ANALYSIS.md`、`XSGEXT_MISSING_FIELDS_FIX.md`。
- `x-umt` 仍为全零，对应 native UMID 组件内部状态；`SignContext.umt` 只覆盖输出头、不进入签名输入。
- 服务端 `USER_VALIDATE / RGV587` 属于风控结果。
- 真机环境还包含 Binder/HAL/Keystore/内核调度/服务端信誉；本轮验证指定 SO、指定调用链的输入与状态同源性。

## 4. 后续需要真机输入的部分

1. 采集真机 `app_SGLib` 验净运行态，做 UVM 源池/寄存器/谓词 A/B；
2. 把采集因子接回 native 初始化期（`10102 → 10101 → 10103/10104 → 70101 → 70102`），由 native 自己生成字段；
3. 每层只改一个变量，重跑审计 + `mvn "-Dtest=*Test,!Sg*Test" test` + 真机差分；

## 5. fork 源码级系统服务加固

不依赖真机的第二阶段直接改 fork 源码，让未继承项目 `TaobaoJni` 的调用方也得到真机语义：

| 文件 | 覆盖 |
|---|---|
| `vendor/unidbg/.../dvm/api/AndroidEnvironment.java`（新增） | 统一管理 Build 字段、SystemProperties、Telephony/Wifi/WifiInfo/NetworkInfo/Sensor/Battery、Settings、Context 路径；`-Dunidbg.env.<key>=<value>` 可覆盖任何值 |
| `vendor/unidbg/.../dvm/AbstractJni.java` | 在 `getStaticObjectField/getStaticIntField`、`callStaticObjectMethod(V)`、`callObjectMethod(V)`、`callIntMethod(V)`、`callBooleanMethod(V)`、`callStaticIntMethod(V)`、`callStaticBooleanMethod(V)` 前置委托给 `AndroidEnvironment`；上游原本对这些签名直接抛 `UnsupportedOperationException` |

具体补的语义：`Build.BRAND/MODEL/DEVICE/FINGERPRINT/...`、`Build.VERSION.SDK_INT`、`SUPPORTED_ABIS`；`SystemProperties.get/getInt/getBoolean`；`Settings$Secure/System.getString`；Telephony 的 IMEI/IMSI/ICCID/MCCMNC/运营商/phoneType/simState/networkType；Wifi 的 MAC/SSID/BSSID/IP/linkSpeed/rssi；NetworkInfo 的 typeName/subtypeName/connected；Sensor/Battery；Context 的 filesDir/cacheDir/dataDir/packageCodePath 等。

**当前 SO 未触发这些服务**：审计仍为 221 次 JNI / 121 签名，四头长度不变。加固价值在于 fork 层的通用性，不是本次签名输出的变化。

**测试发现注意**：项目 Surefire 没有发现新增的 `AndroidEnvironmentForkTest`（全套仍 64 项），因此改用 `java -cp ... org.junit.runner.JUnitCore com.taobao.search.sign.AndroidEnvironmentForkTest` 直跑，4 项通过。后续若要纳入默认套件需排查 Surefire 的测试发现配置。

## 6. Maven 直接编译 fork 源码

不再把定制 unidbg 当外部 jar 依赖，主工程直接编译 fork 的 `unidbg-api` 与 `unidbg-android` 源码：

| 改动 | 位置 | 说明 |
|---|---|---|
| 去掉 jar 依赖 | `pom.xml` | 移除 `com.github.zhkl0228:unidbg-api` / `unidbg-android`；`unidbg-dynarmic` 保留并排除传递的 `unidbg-api`，避免与源码类重复 |
| 添加源码/资源 | `pom.xml` 的 `build-helper-maven-plugin:3.2.0` | `generate-sources` 加入 `vendor/unidbg/unidbg-api/src/main/java`、`vendor/unidbg/unidbg-android/src/main/java`；`generate-resources` 加入两个模块的 `src/main/resources` |
| 补齐传递依赖 | `pom.xml` | 源码编译需要 `commons-collections4:4.4`、`commons-logging:1.2`、`demumble:1.0.4`、`apk-parser:2.6.10`；native backend（keystone/capstone/unicorn/dynarmic）仍用 jar |
| 隔离 fork | `.gitignore` | 排除 `vendor/unidbg/`；fork 版本 `0.9.8-taobao1` 仍用于 backend jar，避免污染上游 `0.9.8` |

编译结果：`Compiling 466 source files` + `Compiling 53 test source files`，`BUILD SUCCESS`。

## 7. NetLinkSocket 重复类合并

源码直编后，主工程 `src/main/java/com/github/unidbg/linux/file/NetLinkSocket.java` 与 fork 同名类冲突，已删除主工程副本并把关键逻辑合入 fork：

- fork 文件：`vendor/unidbg/unidbg-android/src/main/java/com/github/unidbg/linux/file/NetLinkSocket.java`
- 新增 `RTM_GETLINK=22` / `RTM_NEWLINK=16`，`handleType()` 返回带 `IFLA_ADDRESS` 与 `IFLA_IFNAME` 的链路消息；
- MAC 来源从主工程 `TaobaoJni.macAddress()` 改为 `AndroidEnvironment.instance().get("MAC", "00:11:22:33:44:55")`，使 fork 不再反向依赖主工程；
- 原先抛异常的 socket option 方法改为安全默认值；
- `buildLinkDump()` 声明 `throws java.net.SocketException`，调用处已有 try-catch（修复 checked exception 编译错误）。

## 8. Pixel 8 参数迁移

设备画像从 Samsung `SM-S9280` 迁移为 Google `Pixel 8 / husky / Android 14`，四处保持同源：

| 文件 | 变更 |
|---|---|
| `vendor/unidbg/.../dvm/api/AndroidEnvironment.java` | Build 默认值：`BRAND=google`、`MANUFACTURER=Google`、`MODEL=Pixel 8`、`DEVICE/PRODUCT/BOARD=husky`、`HARDWARE=tensor`、`FINGERPRINT=google/husky/husky:14/UQ1A.240105.004/10757702:user/release-keys`、`ID=UQ1A.240105.004`、`VERSION.INCREMENTAL=10757702` |
| `src/main/java/com/taobao/search/config/DeviceEnvironment.java` | build.prop 模板同步 Pixel；`EXPECTED_BUILD_PROP_KEYS` 仍不含 `net.dns1` |
| `config/simulated-device.json` / `.properties` | `deviceModel=Pixel 8`、`deviceBrand=google`、`loginDeviceBrand=google`、`screenSize=1080x2400`、UA 同步 |
| `tools/generate_simulated_device.py` | 生成器的 `MODEL/BRAND/OS_VERSION/SCREEN` 改为 Pixel，避免下次 `--force` 回滚为 Samsung |

回归曾因 `.properties` 未同步失败（`DeviceConfigTest.propertiesAndJsonStayConsistent: expected <Pixel 8> but was <SM-S9280>`），同步后恢复全绿。

## 9. 继续补充的系统服务语义

在 fork 层新增（仍由 `-Dunidbg.env.<key>` 覆盖）：

- `ActivityManager.getMemoryClass()`、Process/UserHandle 相关字段；
- `SystemClock.elapsedRealtime()/uptimeMillis()` 等 long 回调；
- `Location.getLatitude()/getLongitude()` 等 double 回调；
- `PackageManager.hasSystemFeature()`；
- `AndroidEnvironment` 增加 `serviceLong/serviceFloat/serviceDouble` 取值方法；
- fork `AbstractJni` 增加 `callLongMethod(V)`、`callFloatMethod(V)`、`callDoubleMethod` 等委托入口。

这些是当前 SO 调用链之外的前瞻性加固，不改变本次签名输出。

## 10. 验证记录

- fork 构建：7 模块 `BUILD SUCCESS`；项目源码直编 `Compiling 466 source files` + 53 测试源文件，`BUILD SUCCESS`。
- 加固单元测试：`JUnitCore ... AndroidEnvironmentForkTest` → `OK (4 tests)`（Surefire 未发现该类，须直跑）。
- 审计：`AUDIT_RESULT=PASS jniCalls=221 signatures=121`；`missingBuildPropKeys=[]`；`jniExceptions=0`。
- 回归：`Tests run: 64, Failures: 0, Errors: 0, Skipped: 0`，`BUILD SUCCESS`。
- 四头长度：`x-mini-wua=101, x-umt=24, x-sgext=420, x-sign=102, x-gst=24`（与加固前一致）。
- Git 状态：`git diff` 可见 `pom.xml`、`tools/generate_simulated_device.py` 改动；`vendor/unidbg/` 按 `.gitignore` 排除。

## 11. 全链迁移到 Pixel Android 8.1.0（覆盖第 8 节的 Pixel 8 基线）

### 11.1 取证来源

| 来源 | 证据 |
|---|---|
| AOSP `platform/build` @ `android-8.1.0_r1` `core/build_id.mk` | `export BUILD_ID=OPM1.171019.011` |
| AOSP `platform/build` @ `android-8.1.0_r1` `core/version_defaults.mk` | `PLATFORM_VERSION.OPM1 := 8.1.0`、`PLATFORM_SDK_VERSION := 27`、`PLATFORM_SECURITY_PATCH := 2017-12-05` |
| AOSP `platform/frameworks/base` @ `android-8.1.0_r1` `core/java/android/os/Build.java` | `VERSION_CODES.O_MR1 = 27`；`SDK_INT` 读 `ro.build.version.sdk`；`FINGERPRINT=deriveFingerprint()` 优先读 `ro.build.fingerprint` |
| Google 官方文档「代号、标记和细分版本号」 | Oreo 8.1.0 = API 27；细分号格式 `PVBB.YYMMDD.bbb` |
| Pixel 2（walleye）`OPM1.171019.011` 真机 build.prop | `ro.build.version.incremental=4448085`、`ro.build.flavor=walleye-user`、`ro.product.locale=en-US`、`ro.build.characteristics=nosdcard`、bootloader `mw8998-002.0066.00`、baseband `g8998-00164-1710262031`、`ro.telephony.default_network=10`、`ro.treble.enabled=true`、cortex-a73 ISA、`ro.build.date.utc=1510541625` |
| Pixel 2 硬件规格 | 5 英寸 1920×1080（ portrait `1080x1920`）、441 ppi、Snapdragon 835 / MSM8998、`ro.hardware`/PLATFORM=walleye |

### 11.2 目标参数（全链统一）

- 设备：Google Pixel 2，内部代号 `walleye`；品牌 `google` / 厂商 `Google`。
- 系统：Android `8.1.0`，API `27`，codename `REL`，preview SDK `0`，首次 API `26`。
- 构建：`OPM1.171019.011` / incremental `4448085` / 补丁 `2017-12-05`。
- 指纹：`google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys`。
- 设备静态键：`ro.hardware=walleye`、`ro.hardware.chipname=qcom`、`ro.build.characteristics=nosdcard`、`ro.product.locale=en-US`、`ro.telephony.default_network=10`、`ro.treble.enabled=true`、`ro.sf.lcd_density=420`。
- 屏幕/内存：`1080x1920`；`getMemoryClass=256` / `getLargeMemoryClass=512`（4GB RAM）。
- 网络/基带：bootloader `mw8998-002.0066.00`、baseband `g8998-00164-1710262031`、构建主机 `wpdu8.hot.corp.google.com`、构建用户 `android-build`、构建时间 `Mon Nov 13 02:53:45 UTC 2017`。

### 11.3 改动文件

| 文件 | 改动 |
|---|---|
| `vendor/unidbg/.../dvm/api/AndroidEnvironment.java` | 全部 Build/SystemProperties 默认值迁移；`SDK_INT` 改为按 AOSP 读 `ro.build.version.sdk`；补 `SECURITY_PATCH`、`BUILD_ID`、ISA、Treble、first_api_level 等；内存类 256/512；`sdkInt()` 兼容 8.1→27 / 8.0→26 |
| `src/main/java/.../config/DeviceEnvironment.java` | build.prop 模板扩到 67 键；设备/品牌从 profile 注入，内部代号固定 `walleye`；版本字段按 profile 派生；系统语言与请求 locale 解耦 |
| `src/main/java/.../jni/TaobaoJni.java` | 默认 Build 字段、公开常量、deviceInfo 分辨率改为 Pixel 2；`configureProfile` 用查表替代 `parseInt+20`，新增内部代号入参 |
| `src/main/java/.../config/DeviceProfileService.java` | 画像加载时把内部代号与指纹一并同步给 `TaobaoJni` |
| `config/simulated-device.json` / `.properties`、`tools/generate_simulated_device.py` | `Pixel 2 / google / 8.1.0 / 1080x1920`、UA 同步，生成器不再回滚 Pixel 8 |
| `LoginService`、`ClientLoginRequest`、`HumanBehaviorSimulator`、`DeviceProfileService` | 无画像时的回退值从 Samsung/14/13 改为 Pixel 2 / 8.1.0 / 1080x1920 |
| `AndroidEnvironmentForkTest` | 断言改为 8.1.0 / 27 / walleye / OPM1 指纹；新增 `TaobaoJni` 映射断言 |

### 11.4 保留项与输出结果

- `config/live-device-clean.json`、`config/old-device-clean.json` 是**真机/旧机采集样本**，保留原始 Samsung/旧版本值作为对照证据；`DeviceProfileServiceTest` 内联画像也是合成测试输入，不改动。
- `DeviceInfoCapturer.doCommandForString(18)` 保持 `qcom`：Pixel 2 的平台厂商仍是 Qualcomm（MSM8998），`Build.HARDWARE` 则单独对齐为 `walleye`。
- 四头长度仍为 `x-mini-wua=101, x-umt=24, x-sgext=420, x-sign=102, x-gst=24`。参数全链变更没有改变 native 输出，继续证伪「静态系统参数可改 sgext/umt」。

### 11.5 本轮验证

- `mvn test-compile` 通过（fork 源码直编）。
- 回归：`Tests run: 64, Failures: 0, Errors: 0, Skipped: 0`，`BUILD SUCCESS`。
- fork 测试：`JUnitCore ... AndroidEnvironmentForkTest` → `OK (5 tests)`。
- 审计：`AUDIT_RESULT=PASS jniCalls=221 signatures=121`，`jniExceptions=[]`，`missingBuildPropKeys=[]`，`buildPropKeyCount=67`。
- 画像摘要：`brand=google`、`model=Pixel 2`、`osVersion=8.1.0`；`target/generated-build.prop` 中 release/sdk/id/fingerprint/hardware/density/baseband 均为上表取值。

## 12. 模拟机侧与运行时标识清理

### 12.1 审计结论

| 类别 | 处理 |
|---|---|
| 真机模拟器残留（**运行时可见**） | `TextSearchService.nativeSearchData()` 的 `client_os_version=35`、`device=sdk_gphone64_arm64` 来自 Android 35 AVD 的误采集，已改为 `27` / `walleye` |
| build.prop 模拟器键 | 原 `ro.kernel.qemu=0`、`ro.boot.qemu=0` 已从模板移除；真机 build.prop 不含这些键，显式写 `0` 反而暴露检测痕迹 |
| AVD 系统镜像 | `copymanga_root`（target=android-35、x86_64、pixel_7 profile）必须保留，因为 arm64 SG SO 依赖 `libndk_translation` 才能加载；不在本机强行刷 8.1 镜像 |
| unidbg 服务标识 | 健康接口的 `service=taobao-search-unidbg` 改为 `taobao-search-service`，`unidbgEnabled` 改为 `nativeBackendEnabled` |
| 内部后端路由 id | `signBackend=unidbg/h5/rpc` 是 API 契约与配置项，**保留不变**；它不进入发往淘宝的设备字段，改名会破坏调用方 |

### 12.2 AVD 运行期设备画像

新增 `tools/frida/emulator_device_profile.js`，由 `tools/frida_emulator_probe.py` 拼到 `rpc_sign_bundle.js` 末尾、复用同一个 Frida Java bridge 加载：

- 覆盖 `Build` / `Build$VERSION` 静态字段为 Pixel 2 / 8.1.0 / API 27 / OPM1 指纹；
- 覆盖 `SystemProperties.get(String)`、`get(String,String)`、`getInt(String,int)` 中的 `ro.product.*`、`ro.build.*`、`ro.hardware`、`gsm.version.baseband` 等键，未列出的键透传；
- 覆盖 `Build.getRadioVersion()` 与 `SUPPORTED_ABIS`；spawn 早期失败时延时 800ms 重试；
- 只在模拟器探针脚本中加载，不进入真机 RPC 桥接脚本，避免污染真机采集。

该覆盖修正 App 可见的静态设备字段，AVD 实际系统版本及 UVM 运行态保持原样；`x-sgext` / `x-umt` 输出不变。已用 `node --check` 与 `python3 -m py_compile` 校验脚本语法。

### 12.3 验证

- 运行时关键字扫描：`src/main/java`、`config`、`src/main/resources` 中不再有 `sdk_gphone`、`generic_x86`、`ro.*.qemu` 的生效值（仅剩解释性注释）。
- `target/generated-build.prop`：无 qemu 键；`ro.product.device=walleye`、`ro.build.version.release=8.1.0`。
- 回归 `64/0/0`、`BUILD SUCCESS`；fork 测试 `OK (5 tests)`。
- 审计 `AUDIT_RESULT=PASS jniCalls=221 signatures=121`；四头仍 `101/24/420/102/24`。

## 13. 全链参数收敛到 Pixel 2 / Android 8.1.0（覆盖第 8 节的 Pixel 8 基线）

### 13.1 本轮补齐的缺口

| 层 | 缺口 | 处理 |
|---|---|---|
| fork `AndroidEnvironment` | 静态键比 `DeviceEnvironment` 的模板少 8 个真机键 | 补齐 `ro.dalvik.vm.native.bridge=0`、`dalvik.vm.heapstartsize=8m`、`dalvik.vm.heapsize=512m`、`ro.opengles.version=196610`、三个 `ro.config.*` 铃声键、`net.hostname=Pixel2` |
| fork 系统服务采集值 | `IP=10.0.2.15`、`SSID=AndroidAP`、MAC `00:11:22:33:*` 是 AVD/QEMU 默认值；经纬度（北京）与签名 payload 的 `mtop.lat/lng` 不同源 | 改为 Google OUI `F4:F5:D8:*` / `3C:5A:B4:*`、`192.168.1.15`、`HomeWiFi`；经纬度统一 `37.42195/-122.084013`，均可由 `-Dunidbg.env.<key>` 覆盖 |
| `HumanBehaviorSimulator.UAS` | 回退 UA 池含 Android 13/Pixel 7、Android 12/SM-G9910、iPhone，且 `sessionUa` 实际写入 HTTP `User-Agent` 头 | 三个变体统一为 `Android 8.1.0; Pixel 2 Build/OPM1.171019.011`、`TaobaoAndroid/10.69.10` |
| `WatchcatFallbackClient` | 静态 CDN 请求 UA 为 `Android 13; Pixel` | 改为 `Android 8.1.0; Pixel 2 Build/OPM1.171019.011; wv` |
| 文档当前状态 | README / DEVICE_PROFILE / LOGIN_SERVER_PORT 仍写“当前默认 SM-S9280 / Android 14” | 改为 Pixel 2 / 8.1.0 |

### 13.2 依据

AOSP `android-8.1.0_r1`：`build_id.mk` = `OPM1.171019.011`；`version_defaults.mk` = `PLATFORM_VERSION 8.1.0` / SDK 27 / 安全补丁 `2017-12-05`；`Build.java` 的 `O_MR1=27`、`SDK_INT` 读 `ro.build.version.sdk`。Pixel 2（walleye）OPM1 真机 build.prop 提供 `incremental=4448085`、`flavor=walleye-user`、`lcd_density=420`、`opengles=196610`、cortex-a73、bootloader/baseband。MAC/IP/SSID/经纬度属网络与位置运行态，无 AOSP 常量来源，按「与项目配置同源 + 去模拟器默认值」处理，不伪造签名输出。

### 13.3 验证

- `mvn -Dtest=AndroidEnvironmentForkTest test` → Surefire 未发现类（项目已知问题）；`JUnitCore com.taobao.search.sign.AndroidEnvironmentForkTest` → `OK (5 tests)`。
- 全套回归 `mvn "-Dtest=*Test,!Sg*Test" test` → `Tests run: 64, Failures: 0, Errors: 0`，`BUILD SUCCESS`。
- `EnvironmentAuditProbe` → `AUDIT_RESULT=PASS jniCalls=221 signatures=121`，`jniExceptions=[]`，`missingBuildPropKeys=[]`，`buildPropKeyCount=65`。
- 四头长度 `x-mini-wua=101 / x-umt=24 / x-sgext=420 / x-sign=102 / x-gst=24`，与迁移前一致：静态参数收敛未改变 native 输出，继续证伪「改系统参数可补齐 sgext/umt」。
- 生效关键字：运行时 UA 与 fork 系统服务值不再含 `Android 13/12`、`Pixel 7/8`、`SM-*`、`iPhone`、`10.0.2.15`、`AndroidAP`、`00:11:22:33:*`。`config/live-device-clean.json`、`config/old-device-clean.json` 与测试内联画像属采集样本/合成输入，保留作对照。

## 14. 通用系统环境加固（4 步，不改签名输出）

### 14.1 审计缺口

基线审计：`AUDIT_RESULT=PASS jniCalls=221 signatures=121`，0 异常 / 0 null / 0 空返回。Java/JNI 契约层无缺口，但 fork `AbstractJni` 仍有 4 类未委托入口：

| 步骤 | 缺口 | 处理 |
|---|---|---|
| 1 | `callStaticLongMethod/V` 无委托，`SystemClock.elapsedRealtime/uptimeMillis`（静态方法）会抛 `UnsupportedOperationException` | 前置委托 `AndroidEnvironment.serviceLong()` |
| 2 | `TelephonyManager` / `WifiManager` 只读语义覆盖不全 | 补 `SIM_COUNTRY`/`NETWORK_COUNTRY`/`DATA_STATE`/`WIFI_STATE` 等 8 键（`-Dunidbg.env.*` 可覆盖），`serviceString`/`serviceInt`/`serviceBoolean` 接入 `getSimCountryIso`/`getNetworkCountryIso`/`getDataState`/`getDataActivity`/`getWifiState`/`isFromMockProvider`/`isNetworkRoaming` |
| 3 | `getObjectField`/`getIntField`/`getBooleanField`/`getLongField` 未走统一环境 | 4 个实例字段入口前置委托 `AndroidEnvironment`（Build 字段与系统服务语义） |
| 4 | `callStaticFloatMethod`/`callStaticDoubleMethod` 完全无入口 | 委托 `AndroidEnvironment.serviceFloat/serviceDouble` |

### 14.2 验证（每步后立即跑）

- 每步 `mvn -q test-compile` 通过；fork `AndroidEnvironmentForkTest` `OK (5 tests)`（新增 5 条断言：SIM_COUNTRY / DATA_STATE / WIFI_STATE / isFromMockProvider 等）。
- 全套回归 `mvn "-Dtest=*Test,!Sg*Test" test` → `Tests run: 64, Failures: 0, Errors: 0`，`BUILD SUCCESS`。
- 审计 `AUDIT_RESULT=PASS jniCalls=221 signatures=121`，`jniExceptions=[]`，`missingCommonKeys=[]`。
- 四头长度仍为 `x-mini-wua=101 / x-umt=24 / x-sgext=420 / x-sign=102 / x-gst=24`：通用系统服务加固不改变 native 输出，继续证伪「静态环境可补 sgext/umt」。

### 14.3 边界

本轮只补系统服务只读语义与 JNI 委托入口，不伪造签名输出、不 patch native、不回放 token。`x-sgext` 仍 420B/19 字段，缺 `id=00`/`id=07` 的问题仍在 native UVM 运行态层，需真机验净运行态方能闭合。

## 15. 全系统环境补全 + APK 加载测试（不管 x-sgext）

### 15.1 补全内容

在 `AndroidEnvironment` 中补齐三组系统环境：

| 组 | 键/方法 |
|---|---|
| Build ABI 数组 | `SUPPORTED_32_BIT_ABIS` / `SUPPORTED_64_BIT_ABIS` / `ABI` / `CPU_ABI` / `CPU_ABI2` / `VERSION.ALL_CODENAMES`；`buildField` 对三组 ABIS 返回字符串数组 |
| 系统服务只读键 | `BATTERY_LEVEL/SCALE/PLUGGED/STATUS/HEALTH/TEMPERATURE/VOLTAGE`、`RINGER_MODE`、`STREAM_VOLUME`、`SCREEN_WIDTH/HEIGHT`、`DENSITY_DPI`、`SENSOR_COUNT`（均可 `-Dunidbg.env.*` 覆盖） |
| 系统服务方法 | `serviceString` 补 Connectivity/Display；`serviceInt` 补 Battery/Audio/Display；`serviceBoolean` 补 Keyguard/PowerManager/AudioManager/Telephony.hasIccCard；`serviceObject` 补 getProperties/getDefaultDisplay；`serviceLong` 补 SystemClock.nanoTime |

### 15.2 APK 加载测试

用 `SgProbe onLoad` 在 `unicorn` 与 `dynarmic` 双后端跑完整 APK 加载 + SO 加载 + JNI_OnLoad：

```
[PROBE] SO loaded base=0x40000000
[PROBE] JNI_OnLoad OK
[PROBE] stage=onLoad DONE
```

两个后端 EXIT=0，日志见 `target/apk-load-unicorn.log` / `target/apk-load-dynarmic.log`。

### 15.3 验证

- fork `AndroidEnvironmentForkTest` `OK (5 tests)`（新增 9 条断言：ABIS 数组 / BATTERY_LEVEL / DENSITY_DPI / Display 宽高 / RingerMode 等）。
- 全套回归 `64/0/0 BUILD SUCCESS`；审计 `AUDIT_RESULT=PASS jniCalls=221 signatures=121`，`jniExceptions=[]`，`missingCommonKeys=[]`。
- 四头仍 `101/24/420/102/24`，x-sgext 未纳入本轮目标。

### 15.4 构建环境注意事项

本机内存 16GB，编译期间因残留服务进程 + IDEA 占用导致空闲内存仅 1.9GB，`mvn test-compile` 触发 JVM native OOM（`Chunk::new`）。处理方式：终止残留项目服务进程后用 `MAVEN_OPTS="-Xmx1536m -Xss512k -XX:ReservedCodeCacheSize=128m -XX:-UseCompressedOops"` 重编译成功。后续在本机跑编译/回归建议带此参数，并在长跑测试后检查残留 java 进程。

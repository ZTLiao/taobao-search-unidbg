package com.taobao.search.jni;

import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.linux.android.dvm.api.ApplicationInfo;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * SecurityGuard (libsgmain) 补环境 JNI。
 * 复刻开源 unidbg-server 的 DouyinJniNext 写法：对 SO 回调上来的 Java 方法逐一补返回值。
 * 真实工程需根据 vm.setVerbose(true) 打印的 JNI 调用序列持续补充 case。
 */
public class TaobaoJni extends AbstractJni {

    private static final org.slf4j.Logger log =
            org.slf4j.LoggerFactory.getLogger(TaobaoJni.class);

    public static final String PROCESS_NAME = "com.taobao.taobao";
    public static final String APK_PATH = "native/com.taobao.taobao.apk";

    // ===== SG DeviceInfoCapturer 回调设备态 =====
    // libsgmain 插件 dex 的 com/taobao/wireless/security/adapter/datacollection/DeviceInfoCapturer
    // 把命令号映射到 Java 侧数据，其中 135=UTDevice.getUtdid、122=包名、123=versionName。
    // 之前统一返回空串，SG 采集不到 UTDID -> 走降级填充路径 -> x-sign 周期垃圾 + x-umt 全零。
    private static volatile String deviceUtdid = "";
    private static volatile String devicePackage = PROCESS_NAME;
    private static volatile String deviceVersion = "";
    private static volatile String deviceAndroidId = "";
    /** 网络接口 MAC：优先 -Dsg.mac，否则由当前 UTDID 确定性派生（模拟设备，非真机身份）。 */
    private static volatile byte[] deviceMac = new byte[]{0, 0, 0, 0, 0, 0};
    private static volatile String buildManufacturer = "Google";
    private static volatile String buildBrand = "google";
    private static volatile String buildModel = "Pixel 2";
    private static volatile String buildDevice = "walleye";
    private static volatile String buildProduct = "walleye";
    private static volatile String buildOs = "8.1.0";
    private static volatile int buildSdk = 27;
    private static volatile String buildFingerprint =
            "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys";
    private static volatile com.github.unidbg.AndroidEmulator emulator;
    private static volatile DvmObject<?> sensorListener;
    private static final java.util.Map<String, DvmObject<?>> requestStListeners =
            new java.util.concurrent.ConcurrentHashMap<String, DvmObject<?>>();
    private static final String SET_REQUEST_ST_LISTENER =
            "mtopsdk/mtop/intf/MtopSetting->setMtopRequestStListener(Ljava/lang/String;Lmtopsdk/mtop/common/MtopRequestStListener;)V";

    /** 只读探针回调：默认 null，不影响生产签名行为。 */
    public static volatile java.util.function.BiConsumer<String, String> PROBE_MAP_PUT;

    public static void setEmulator(com.github.unidbg.AndroidEmulator emu) {
        emulator = emu;
        requestStListeners.clear();
    }

    /** 给 SG 传感器采集线程回调一条假事件，避免 x-gst 因无事件而不产出。 */
    private static void dispatchSensorEvent() {
        final DvmObject<?> listener = sensorListener;
        if (listener == null || emulator == null) return;
        try {
            DvmClass eventCls = listener.getObjectType().vm.resolveClass("android/hardware/SensorEvent");
            DvmClass sensorCls = listener.getObjectType().vm.resolveClass("android/hardware/Sensor");
            DvmObject<?> sensor = sensorCls.newObject(1);
            log.debug("SENSOR dispatch listener={}", listener.getObjectType().getName());
            for (int i = 0; i < 100; i++) {
                java.util.Map<String, Object> m = new java.util.HashMap<String, Object>();
                m.put("timestamp", System.nanoTime());
                m.put("accuracy", 3);
                m.put("sensor", sensor);
                DvmObject<?> event = eventCls.newObject(m);
                listener.callJniMethodObject(emulator,
                        "onSensorChanged(Landroid/hardware/SensorEvent;)V", event);
            }
        } catch (Throwable ignore) {
        }
    }

    /** 设备画像同步：让 SG 采集到的 Build 与请求配置一致，避免旧 Xiaomi 常量混用。 */
    public static void configureProfile(String brand, String model, String osVersion, String fingerprint) {
        configureProfile(brand, model, osVersion, fingerprint, null);
    }

    /**
     * @param internalName 系统内部代号（Pixel 2 为 walleye）；为空时才回退到营销型号。
     */
    public static void configureProfile(String brand, String model, String osVersion,
                                        String fingerprint, String internalName) {
        if (brand != null && !brand.isEmpty()) {
            buildManufacturer = brand;
            buildBrand = brand;
        }
        if (model != null && !model.isEmpty()) {
            buildModel = model;
            String internal = internalName == null || internalName.isEmpty() ? model : internalName;
            buildDevice = internal;
            buildProduct = internal;
        }
        if (osVersion != null && !osVersion.isEmpty()) {
            buildOs = osVersion;
            buildSdk = sdkOf(osVersion);
        }
        if (fingerprint != null && !fingerprint.isEmpty()) buildFingerprint = fingerprint;
    }

    /** Android 版本 → API level；"8.1.0" 不能按整数解析，按 AOSP 8.1=27 / 8.0=26 映射。 */
    private static int sdkOf(String release) {
        String r = release.trim();
        if (r.equals("8.1") || r.startsWith("8.1.")) return 27;
        if (r.equals("8") || r.startsWith("8.")) return 26;
        if (r.equals("15") || r.startsWith("15.")) return 35;
        if (r.equals("14") || r.startsWith("14.")) return 34;
        if (r.equals("13") || r.startsWith("13.")) return 33;
        if (r.equals("12") || r.startsWith("12.")) return 31;
        if (r.equals("11") || r.startsWith("11.")) return 30;
        return 27;
    }

    /** 由 SecurityGuardEngine 在每次 70102 前用当前 SignContext 同源设备态刷新。 */
    public static void configureDevice(String utdid, String pkgName, String version, String androidId) {
        deviceUtdid = utdid == null ? "" : utdid;
        devicePackage = pkgName == null || pkgName.isEmpty() ? PROCESS_NAME : pkgName;
        deviceVersion = version == null ? "" : version;
        deviceAndroidId = androidId == null ? "" : androidId;
        deviceMac = resolveMac(deviceUtdid);
    }

    /** 模拟设备 MAC：显式配置优先；否则从 UTDID 哈希派生，保证同一画像每次相同且非全零。 */
    private static byte[] resolveMac(String utdid) {
        String configured = System.getProperty("sg.mac", "");
        if (configured.matches("(?i)^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")) {
            String[] parts = configured.toLowerCase().split("[:-]");
            byte[] out = new byte[6];
            for (int i = 0; i < 6; i++) out[i] = (byte) Integer.parseInt(parts[i], 16);
            return out;
        }
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest((utdid == null ? "" : utdid).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] out = Arrays.copyOf(hash, 6);
            out[0] = (byte) ((out[0] | 0x02) & 0xfe); // locally administered, unicast
            return out;
        } catch (NoSuchAlgorithmException e) {
            return new byte[]{0x02, 0, 0, 0, 0, 1};
        }
    }

    /** 供 IOResolver 把 /sys/class/net/&lt;iface&gt;/address 映射成同一份 MAC。 */
    public static byte[] macAddress() {
        return Arrays.copyOf(deviceMac, deviceMac.length);
    }

    public static String macText() {
        StringBuilder sb = new StringBuilder(17);
        for (byte b : deviceMac) {
            if (sb.length() > 0) sb.append(':');
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    // 简单场景：用 char[] 填充
    private static String repeat(char c, int count) {
        char[] arr = new char[count];
        Arrays.fill(arr, c);
        return new String(arr);
    }

    /**
     * DeviceInfoCapturer.doCommandForString 命令号表（来源：libsgmain.so 内
     * classes.dex jadx 反编译 DeviceInfoCapturer.java / C0113 / C0114 / C0119 / C0120）。
     */
    private static String deviceInfoString(int cmd) {
        if (Boolean.getBoolean("sg.trace.deviceinfo")) {
            System.out.println("[DEVINFO_STR] cmd=" + cmd);
        }
        if (Boolean.getBoolean("sg.pad.deviceinfo") && cmd >= 0 && cmd <= 36) {
            return repeat('X', 200);
        }
        switch (cmd) {
            case 0:    return "1";
            case 1:    return "1";
            case 2:    return devicePackage;
            case 3:    return deviceVersion;
            case 4:    return "release-keys";
            case 5:    return deviceUtdid;
            case 6:    return "1";
            case 8:    return deviceAndroidId;
            case 9:    return "1";
            case 10:   return buildModel;
            case 11:   return buildBrand;
            case 12:   return buildModel;
            case 13:   return buildOs;
            case 14:   return "1080x1920";
            case 15:   return "420";
            case 16:   return "1";
            case 17:   return "google";
            case 18:   return "qcom";
            case 19:   return "arm64-v8a";
            case 20:   return "zh_CN";
            case 21:   return "CN";
            case 22:   return "WIFI";
            case 23:   return "1";
            case 24:   return "0";
            case 26:   return "1";
            case 29:   return deviceUtdid;
            case 36:   return devicePackage;
            case 121:  return "";
            case 122:  return devicePackage;
            case 123:  return deviceVersion;
            case 126:  return "";
            case 130:  return deviceAndroidId;
            case 135:  return deviceUtdid;
            case 146:  return "0";
            case 147:  return "";
            default:   return "";
        }
    }

    private static final String DEVICE_INFO_SIG =
            "com/taobao/wireless/security/adapter/datacollection/DeviceInfoCapturer->doCommandForString(I)Ljava/lang/String;";

    private static <T> T traceMissing(String signature, T value) {
        if (Boolean.getBoolean("sg.jni.missing")) log.info("MISS {}", signature);
        return value;
    }

    /** 探针：只在实际调用前后打开，避免全量日志淹没。 */
    public static volatile boolean traceJni = false;

    private static void traceCall(String signature) {
        if (traceJni) System.out.println("[JNI] " + signature);
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        switch (signature) {
            case "com/alibaba/wireless/security/open/SecException-><init>(Ljava/lang/String;I)V":
            case "com/alibaba/wireless/security/open/SecException-><init>(Ljava/lang/String;II)V":
                // native 构造异常对象（错误路径缓存或上报用），返回空实例
                return vm.resolveClass("com/alibaba/wireless/security/open/SecException").newObject(null);
            case "java/lang/Integer-><init>(I)V":
                return DvmInteger.valueOf(vm, vaList.getIntArg(0));
            case "java/lang/Long-><init>(J)V":
                return DvmLong.valueOf(vm, vaList.getLongArg(0));
            case "java/lang/Boolean-><init>(Z)V":
                return DvmBoolean.valueOf(vm, vaList.getIntArg(0) != 0);
            case "java/util/HashMap-><init>()V":
            case "java/util/HashMap-><init>(I)V":
                // 70102 结果容器：value 持有真实 Map，后续 put/最终返回都走该对象
                return vm.resolveClass("java/util/HashMap").newObject(new java.util.LinkedHashMap<String, Object>());
            case "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper-><init>()V":
                return vm.resolveClass(
                        "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper")
                        .newObject(null);
            case "com/alibaba/wireless/security/sgxdatainit/SGXDataInit-><init>()V":
                return vm.resolveClass("com/alibaba/wireless/security/sgxdatainit/SGXDataInit").newObject(null);
            case "android/view/MotionEvent-><init>()V":
                return vm.resolveClass("android/view/MotionEvent").newObject(null);
            default:
                return traceMissing(signature, super.newObjectV(vm, dvmClass, signature, vaList));
        }
    }

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        switch (signature) {
            case "com/alibaba/wireless/security/open/SecException-><init>(Ljava/lang/String;I)V":
                return vm.resolveClass("com/alibaba/wireless/security/open/SecException").newObject(null);
            case "java/lang/Integer-><init>(I)V":
                return DvmInteger.valueOf(vm, varArg.getIntArg(0));
            case "java/lang/Long-><init>(J)V":
                return DvmLong.valueOf(vm, varArg.getLongArg(0));
            case "java/lang/Boolean-><init>(Z)V":
                return DvmBoolean.valueOf(vm, varArg.getIntArg(0) != 0);
            case "java/util/HashMap-><init>()V":
            case "java/util/HashMap-><init>(I)V":
                // 70102 结果容器：value 持有真实 Map，后续 put/最终返回都走该对象
                return vm.resolveClass("java/util/HashMap").newObject(new java.util.LinkedHashMap<String, Object>());
            case "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper-><init>()V":
                return vm.resolveClass(
                        "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper")
                        .newObject(null);
            case "com/alibaba/wireless/security/sgxdatainit/SGXDataInit-><init>()V":
                return vm.resolveClass("com/alibaba/wireless/security/sgxdatainit/SGXDataInit").newObject(null);
            case "android/view/MotionEvent-><init>()V":
                return vm.resolveClass("android/view/MotionEvent").newObject(null);
            default:
                return traceMissing(signature, super.newObject(vm, dvmClass, signature, varArg));
        }
    }

    @Override
    public void setStaticIntField(BaseVM vm, DvmClass dvmClass, String signature, int value) {
        switch (signature) {
            case "com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin->sLoadVersion:I":
                // native 侧回写加载版本，宿主不关心
                return;
            default:
                super.setStaticIntField(vm, dvmClass, signature, value);
        }
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature) {
        switch (signature) {
            case "com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin->sLoadVersion:I":
                // SDK 内部加载版本号（对齐 6.8.261102 的 010102 分发码）
                return 10102;
            case "android/os/Build$VERSION->SDK_INT:I":
                return buildSdk;
            case "android/os/Build$VERSION->PREVIEW_SDK_INT:I":
                return 0;
            default:
                return traceMissing(signature, super.getStaticIntField(vm, dvmClass, signature));
        }
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature) {
        switch (signature) {
            case "com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin->sLoadVersion:I":
                return DvmInteger.valueOf(vm, 10102);
            case "android/os/Build$VERSION->SDK_INT:I":
                return DvmInteger.valueOf(vm, buildSdk);
            // ===== Build 设备指纹：与模拟画像同源 =====
            case "android/app/ActivityThread->sCurrentActivityThread:Landroid/app/ActivityThread;":
                return vm.resolveClass("android/app/ActivityThread").newObject(null);
            case "android/os/Build->MANUFACTURER:Ljava/lang/String;":
                return new StringObject(vm, buildManufacturer);
            case "android/os/Build->BRAND:Ljava/lang/String;":
                return new StringObject(vm, buildBrand);
            case "android/os/Build->MODEL:Ljava/lang/String;":
                return new StringObject(vm, buildModel);
            case "android/os/Build->DEVICE:Ljava/lang/String;":
                return new StringObject(vm, buildDevice);
            case "android/os/Build->PRODUCT:Ljava/lang/String;":
                return new StringObject(vm, buildProduct);
            case "android/os/Build->BOARD:Ljava/lang/String;":
                return new StringObject(vm, BUILD_BOARD);
            case "android/os/Build->HARDWARE:Ljava/lang/String;":
                return new StringObject(vm, BUILD_HARDWARE);
            case "android/os/Build->FINGERPRINT:Ljava/lang/String;":
                return new StringObject(vm, buildFingerprint);
            case "android/os/Build->ID:Ljava/lang/String;":
                return new StringObject(vm, BUILD_ID);
            case "android/os/Build->DISPLAY:Ljava/lang/String;":
                return new StringObject(vm, BUILD_DISPLAY);
            case "android/os/Build->SERIAL:Ljava/lang/String;":
                return new StringObject(vm, "unknown");
            case "android/os/Build$VERSION->RELEASE:Ljava/lang/String;":
                return new StringObject(vm, buildOs);
            case "android/os/Build$VERSION->INCREMENTAL:Ljava/lang/String;":
                return new StringObject(vm, "V14.0.5.0.TKQCNXM");
            default:
                return traceMissing(signature, super.getStaticObjectField(vm, dvmClass, signature));
        }
    }

    @Override
    public DvmObject callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (signature.contains("edgecomputing/ProxyUtil->getProxyInstance")) {
            DvmObject<?> a0 = varArg.getObjectArg(0);
            String cn = a0 == null ? "" : String.valueOf(a0.getValue());
            System.out.println("[PROXY] " + cn);
            return cn.isEmpty() ? vm.resolveClass("java/lang/Object").newObject(null)
                    : vm.resolveClass(cn).newObject(null);
        }
        // 插件类加载器
        if (signature.contains("Plugin->getPluginClassLoader()Ljava/lang/ClassLoader;")
                || signature.contains("Plugin->getMainPluginClassLoader()Ljava/lang/ClassLoader;")) {
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        // 通用单例获取：xxx->getInstance()Lxxx; 返回该类实例。
        // 修复原有 &&/|| 优先级 bug：原写法 (idx>0 && endsWith) || contains 使条件恒真，
        // 且 idx==0 时 substring(0,0) 得到空类名导致 resolveClass 崩溃。
        int idx = signature.indexOf("->getInstance()");
        if (idx > 0 && (signature.endsWith("Lcom/taobao/dp/util/CallbackHelper;")
                || signature.contains("->getInstance()"))) {
            String cls = signature.substring(0, idx);
            return vm.resolveClass(cls).newObject(null);
        }
        if (signature.startsWith("android/view/MotionEvent->obtain")) {
            return vm.resolveClass("android/view/MotionEvent").newObject(null);
        }
        if ("java/lang/Thread->currentThread()Ljava/lang/Thread;".equals(signature)) {
            return vm.resolveClass("java/lang/Thread").newObject(Thread.currentThread());
        }
        if ("java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, "6");
        }
        // 通用：静态 getClassLoader / getStackTrace / StackTraceElement 家族
        DvmObject common = commonCallback(vm, signature);
        if (common != null) return common;
        // securitybody 无感风控组件（静态路径）：模拟环境返回空串让 70102 主流程继续
        if (signature.startsWith("com/alibaba/wireless/security/securitybody/SecurityBodyAdapter->doAdapter")) {
            return new StringObject(vm, "");
        }
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->readSS(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, "");
        }
        if ("android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;".equals(signature)
                || "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, "");
        }
        if (signature.startsWith("com/alibaba/one/android/sdk/OneMain->play(IIILjava/lang/Object;)Ljava/lang/Object;")) {
            if (Boolean.getBoolean("sg.trace.jni")) {
                int a = varArg.getIntArg(0), b = varArg.getIntArg(1), c = varArg.getIntArg(2);
                DvmObject<?> o = varArg.getObjectArg(3);
                System.out.println("[SG_PLAY] " + a + "," + b + ",0x" + Integer.toHexString(c)
                        + " arg=" + (o == null ? "null" : o.getObjectType().getName()
                        + "=" + String.valueOf(o.getValue())));
            }
            // smali OneMain.play: mContext 为空或 playNative 抛异常时返回 null，不是空串。
            return null;
        }
        // native UMID/埋点同步 HTTP 桥（DataReportJniBridge -> HttpClientUtils）。
        // 返回值契约来自反编译：responseCode + "|" + body（失败时为异常文本）。
        if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), null, bytesArg(varArg.getObjectArg(1))));
        }
        if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;Ljava/util/Map;[B)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), mapArg(varArg.getObjectArg(1)),
                    bytesArg(varArg.getObjectArg(2))));
        }
        if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
            java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
            String keyindex = stringArg(varArg.getObjectArg(1));
            if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), headers, bytesArg(varArg.getObjectArg(2))));
        }
        if (DO_COMMAND_NATIVE.equals(signature) && isWorkerThread()) {
            int cmd = varArg.getIntArg(0);
            if (cmd == 22302) {
                if (Boolean.getBoolean("sg.trace.jni")) {
                    System.out.println("[SG_WORKER_CMD] 22302 -> preferredUmt len=" + preferredUmt.length());
                }
                return new StringObject(vm, preferredUmt);
            }
        }
        if ("com/alibaba/one/android/inner/DeviceInfoCapturerFull->getUid(Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, "10001");
        }
        if ("android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;".equals(signature)) {
            return new ApplicationInfo(vm);
        }
        if ("com/alibaba/one/android/inner/DeviceInfoCapturer->doCommandForString(I)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, deviceInfoString(varArg.getIntArg(0)));
        }
        if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
            java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
            String keyindex = stringArg(varArg.getObjectArg(1));
            if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), headers, bytesArg(varArg.getObjectArg(2))));
        }
        if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
            java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
            String keyindex = stringArg(varArg.getObjectArg(1));
            if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), headers, bytesArg(varArg.getObjectArg(2))));
        }
        if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;Ljava/util/Map;[B)Ljava/lang/String;".equals(signature)) {
            java.util.Map<String, String> headers = mapArg(varArg.getObjectArg(2));
            String keyindex = stringArg(varArg.getObjectArg(1));
            if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
            return new StringObject(vm, httpBridge(
                    stringArg(varArg.getObjectArg(0)), headers, bytesArg(varArg.getObjectArg(3))));
        }
        if ("android/net/Uri->parse(Ljava/lang/String;)Landroid/net/Uri;".equals(signature)) {
            return vm.resolveClass("android/net/Uri").newObject(stringArg(varArg.getObjectArg(0)));
        }
        if ("com/alibaba/one/android/inner/DeviceInfoCapturerFull->doCommandForString(I)Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, deviceInfoString(varArg.getIntArg(0)));
        }
        // 设备信息采集：按 libsgmain 插件 dex 的命令号表返回真实语义值
        if (DEVICE_INFO_SIG.equals(signature)) {
            int cmd = varArg.getIntArg(0);
            String v = deviceInfoString(cmd);
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_DEV] cmd=" + cmd + " -> " + v);
            }
            return new StringObject(vm, v);
        }
        // SPUtility2 SharedPreferences 读（C0113.m360 昵称缓存走这条）
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->readFromSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            DvmObject<?> a1 = varArg.getObjectArg(1);
            String key = a1 == null ? "" : String.valueOf(a1.getValue());
            String v = SP_STORE.getOrDefault(key, "");
            if (Boolean.getBoolean("sg.trace.sp")) {
                System.out.println("[SG_SP] readFromSPUnified key=" + key + " hit=" + (!v.isEmpty()));
            }
            return new StringObject(vm, v);
        }
        // SPUtility2 读
        if (signature.startsWith("com/taobao/wireless/security/adapter/common/SPUtility2->")
                && signature.contains("readFromFileUnifiedForNative")) {
            DvmObject<?> k = varArg.getObjectArg(0);
            String key = k == null ? "" : String.valueOf(k.getValue());
            String v = SP_STORE.getOrDefault(key, "");
            if (Boolean.getBoolean("sg.trace.sp")) {
                System.out.println("[SG_SP] read key=" + key + " hit=" + (!v.isEmpty())
                        + " len=" + v.length());
            }
            return new StringObject(vm, v);
        }
        return traceMissing(signature, super.callStaticObjectMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public DvmObject callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (signature.contains("edgecomputing/ProxyUtil->getProxyInstance")) {
            DvmObject<?> a0 = vaList.getObjectArg(0);
            String cn = a0 == null ? "" : String.valueOf(a0.getValue());
            System.out.println("[PROXY] " + cn);
            return cn.isEmpty() ? vm.resolveClass("java/lang/Object").newObject(null)
                    : vm.resolveClass(cn).newObject(null);
        }
        switch (signature) {
            case "java/lang/Thread->currentThread()Ljava/lang/Thread;":
                return vm.resolveClass("java/lang/Thread").newObject(Thread.currentThread());
            case "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "");
            case "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "6");
            case "android/app/Application->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
                return new ApplicationInfo(vm);
            case "android/net/Uri->parse(Ljava/lang/String;)Landroid/net/Uri;":
                return vm.resolveClass("android/net/Uri").newObject(null);
            case "com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin->getMainPluginClassLoader()Ljava/lang/ClassLoader;":
                // JNI_OnLoad 首个回调：插件类加载器
                return vm.resolveClass("java/lang/ClassLoader").newObject(null);
            // elapsedRealtime 语义是「自开机起的单调毫秒」，不能返回 epoch 墙上时钟。
            // SO 内用它做计时/超时/反调试判断，返回墙上时钟会得到错误结果。
            case "android/os/SystemClock->elapsedRealtime()J":
                return DvmLong.valueOf(vm, System.nanoTime() / 1_000_000L);
            case "com/taobao/wireless/security/adapter/common/SPUtility2->readFromSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;":
                DvmObject<?> spk = vaList.getObjectArg(1);
                return new StringObject(vm, spk == null ? "" : SP_STORE.getOrDefault(String.valueOf(spk.getValue()), ""));
            default:
                if (signature.startsWith("com/alibaba/one/android/sdk/OneMain->play(IIILjava/lang/Object;)Ljava/lang/Object;")) {
                    if (Boolean.getBoolean("sg.trace.jni")) {
                        int a = vaList.getIntArg(0), b = vaList.getIntArg(1), c = vaList.getIntArg(2);
                        DvmObject<?> o = vaList.getObjectArg(3);
                        System.out.println("[SG_PLAY] " + a + "," + b + ",0x" + Integer.toHexString(c)
                                + " arg=" + (o == null ? "null" : o.getObjectType().getName()
                                + "=" + String.valueOf(o.getValue())));
                    }
                    // 与 OneMain.smali 的 play() 一致：失败返回 null。
                    return null;
                }
                if ("com/taobao/wireless/security/adapter/common/SPUtility2->readSS(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, "");
                }
                if ("android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;".equals(signature)
                        || "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, "");
                }
                if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), null, bytesArg(vaList.getObjectArg(1))));
                }
                if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;Ljava/util/Map;[B)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), mapArg(vaList.getObjectArg(1)),
                            bytesArg(vaList.getObjectArg(2))));
                }
                if ("com/alibaba/minilibc/android/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
                    java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
                    String keyindex = stringArg(vaList.getObjectArg(1));
                    if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), headers, bytesArg(vaList.getObjectArg(2))));
                }
                if (DO_COMMAND_NATIVE.equals(signature) && isWorkerThread()) {
                    int cmd = vaList.getIntArg(0);
                    if (cmd == 22302) return new StringObject(vm, preferredUmt);
                }
                if ("com/alibaba/one/android/inner/DeviceInfoCapturerFull->getUid(Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, "10001");
                }
                if ("android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;".equals(signature)) {
                    return new ApplicationInfo(vm);
                }
                if ("com/alibaba/one/android/inner/DeviceInfoCapturer->doCommandForString(I)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, deviceInfoString(vaList.getIntArg(0)));
                }
                if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridgeHttps(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
                    java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
                    String keyindex = stringArg(vaList.getObjectArg(1));
                    if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), headers, bytesArg(vaList.getObjectArg(2))));
                }
                if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;".equals(signature)) {
                    java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
                    String keyindex = stringArg(vaList.getObjectArg(1));
                    if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), headers, bytesArg(vaList.getObjectArg(2))));
                }
                if ("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->sendReportBridge(Ljava/lang/String;Ljava/lang/String;Ljava/util/Map;[B)Ljava/lang/String;".equals(signature)) {
                    java.util.Map<String, String> headers = mapArg(vaList.getObjectArg(2));
                    String keyindex = stringArg(vaList.getObjectArg(1));
                    if (keyindex != null && !keyindex.isEmpty()) headers.put("keyindex", keyindex);
                    return new StringObject(vm, httpBridge(
                            stringArg(vaList.getObjectArg(0)), headers, bytesArg(vaList.getObjectArg(3))));
                }
                if ("com/alibaba/one/android/inner/DeviceInfoCapturerFull->doCommandForString(I)Ljava/lang/String;".equals(signature)) {
                    return new StringObject(vm, deviceInfoString(vaList.getIntArg(0)));
                }
                if (DEVICE_INFO_SIG.equals(signature)) {
                    int cmd = vaList.getIntArg(0);
                    String v = deviceInfoString(cmd);
                    if (Boolean.getBoolean("sg.trace.jni")) {
                        System.out.println("[SG_DEV_V] cmd=" + cmd + " -> " + v);
                    }
                    return new StringObject(vm, v);
                }
                return traceMissing(signature, super.callStaticObjectMethodV(vm, dvmClass, signature, vaList));
        }
    }

    // ===== 真机环境画像（路径需与 10101 init 参数同域）=====
    public static final String DATA_DIR = "/data/user/0/com.taobao.taobao";
    public static final String CODE_PATH = "/data/app/~~9j0QgXp3hA0yWk1VcJ2ZPw==/com.taobao.taobao-VeK8mPqLr2XwYz0aB1cD6e==/base.apk";

    // ===== Build 设备指纹（Google Pixel 2 / Android 8.1.0）=====
    // SG 的 DeviceInfoCapturer 采集设备指纹时会读 android.os.Build.* 静态字段。
    // 与 config/simulated-device.json、fork 的 AndroidEnvironment、DeviceEnvironment 同源。
    public static final String BUILD_MANUFACTURER = "Google";
    public static final String BUILD_BRAND = "google";
    public static final String BUILD_MODEL = "Pixel 2";
    public static final String BUILD_DEVICE = "walleye";
    public static final String BUILD_PRODUCT = "walleye";
    public static final String BUILD_BOARD = "walleye";
    public static final String BUILD_HARDWARE = "walleye";
    public static final String BUILD_FINGERPRINT =
            "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys";
    public static final String BUILD_ID = "OPM1.171019.011";
    public static final String BUILD_DISPLAY = "OPM1.171019.011";

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if ("android/os/SystemClock->elapsedRealtime()J".equals(signature)) {
            return System.nanoTime() / 1_000_000L;
        }
        return traceMissing(signature, super.callStaticLongMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if ("android/os/SystemClock->elapsedRealtime()J".equals(signature)) {
            return System.nanoTime() / 1_000_000L;
        }
        return traceMissing(signature, super.callStaticLongMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->writeSS(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z".equals(signature)) {
            return true;
        }
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false; // 监控/全链路采集开关：模拟环境统一关闭
        }
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->saveToSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)Z".equals(signature)) {
            DvmObject<?> k = varArg.getObjectArg(1), v = varArg.getObjectArg(2);
            if (k != null && v != null) {
                SP_STORE.put(String.valueOf(k.getValue()), String.valueOf(v.getValue()));
            }
            return true;
        }
        return traceMissing(signature, super.callStaticBooleanMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->writeSS(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z".equals(signature)) {
            return true;
        }
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false;
        }
        if (signature.contains("checkSelfPermission") || signature.contains("checkCallingOrSelfPermission")) {
            return true;
        }
        if (signature.startsWith("android/hardware/SensorManager->registerListener")) {
            sensorListener = vaList.getObjectArg(0);
            dispatchSensorEvent();
            return true;
        }
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->saveToSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)Z".equals(signature)) {
            DvmObject<?> k = vaList.getObjectArg(1), v = vaList.getObjectArg(2);
            if (k != null && v != null) {
                SP_STORE.put(String.valueOf(k.getValue()), String.valueOf(v.getValue()));
            }
            return true;
        }
        return traceMissing(signature, super.callStaticBooleanMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject dvmObject, String signature, VarArg varArg) {
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false;
        }
        if (signature.contains("checkSelfPermission") || signature.contains("checkCallingOrSelfPermission")) {
            return true;
        }
        if ("java/lang/Boolean->booleanValue()Z".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Boolean && (Boolean) v;
        }
        if (signature.startsWith("android/hardware/SensorManager->registerListener")) {
            sensorListener = varArg.getObjectArg(0);
            dispatchSensorEvent();
            return true;
        }
        if ("java/util/Iterator->hasNext()Z".equals(signature)) {
            Object it = dvmObject.getValue();
            return it instanceof java.util.Iterator && ((java.util.Iterator<?>) it).hasNext();
        }
        if ("java/util/Map->isEmpty()Z".equals(signature)
                || "java/util/HashMap->isEmpty()Z".equals(signature)
                || "android/util/ArrayMap->isEmpty()Z".equals(signature)) {
            Object v = dvmObject.getValue();
            return !(v instanceof java.util.Map) || ((java.util.Map<?, ?>) v).isEmpty();
        }
        if ("java/util/Map->containsKey(Ljava/lang/Object;)Z".equals(signature)
                || "java/util/HashMap->containsKey(Ljava/lang/Object;)Z".equals(signature)) {
            Object mapObj = dvmObject.getValue();
            Object k = varArg.getObjectArg(0);
            String key = k == null ? "" : String.valueOf(((DvmObject) k).getValue());
            return mapObj instanceof java.util.Map && ((java.util.Map<?, ?>) mapObj).containsKey(key);
        }
        return traceMissing(signature, super.callBooleanMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject dvmObject, String signature, VaList vaList) {
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false;
        }
        if (signature.contains("checkSelfPermission") || signature.contains("checkCallingOrSelfPermission")) {
            return true;
        }
        if ("java/lang/Boolean->booleanValue()Z".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Boolean && (Boolean) v;
        }
        if ("java/util/Map->isEmpty()Z".equals(signature)
                || "java/util/HashMap->isEmpty()Z".equals(signature)
                || "android/util/ArrayMap->isEmpty()Z".equals(signature)) {
            Object v = dvmObject.getValue();
            return !(v instanceof java.util.Map) || ((java.util.Map<?, ?>) v).isEmpty();
        }
        if (signature.startsWith("android/hardware/SensorManager->registerListener")) {
            sensorListener = vaList.getObjectArg(0);
            dispatchSensorEvent();
            return true;
        }
        return traceMissing(signature, super.callBooleanMethodV(vm, dvmObject, signature, vaList));
    }

    /** void 回调通用兜底：插件通知类方法直接吞掉 */
    private static boolean isNotifyLike(String sig) {
        return sig.startsWith("com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin->")
                || sig.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")
                || sig.startsWith("com/alibaba/wireless/security/framework/SGApmMonitorManager->")
                || sig.startsWith("com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->")
                || sig.startsWith("com/taobao/android/tbreakpad/")
                || sig.startsWith("android/view/Window->setCallback")
                || sig.startsWith("android/view/Display->getMetrics")
                || sig.startsWith("android/view/Display->getRealMetrics")
                || sig.startsWith("android/hardware/SensorManager->unregisterListener")
                || sig.startsWith("com/alibaba/wireless/security/securitybody/ApmSecurityBodyPluginAdapter->monitor")
                || sig.startsWith("com/alibaba/wireless/security/open/edgecomputing/ECMiscInfo->register")
                || sig.startsWith("com/alibaba/wireless/security/sgxdatainit/SGXDataInit->initPlugin")
                || sig.startsWith("com/alibaba/minilibc/android/DataReportJniBridge->initialize")
                || sig.startsWith("com/alibaba/one/android/inner/DeviceInfoCapturerFull->initialize")
                || sig.startsWith("com/alibaba/one/android/inner/DeviceInfoCapturer->initialize")
                || sig.startsWith("com/alibaba/one/android/inner/UserTrackBridge->")
                || sig.startsWith("com/alibaba/wireless/security/framework/utils/UserTrackMethodJniBridge->");
    }

    @Override
    public void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (SET_REQUEST_ST_LISTENER.equals(signature)) {
            registerRequestStListener(vm, varArg.getObjectArg(0), varArg.getObjectArg(1));
            return;
        }
        if ("com/alibaba/one/android/sdk/OneMain->initialize(Landroid/content/Context;)V".equals(signature)) {
            pendingOneMainContext = varArg.getObjectArg(0);
            return;
        }
        if (isNotifyLike(signature)) return;
        traceMissing(signature, null);
        super.callStaticVoidMethod(vm, dvmClass, signature, varArg);
    }

    @Override
    public void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (SET_REQUEST_ST_LISTENER.equals(signature)) {
            registerRequestStListener(vm, vaList.getObjectArg(0), vaList.getObjectArg(1));
            return;
        }
        if ("com/alibaba/one/android/sdk/OneMain->initialize(Landroid/content/Context;)V".equals(signature)) {
            pendingOneMainContext = vaList.getObjectArg(0);
            return;
        }
        if (isNotifyLike(signature)) return;
        traceMissing(signature, null);
        super.callStaticVoidMethodV(vm, dvmClass, signature, vaList);
    }

    /** MtopSetting stores this listener on the selected MtopConfig; no synchronous callback occurs. */
    private static void registerRequestStListener(BaseVM vm, DvmObject<?> instance, DvmObject<?> listener) {
        String key = instance == null || instance.getValue() == null ? "" : String.valueOf(instance.getValue());
        if (listener == null) {
            requestStListeners.remove(key);
        } else {
            vm.addGlobalObject(listener);
            requestStListeners.put(key, listener);
        }
    }

    /** 当前请求的受控 UMID；worker 22302 与 sub_10B554 hook 共用。 */
    private static volatile String preferredUmt = "";

    public static void setPreferredUmt(String umt) {
        preferredUmt = umt == null ? "" : umt.trim();
    }

    public static String preferredUmt() { return preferredUmt; }

    private static final String DO_COMMAND_NATIVE =
            "com/taobao/wireless/security/adapter/JNICLibrary->doCommandNative(I[Ljava/lang/Object;)Ljava/lang/Object;";

    /** worker 线程重入 doCommandNative 时只截获读 token，避开 unidbg 线程 JNI 栈问题。 */
    private static boolean isWorkerThread() {
        try {
            com.github.unidbg.thread.RunnableTask task = emulator.getThreadDispatcher().getRunningTask();
            return task instanceof com.github.unidbg.thread.ThreadTask;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** OneMain.initialize 在调试线程中触发；延后到主线程执行 initNative，避免并发修改调度器任务表。 */
    private static volatile DvmObject<?> pendingOneMainContext;

    public static DvmObject<?> takePendingOneMainContext() {
        DvmObject<?> context = pendingOneMainContext;
        pendingOneMainContext = null;
        return context;
    }

    /** native UMID 初始化完成时通过 CallbackHelper.onUpdated 回传 token。 */
    public static final java.util.concurrent.CountDownLatch UMID_CALLBACK =
            new java.util.concurrent.CountDownLatch(1);
    private static volatile String umidCallbackToken;
    private static volatile int umidCallbackCode = -1;

    public static String takeUmidCallbackToken() {
        String value = umidCallbackToken;
        umidCallbackToken = null;
        return value;
    }

    public static int lastUmidCallbackCode() { return umidCallbackCode; }

    private static void captureUmid(int code, DvmObject<?> token) {
        umidCallbackCode = code;
        if (token != null && token.getValue() != null) {
            umidCallbackToken = String.valueOf(token.getValue());
        }
        if (Boolean.getBoolean("sg.trace.jni")) {
            System.out.println("[SG_UMID_CALLBACK] code=" + code + " tokenLen="
                    + (umidCallbackToken == null ? 0 : umidCallbackToken.length()));
        }
        UMID_CALLBACK.countDown();
    }

    @Override
    public void callVoidMethod(BaseVM vm, DvmObject dvmObject, String signature, VarArg varArg) {
        if ("com/taobao/dp/util/CallbackHelper->onUpdated(IILjava/lang/String;)V".equals(signature)) {
            captureUmid(varArg.getIntArg(1), varArg.getObjectArg(2));
            return;
        }
        if (isNotifyLike(signature)) return;
        traceMissing(signature, null);
        super.callVoidMethod(vm, dvmObject, signature, varArg);
    }

    @Override
    public void callVoidMethodV(BaseVM vm, DvmObject dvmObject, String signature, VaList vaList) {
        if ("com/taobao/dp/util/CallbackHelper->onUpdated(IILjava/lang/String;)V".equals(signature)) {
            captureUmid(vaList.getIntArg(1), vaList.getObjectArg(2));
            return;
        }
        if (isNotifyLike(signature)) return;
        traceMissing(signature, null);
        super.callVoidMethodV(vm, dvmObject, signature, vaList);
    }

    // ===== native HTTP 桥 =====
    private static String stringArg(DvmObject<?> value) {
        return value == null || value.getValue() == null ? "" : String.valueOf(value.getValue());
    }

    private static byte[] bytesArg(DvmObject<?> value) {
        if (value instanceof ByteArray) return ((ByteArray) value).getValue();
        if (value != null && value.getValue() instanceof byte[]) return (byte[]) value.getValue();
        return new byte[0];
    }

    @SuppressWarnings("unchecked")
    private static java.util.Map<String, String> mapArg(DvmObject<?> value) {
        java.util.Map<String, String> out = new java.util.LinkedHashMap<String, String>();
        if (value != null && value.getValue() instanceof java.util.Map) {
            for (java.util.Map.Entry<?, ?> e : ((java.util.Map<?, ?>) value.getValue()).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        return out;
    }

    /**
     * 复刻 DataReportJniBridge：同步 POST 并由调用方解析 "code|body"。
     * URL/字节体均由 SG native 生成，服务端不构造 UMID 算法。
     */
    private static String httpBridge(String url, java.util.Map<String, String> headers, byte[] body) {
        if (url == null || url.isEmpty()) return "400|empty url";
        // Native 在 unidbg 下拿不到 SG 版本，URL 的 sv 为空/"(null)"；
        // 该参数进入 UMID 请求签名域，必须补成当前 SO 的 SDK 版本。
        if (url.contains("ynuf.aliapp.org") || url.contains("mum.alibabachengdun.com")) {
            url = url.replace("sv=(null)", "sv=" + com.taobao.search.config.TaobaoConstants.SG_SDK_VERSION)
                    .replaceAll("([?&])sv=(?=&|$)", "$1sv="
                            + com.taobao.search.config.TaobaoConstants.SG_SDK_VERSION);
        }
        java.net.HttpURLConnection conn = null;
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
            conn.setConnectTimeout(11000);
            conn.setReadTimeout(11000);
            conn.setRequestMethod("POST");
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "text/plain;charset=UTF-8");
            conn.setRequestProperty("Accept-Charset", "UTF-8");
            if (headers != null) {
                for (java.util.Map.Entry<String, String> e : headers.entrySet()) {
                    conn.setRequestProperty(e.getKey(), e.getValue());
                }
            }
            if (body != null && body.length > 0) conn.getOutputStream().write(body);
            int code = conn.getResponseCode();
            java.io.InputStream in = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            if (in != null) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                in.close();
            }
            String response = new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            log.info("[SG_NET] {} -> {} bytes={} responseLen={}",
                    url, code, body == null ? 0 : body.length, response.length());
            if (url.contains("ynuf.aliapp.org") && !"false".equalsIgnoreCase(
                    System.getProperty("sg.umid.adopt-ck", "true"))) {
                java.util.regex.Matcher ck = java.util.regex.Pattern
                        .compile("\"ck\"\\s*:\\s*\"([0-9a-fA-F]{32})\"").matcher(response);
                if (ck.find()) {
                    preferredUmt = ck.group(1);
                    log.info("[SG_NET] 采纳服务端 ck 作为本次 UMID len={}", preferredUmt.length());
                }
            }
            if (Boolean.getBoolean("sg.trace.net")) {
                log.info("[SG_NET_REQ] {}", body == null ? "" : new String(body, java.nio.charset.StandardCharsets.UTF_8));
                log.info("[SG_NET_RESP] {} {}", conn.getHeaderFields(), response);
            }
            return code + "|" + response;
        } catch (Throwable t) {
            log.warn("[SG_NET] {} 失败: {}", url, t.toString());
            return "1002|" + t;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // ===== SPUtility2 内存持久化（native 侧 SharedPreferences 桥）=====
    public static final java.util.Map<String, String> SP_STORE = new java.util.concurrent.ConcurrentHashMap<>();

    @Override
    public int callIntMethod(BaseVM vm, DvmObject dvmObject, String signature, VarArg varArg) {
        traceCall(signature);
        if (signature.contains("checkSelfPermission") || signature.contains("checkCallingOrSelfPermission")) return 0;
        if ("java/util/Map->size()I".equals(signature)
                || "java/util/HashMap->size()I".equals(signature)
                || "android/util/ArrayMap->size()I".equals(signature)
                || "java/util/Set->size()I".equals(signature)
                || "java/util/List->size()I".equals(signature)
                || "java/util/ArrayList->size()I".equals(signature)) {
            Object v = dvmObject.getValue();
            if (v instanceof java.util.Map) return ((java.util.Map<?, ?>) v).size();
            if (v instanceof java.util.Collection) return ((java.util.Collection<?>) v).size();
            return 0;
        }
        if ("android/hardware/Sensor->getType()I".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Number ? ((Number) v).intValue() : 1;
        }
        if ("java/lang/Integer->intValue()I".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Number ? ((Number) v).intValue() : 0;
        }
        if ("java/lang/StackTraceElement->getLineNumber()I".equals(signature)) {
            return 0;
        }
        if (signature.startsWith("com/taobao/wireless/security/adapter/datacollection/DeviceInfoCapturer->doCommandForInt")) {
            return 0;
        }
        return traceMissing(signature, super.callIntMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject dvmObject, String signature, VaList vaList) {
        traceCall(signature);
        if (signature.contains("checkSelfPermission") || signature.contains("checkCallingOrSelfPermission")) return 0;
        if ("android/hardware/Sensor->getType()I".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Number ? ((Number) v).intValue() : 1;
        }
        if ("java/lang/Integer->intValue()I".equals(signature)) {
            Object v = dvmObject.getValue();
            return v instanceof Number ? ((Number) v).intValue() : 0;
        }
        if ("java/lang/StackTraceElement->getLineNumber()I".equals(signature)) {
            return 0;
        }
        return traceMissing(signature, super.callIntMethodV(vm, dvmObject, signature, vaList));
    }

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        switch (signature) {
            case "com/uc2/crashsdk/JNIBridge->registerInfoCallback(Ljava/lang/String;IJI)I":
                return 0;
            case "com/alibaba/wireless/security/framework/utils/UserTrackMethodJniBridge->utAvaiable()I":
                return 0; // UT 埋点不可用
            case "com/alibaba/wireless/security/framework/utils/UserTrackMethodJniBridge->addUtRecord(Ljava/lang/String;IILjava/lang/String;JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I":
                return 0;
            case "com/alibaba/one/android/inner/UserTrackBridge->isUtAvaiable()I":
                return 1;
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerAccsListnerBridge()I":
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerOrangeListenerBridge()I":
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerWindVaneListenerBridge()I":
                return 0;
            case "com/taobao/wireless/security/adapter/umid/UmidAdapter->umidInitAdapter(I)I":
                // 真机实现调用 UMIDComponent.initUMIDSync(env) 成功后返回 1。
                // unidbg 里 UMID native 态由 10101/70102 链路自身累积，这里返回 1 表示已就绪。
                return 1;
            default: {
                if (signature.startsWith("com/taobao/wireless/security/adapter/common/SPUtility2->")
                        && signature.contains("saveToFileUnifiedForNative")) {
                    // (key, value, path, append?) -> 保存到内存 KV，返回 0 表示成功
                    DvmObject<?> k = varArg.getObjectArg(0), v = varArg.getObjectArg(1);
                    if (k != null && v != null) {
                        String sk = String.valueOf(k.getValue()), sv = String.valueOf(v.getValue());
                        SP_STORE.put(sk, sv);
                        if (Boolean.getBoolean("sg.trace.sp")) {
                            System.out.println("[SG_SP] save key=" + sk + " len=" + sv.length());
                        }
                    }
                    return 0;
                }
                return traceMissing(signature, super.callStaticIntMethod(vm, dvmClass, signature, varArg));
            }
        }
    }

    @Override
    public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        switch (signature) {
            case "com/uc2/crashsdk/JNIBridge->registerInfoCallback(Ljava/lang/String;IJI)I":
            case "com/alibaba/wireless/security/framework/utils/UserTrackMethodJniBridge->utAvaiable()I":
                return 0;
            case "com/alibaba/wireless/security/framework/utils/UserTrackMethodJniBridge->addUtRecord(Ljava/lang/String;IILjava/lang/String;JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I":
                return 0;
            case "com/alibaba/one/android/inner/UserTrackBridge->isUtAvaiable()I":
                return 1;
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerAccsListnerBridge()I":
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerOrangeListenerBridge()I":
            case "com/taobao/wireless/security/adapter/datareport/DataReportJniBridge->registerWindVaneListenerBridge()I":
                return 0;
            case "com/taobao/wireless/security/adapter/umid/UmidAdapter->umidInitAdapter(I)I":
                return 1;
            default: {
                if (signature.startsWith("com/taobao/wireless/security/adapter/common/SPUtility2->")
                        && signature.contains("saveToFileUnifiedForNative")) {
                    DvmObject<?> k = vaList.getObjectArg(0), v = vaList.getObjectArg(1);
                    if (k != null && v != null) {
                        SP_STORE.put(String.valueOf(k.getValue()), String.valueOf(v.getValue()));
                    }
                    return 0;
                }
                return traceMissing(signature, super.callStaticIntMethodV(vm, dvmClass, signature, vaList));
            }
        }
    }

    /** 通用回调（ClassLoader / Thread / StackTraceElement / getClassLoader），命中返回 DvmObject，未命中返回 null */
    private DvmObject commonCallback(BaseVM vm, String signature) {
        if (signature.endsWith("->getClassLoader()Ljava/lang/ClassLoader;")
                || signature.endsWith("->getPluginClassLoader()Ljava/lang/ClassLoader;")
                || signature.endsWith("->getMainPluginClassLoader()Ljava/lang/ClassLoader;")) {
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        if ("java/lang/ClassLoader->findClass(Ljava/lang/String;)Ljava/lang/Class;".equals(signature)) {
            // 参数在调用处单独取，这里只标记；实际走 overload
            return null;
        }
        if (signature.startsWith("android/view/MotionEvent->obtain")) {
            return vm.resolveClass("android/view/MotionEvent").newObject(null);
        }
        if ("java/lang/Thread->currentThread()Ljava/lang/Thread;".equals(signature)) {
            return vm.resolveClass("java/lang/Thread").newObject(Thread.currentThread());
        }
        if ("java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;".equals(signature)) {
            // 反调试/环境检测：返回伪造的常规 Android 调用栈（不暴露宿主 Java 环境）
            DvmClass ste = vm.resolveClass("java/lang/StackTraceElement");
            return new ArrayObject(
                    ste.newObject("dalvik.system.VMStack.getThreadStackTrace"),
                    ste.newObject("com.taobao.taobao.main"));
        }
        if (signature.startsWith("java/lang/StackTraceElement->")) {
            String m = signature.substring(signature.indexOf("->") + 2);
            if (m.startsWith("getClassName()") || m.startsWith("getMethodName()")
                    || m.startsWith("getFileName()")) {
                // value 在实例上，需调用者提供——此 helper 只处理静态场景，实例场景在方法内处理
                return null;
            }
            if (m.startsWith("isNativeMethod()")) return DvmBoolean.valueOf(vm, false);
        }
        return null;
    }

    @Override
    public DvmObject callObjectMethod(BaseVM vm, DvmObject dvmObject, String signature, VarArg varArg) {
        traceCall(signature);
        if (signature.contains("edgecomputing/ProxyUtil->getProxyInstance")) {
            DvmObject<?> a0 = varArg.getObjectArg(0);
            String cn = a0 == null ? "" : String.valueOf(a0.getValue());
            System.out.println("[PROXY] " + cn);
            return cn.isEmpty() ? vm.resolveClass("java/lang/Object").newObject(null)
                    : vm.resolveClass(cn).newObject(null);
        }
        if (signature.contains("getSystemService")) log.debug("CALL_OBJ {}", signature);
        // 通用 ClassLoader 获取
        if (signature.endsWith("->getClassLoader()Ljava/lang/ClassLoader;")) {
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        if ("java/lang/ClassLoader->findClass(Ljava/lang/String;)Ljava/lang/Class;".equals(signature)) {
            String name = String.valueOf(varArg.getObjectArg(0).getValue());
            if (Boolean.getBoolean("sg.trace.jni")) System.out.println("[SG_FIND_CLASS] " + name);
            return vm.resolveClass(name);
        }
        if (signature.startsWith("android/view/MotionEvent->obtain")) {
            return vm.resolveClass("android/view/MotionEvent").newObject(null);
        }
        if ("java/lang/Thread->currentThread()Ljava/lang/Thread;".equals(signature)) {
            return vm.resolveClass("java/lang/Thread").newObject(Thread.currentThread());
        }
        if ("java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;".equals(signature)) {
            // 反调试/环境检测：返回伪造的常规 Android 调用栈（不暴露宿主 Java 环境）
            DvmClass ste = vm.resolveClass("java/lang/StackTraceElement");
            return new ArrayObject(
                    ste.newObject("dalvik.system.VMStack.getThreadStackTrace"),
                    ste.newObject("com.taobao.taobao.main"));
        }
        if (signature.startsWith("java/lang/StackTraceElement->")) {
            String m = signature.substring(signature.indexOf("->") + 2);
            if (m.startsWith("getClassName()") || m.startsWith("getMethodName()")
                    || m.startsWith("getFileName()")) {
                Object v = dvmObject.getValue();
                return new StringObject(vm, v == null ? "" : String.valueOf(v));
            }
            if (m.startsWith("isNativeMethod()")) return DvmBoolean.valueOf(vm, false);
            if (m.startsWith("getLineNumber()")) return DvmInteger.valueOf(vm, 0);
        }
        if ("java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)
                || "java/util/HashMap->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)
                || "android/util/ArrayMap->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)) {
            Object mapObj = dvmObject.getValue();
            Object k = varArg.getObjectArg(0);
            Object o = mapObj instanceof java.util.Map && k instanceof DvmObject
                    ? ((java.util.Map<?, ?>) mapObj).get(((DvmObject<?>) k).getValue()) : null;
            return o instanceof DvmObject ? (DvmObject<?>) o
                    : vm.resolveClass("java/lang/Object").newObject(o);
        }
        if ("java/util/List->get(I)Ljava/lang/Object;".equals(signature)
                || "java/util/ArrayList->get(I)Ljava/lang/Object;".equals(signature)) {
            Object listObj = dvmObject.getValue();
            if (listObj instanceof java.util.List) {
                Object o = ((java.util.List<?>) listObj).get(varArg.getIntArg(0));
                if (o instanceof DvmObject) return (DvmObject<?>) o;
                return vm.resolveClass("java/lang/Object").newObject(o);
            }
            return null;
        }
        if ("java/util/List->iterator()Ljava/util/Iterator;".equals(signature)
                || "java/util/ArrayList->iterator()Ljava/util/Iterator;".equals(signature)) {
            Object listObj = dvmObject.getValue();
            return vm.resolveClass("java/util/Iterator").newObject(
                    listObj instanceof java.util.List ? ((java.util.List<?>) listObj).iterator()
                            : new java.util.ArrayList<>().iterator());
        }
        if (signature.contains("->getSystemService(Ljava/lang/String;)Ljava/lang/Object;")) {
            String svc = String.valueOf(varArg.getObjectArg(0).getValue());
            log.debug("SYSTEM_SERVICE {}", svc);
            if ("sensor".equals(svc)) return vm.resolveClass("android/hardware/SensorManager").newObject(null);
            if ("window".equals(svc)) return vm.resolveClass("android/view/WindowManager").newObject(null);
            if ("wifi".equals(svc)) return vm.resolveClass("android/net/wifi/WifiManager").newObject(null);
            if ("phone".equals(svc)) return vm.resolveClass("android/telephony/TelephonyManager").newObject(null);
            if ("activity".equals(svc)) return vm.resolveClass("android/app/ActivityManager").newObject(null);
            return vm.resolveClass("java/lang/Object").newObject(null);
        }
        if ("android/content/Context->getContentResolver()Landroid/content/ContentResolver;".equals(signature)
                || "android/content/ContextWrapper->getContentResolver()Landroid/content/ContentResolver;".equals(signature)) {
            return vm.resolveClass("android/content/ContentResolver").newObject(null);
        }
        if ("android/content/ContentResolver->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;".equals(signature)) {
            return null;
        }
        if (signature.startsWith("android/view/WindowManager->getDefaultDisplay")) {
            return vm.resolveClass("android/view/Display").newObject(null);
        }
        if (signature.startsWith("android/view/Display->getMode")) {
            return vm.resolveClass("android/view/Display$Mode").newObject(null);
        }
        if (signature.startsWith("android/view/Display->getSupportedModes")) {
            return vm.resolveClass("[Landroid/view/Display$Mode;").newObject(
                    new DvmObject[]{vm.resolveClass("android/view/Display$Mode").newObject(null)});
        }
        if (signature.startsWith("android/net/wifi/WifiManager->getDhcpInfo")) {
            return vm.resolveClass("android/net/DhcpInfo").newObject(null);
        }
        if (signature.startsWith("android/content/pm/PackageManager->resolveActivity")) {
            return vm.resolveClass("android/content/pm/ResolveInfo").newObject(null);
        }
        if (signature.startsWith("android/app/Activity->getWindow")) {
            return vm.resolveClass("android/view/Window").newObject(null);
        }
        if ("android/hardware/SensorManager->getDefaultSensor(I)Landroid/hardware/Sensor;".equals(signature)
                || "android/hardware/SensorManager->getDefaultSensor(IZ)Landroid/hardware/Sensor;".equals(signature)) {
            return vm.resolveClass("android/hardware/Sensor").newObject(varArg.getIntArg(0));
        }
        if (signature.startsWith("android/view/MotionEvent->")) {
            if (signature.contains("getDevice()")) {
                return vm.resolveClass("android/view/InputDevice").newObject(null);
            }
            if (signature.contains(")F")) return vm.resolveClass("java/lang/Float").newObject(1.0f);
            if (signature.contains(")J")) return DvmLong.valueOf(vm, System.currentTimeMillis());
            return DvmInteger.valueOf(vm, 0);
        }
        if (signature.startsWith("android/view/InputDevice->")) return DvmInteger.valueOf(vm, 0x1002);
        if (signature.startsWith("android/hardware/Sensor->")) {
            String m = signature.substring(signature.indexOf("->") + 2);
            if (m.startsWith("getName()") || m.startsWith("getVendor()") || m.startsWith("getStringType()")) {
                return new StringObject(vm, "sensor");
            }
            if (m.contains(")F")) return vm.resolveClass("java/lang/Float").newObject(1.0f);
            if (m.contains(")I")) return DvmInteger.valueOf(vm, 1);
            return new StringObject(vm, "");
        }
        if (signature.startsWith("com/alibaba/wireless/security/securitybody/SecurityBodyAdapter->doAdapter")) {
            // securitybody 无感风控组件：模拟环境返回空串让主流程继续
            return new StringObject(vm, "");
        }
    // Map/Set 迭代链：10401 等 native 命令会遍历 paramMap.keySet()
    if ("java/util/HashMap->keySet()Ljava/util/Set;".equals(signature)
            || "java/util/Map->keySet()Ljava/util/Set;".equals(signature)) {
        Object mapObj = dvmObject.getValue();
        java.util.Set<?> keys = mapObj instanceof java.util.Map
                ? ((java.util.Map<?, ?>) mapObj).keySet() : new java.util.LinkedHashSet<Object>();
        return vm.resolveClass("java/util/Set").newObject(keys);
    }
    if ("java/util/HashMap->entrySet()Ljava/util/Set;".equals(signature)
            || "java/util/Map->entrySet()Ljava/util/Set;".equals(signature)) {
        Object mapObj = dvmObject.getValue();
        java.util.Set<?> entries = mapObj instanceof java.util.Map
                ? ((java.util.Map<?, ?>) mapObj).entrySet() : new java.util.LinkedHashSet<Object>();
        return vm.resolveClass("java/util/Set").newObject(entries);
    }
    if ("java/util/Set->toArray()[Ljava/lang/Object;".equals(signature)
            || "java/util/Collection->toArray()[Ljava/lang/Object;".equals(signature)) {
        Object col = dvmObject.getValue();
        java.util.Collection<?> c = col instanceof java.util.Collection
                ? (java.util.Collection<?>) col : new java.util.ArrayList<Object>();
        DvmObject<?>[] arr = new DvmObject<?>[c.size()];
        int idx = 0;
        for (Object o : c) {
            if (o instanceof java.util.Map.Entry) {
                arr[idx++] = vm.resolveClass("java/util/Map$Entry").newObject(o);
            } else {
                arr[idx++] = new StringObject(vm, String.valueOf(o));
            }
        }
        return new ArrayObject(arr);
    }
    if ("java/util/Set->iterator()Ljava/util/Iterator;".equals(signature)
            || "java/util/Collection->iterator()Ljava/util/Iterator;".equals(signature)) {
        Object col = dvmObject.getValue();
        java.util.Iterator<?> it = col instanceof java.util.Collection
                ? ((java.util.Collection<?>) col).iterator() : new java.util.ArrayList<Object>().iterator();
        return vm.resolveClass("java/util/Iterator").newObject(it);
    }
    if ("java/util/Iterator->next()Ljava/lang/Object;".equals(signature)) {
        Object itObj = dvmObject.getValue();
        if (itObj instanceof java.util.Iterator) {
            Object n = ((java.util.Iterator<?>) itObj).next();
            if (n instanceof java.util.Map.Entry) {
                java.util.Map.Entry<?, ?> e = (java.util.Map.Entry<?, ?>) n;
                return vm.resolveClass("java/util/Map$Entry").newObject(e);
            }
            return new StringObject(vm, String.valueOf(n));
        }
        return null;
    }
    if ("java/util/Map$Entry->getKey()Ljava/lang/Object;".equals(signature)) {
        Object v = dvmObject.getValue();
        Object k = v instanceof java.util.Map.Entry ? ((java.util.Map.Entry<?, ?>) v).getKey() : "";
        return new StringObject(vm, String.valueOf(k));
    }
    if ("java/util/Map$Entry->getValue()Ljava/lang/Object;".equals(signature)) {
        Object v = dvmObject.getValue();
        Object val = v instanceof java.util.Map.Entry ? ((java.util.Map.Entry<?, ?>) v).getValue() : "";
        return new StringObject(vm, String.valueOf(val));
    }
    // HashMap put/get：value 为真实 Map
    if (signature.startsWith("java/util/HashMap->put(Ljava/lang/Object;Ljava/lang/Object;)")) {
            Object mapObj = dvmObject.getValue();
            if (mapObj instanceof java.util.Map) {
                Object k = varArg.getObjectArg(0), v = varArg.getObjectArg(1);
                String key = k == null ? "" : String.valueOf(((DvmObject) k).getValue());
                String val = v == null ? "" : String.valueOf(((DvmObject) v).getValue());
                System.out.println("[JNI] HashMap.put(" + key + ", len=" + val.length() + ")");
                java.util.function.BiConsumer<String, String> probe = PROBE_MAP_PUT;
                if (probe != null) probe.accept(key, val);
                return new StringObject(vm, String.valueOf(
                        ((java.util.Map<String, Object>) mapObj).put(key, val)));
            }
        }
        if (signature.startsWith("java/util/HashMap->get(Ljava/lang/Object;)")) {
            Object mapObj = dvmObject.getValue();
            if (mapObj instanceof java.util.Map) {
                Object k = varArg.getObjectArg(0);
                String key = k == null ? "" : String.valueOf(((DvmObject) k).getValue());
                Object val = ((java.util.Map<String, Object>) mapObj).get(key);
                return val == null ? null : new StringObject(vm, String.valueOf(val));
            }
        }
        switch (signature) {
            // 与 callObjectMethodV 相同的 Context/File/PM 家族（ARM64 标准调用走非 V 版本）
            case "android/content/Context->getPackageName()Ljava/lang/String;":
            case "android/content/ContextWrapper->getPackageName()Ljava/lang/String;":
            case "android/app/Application->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, PROCESS_NAME);
            case "android/content/Context->getPackageCodePath()Ljava/lang/String;":
            case "android/content/ContextWrapper->getPackageCodePath()Ljava/lang/String;":
                return new StringObject(vm, CODE_PATH);
            case "android/content/Context->getFilesDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getFilesDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/files");
            case "android/content/Context->getCacheDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getCacheDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/cache");
            case "android/content/Context->getDataDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getDataDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR);
            case "android/content/Context->getDir(Ljava/lang/String;I)Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(
                        DATA_DIR + "/app_" + varArg.getObjectArg(0).getValue());
            case "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;":
            case "android/content/ContextWrapper->getPackageManager()Landroid/content/pm/PackageManager;":
                return vm.resolveClass("android/content/pm/PackageManager").newObject(null);
            case "android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
            case "android/content/ContextWrapper->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
                return new ApplicationInfo(vm);
            case "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;":
                return vm.resolveClass("android/content/pm/PackageInfo").newObject(null);
            case "android/content/pm/PackageManager->getInstalledPackages(I)Ljava/util/List;": {
                log.info("getInstalledPackages called");
                String[] pkgs = {"com.android.chrome", "com.google.android.gms",
                        "com.google.android.apps.maps", "com.google.android.youtube",
                        "com.android.vending", "com.google.android.gm",
                        "com.google.android.apps.photos", "com.google.android.calendar",
                        "com.google.android.dialer", "com.google.android.apps.messaging",
                        "com.tencent.mm", "com.tencent.mobileqq", "com.eg.android.AlipayGphone",
                        "com.jingdong.app.mall", "com.xunmeng.pinduoduo", "com.sina.weibo",
                        "com.ss.android.ugc.aweme", "com.zhiliaoapp.musically",
                        "com.netease.cloudmusic", "com.taobao.idlefish"};
                java.util.ArrayList<DvmObject> list = new java.util.ArrayList<>();
                DvmClass pi = vm.resolveClass("android/content/pm/PackageInfo");
                for (String p : pkgs) list.add(pi.newObject(p));
                for (int i = 0; i < 180; i++) list.add(pi.newObject("com.android.app" + i));
                return vm.resolveClass("java/util/ArrayList").newObject(list);
            }
            case "java/io/File->getAbsolutePath()Ljava/lang/String;":
            case "java/io/File->getPath()Ljava/lang/String;":
                return new StringObject(vm, String.valueOf(dvmObject.getValue()));
            case "java/io/File->exists()Z":
                return DvmBoolean.valueOf(vm, new java.io.File(String.valueOf(dvmObject.getValue())).exists());
            case "java/io/File->mkdirs()Z":
            case "java/io/File->isDirectory()Z":
                return DvmBoolean.valueOf(vm, true);
            case "java/lang/Object->toString()Ljava/lang/String;":
                return new StringObject(vm, String.valueOf(dvmObject.getValue()));
            case "java/util/Map->toString()Ljava/lang/String;":
            case "java/util/HashMap->toString()Ljava/lang/String;":
                return new StringObject(vm, "{}");
            case "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;":
                return vm.resolveClass(String.valueOf(varArg.getObjectArg(0).getValue())).newObject(null);
            case "android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;":
                return new ApplicationInfo(vm);
            case "android/content/Context->getContentResolver()Landroid/content/ContentResolver;":
            case "android/content/ContextWrapper->getContentResolver()Landroid/content/ContentResolver;":
                return vm.resolveClass("android/content/ContentResolver").newObject(null);
            case "android/content/ContentResolver->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;":
                return null;
            default:
                return traceMissing(signature, super.callObjectMethod(vm, dvmObject, signature, varArg));
        }
    }

    @Override
    public DvmObject callObjectMethodV(BaseVM vm, DvmObject dvmObject, String signature, VaList vaList) {
        traceCall(signature);
        if (signature.contains("edgecomputing/ProxyUtil->getProxyInstance")) {
            DvmObject<?> a0 = vaList.getObjectArg(0);
            String cn = a0 == null ? "" : String.valueOf(a0.getValue());
            System.out.println("[PROXY] " + cn);
            return cn.isEmpty() ? vm.resolveClass("java/lang/Object").newObject(null)
                    : vm.resolveClass(cn).newObject(null);
        }
        if (signature.contains("getSystemService")) log.debug("CALL_OBJ_V {}", signature);
        // 通用 ClassLoader 获取（V 版本）
        if (signature.endsWith("->getClassLoader()Ljava/lang/ClassLoader;")) {
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        if ("java/lang/ClassLoader->findClass(Ljava/lang/String;)Ljava/lang/Class;".equals(signature)) {
            String name = String.valueOf(vaList.getObjectArg(0).getValue());
            if (Boolean.getBoolean("sg.trace.jni")) System.out.println("[SG_FIND_CLASS_V] " + name);
            return vm.resolveClass(name);
        }
        if ("java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)
                || "java/util/HashMap->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)
                || "android/util/ArrayMap->get(Ljava/lang/Object;)Ljava/lang/Object;".equals(signature)) {
            Object mapObj = dvmObject.getValue();
            Object k = vaList.getObjectArg(0);
            Object o = mapObj instanceof java.util.Map && k instanceof DvmObject
                    ? ((java.util.Map<?, ?>) mapObj).get(((DvmObject<?>) k).getValue()) : null;
            return o instanceof DvmObject ? (DvmObject<?>) o
                    : vm.resolveClass("java/lang/Object").newObject(o);
        }
        if ("java/util/List->get(I)Ljava/lang/Object;".equals(signature)
                || "java/util/ArrayList->get(I)Ljava/lang/Object;".equals(signature)) {
            Object listObj = dvmObject.getValue();
            if (listObj instanceof java.util.List) {
                Object o = ((java.util.List<?>) listObj).get(vaList.getIntArg(0));
                if (o instanceof DvmObject) return (DvmObject<?>) o;
                return vm.resolveClass("java/lang/Object").newObject(o);
            }
            return null;
        }
        if ("java/util/List->iterator()Ljava/util/Iterator;".equals(signature)
                || "java/util/ArrayList->iterator()Ljava/util/Iterator;".equals(signature)) {
            Object listObj = dvmObject.getValue();
            return vm.resolveClass("java/util/Iterator").newObject(
                    listObj instanceof java.util.List ? ((java.util.List<?>) listObj).iterator()
                            : new java.util.ArrayList<>().iterator());
        }
        if ("android/content/Context->getSystemService(Ljava/lang/String;)Ljava/lang/Object;".equals(signature)
                || "android/content/ContextWrapper->getSystemService(Ljava/lang/String;)Ljava/lang/Object;".equals(signature)) {
            String svc = String.valueOf(vaList.getObjectArg(0).getValue());
            log.debug("SYSTEM_SERVICE {}", svc);
            if ("sensor".equals(svc)) return vm.resolveClass("android/hardware/SensorManager").newObject(null);
            if ("window".equals(svc)) return vm.resolveClass("android/view/WindowManager").newObject(null);
            if ("wifi".equals(svc)) return vm.resolveClass("android/net/wifi/WifiManager").newObject(null);
            if ("phone".equals(svc)) return vm.resolveClass("android/telephony/TelephonyManager").newObject(null);
            if ("activity".equals(svc)) return vm.resolveClass("android/app/ActivityManager").newObject(null);
            return vm.resolveClass("java/lang/Object").newObject(null);
        }
        if ("android/content/Context->getContentResolver()Landroid/content/ContentResolver;".equals(signature)
                || "android/content/ContextWrapper->getContentResolver()Landroid/content/ContentResolver;".equals(signature)) {
            return vm.resolveClass("android/content/ContentResolver").newObject(null);
        }
        if ("android/content/ContentResolver->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;".equals(signature)) {
            return null;
        }
        if (signature.startsWith("android/view/WindowManager->getDefaultDisplay")) {
            return vm.resolveClass("android/view/Display").newObject(null);
        }
        if (signature.startsWith("android/view/Display->getMode")) {
            return vm.resolveClass("android/view/Display$Mode").newObject(null);
        }
        if (signature.startsWith("android/view/Display->getSupportedModes")) {
            return vm.resolveClass("[Landroid/view/Display$Mode;").newObject(
                    new DvmObject[]{vm.resolveClass("android/view/Display$Mode").newObject(null)});
        }
        if (signature.startsWith("android/net/wifi/WifiManager->getDhcpInfo")) {
            return vm.resolveClass("android/net/DhcpInfo").newObject(null);
        }
        if (signature.startsWith("android/content/pm/PackageManager->resolveActivity")) {
            return vm.resolveClass("android/content/pm/ResolveInfo").newObject(null);
        }
        if (signature.startsWith("android/app/Activity->getWindow")) {
            return vm.resolveClass("android/view/Window").newObject(null);
        }
        if ("android/hardware/SensorManager->getDefaultSensor(I)Landroid/hardware/Sensor;".equals(signature)
                || "android/hardware/SensorManager->getDefaultSensor(IZ)Landroid/hardware/Sensor;".equals(signature)) {
            return vm.resolveClass("android/hardware/Sensor").newObject(vaList.getIntArg(0));
        }
        if (signature.startsWith("android/view/MotionEvent->")) {
            if (signature.contains("getDevice()")) {
                return vm.resolveClass("android/view/InputDevice").newObject(null);
            }
            if (signature.contains(")F")) return vm.resolveClass("java/lang/Float").newObject(1.0f);
            if (signature.contains(")J")) return DvmLong.valueOf(vm, System.currentTimeMillis());
            return DvmInteger.valueOf(vm, 0);
        }
        if (signature.startsWith("android/view/InputDevice->")) return DvmInteger.valueOf(vm, 0x1002);
        if (signature.startsWith("android/hardware/Sensor->")) {
            String m = signature.substring(signature.indexOf("->") + 2);
            if (m.startsWith("getName()") || m.startsWith("getVendor()") || m.startsWith("getStringType()")) {
                return new StringObject(vm, "sensor");
            }
            if (m.contains(")F")) return vm.resolveClass("java/lang/Float").newObject(1.0f);
            if (m.contains(")I")) return DvmInteger.valueOf(vm, 1);
            return new StringObject(vm, "");
        }
        switch (signature) {
            // Context 家族（10101 init 会顺 Context 走一圈）
            case "android/content/Context->getPackageName()Ljava/lang/String;":
            case "android/content/ContextWrapper->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, PROCESS_NAME);
            case "android/content/Context->getPackageCodePath()Ljava/lang/String;":
            case "android/content/ContextWrapper->getPackageCodePath()Ljava/lang/String;":
                return new StringObject(vm, CODE_PATH);
            case "android/content/Context->getFilesDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getFilesDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/files");
            case "android/content/Context->getCacheDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getCacheDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/cache");
            case "android/content/Context->getDataDir()Ljava/io/File;":
            case "android/content/ContextWrapper->getDataDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(DATA_DIR);
            case "android/content/Context->getDir(Ljava/lang/String;I)Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(
                        DATA_DIR + "/app_" + vaList.getObjectArg(0).getValue());
            case "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;":
            case "android/content/ContextWrapper->getPackageManager()Landroid/content/pm/PackageManager;":
                return vm.resolveClass("android/content/pm/PackageManager").newObject(null);
            case "android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
            case "android/content/ContextWrapper->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
                return new ApplicationInfo(vm);
            case "android/content/Context->getSystemService(Ljava/lang/String;)Ljava/lang/Object;":
            case "android/content/ContextWrapper->getSystemService(Ljava/lang/String;)Ljava/lang/Object;":
                return vm.resolveClass("java/lang/Object").newObject(null);
            // PackageManager
            case "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;":
                return vm.resolveClass("android/content/pm/PackageInfo").newObject(null);
            case "android/content/pm/PackageManager->getInstalledPackages(I)Ljava/util/List;": {
                log.info("getInstalledPackages called");
                String[] pkgs = {"com.android.chrome", "com.google.android.gms",
                        "com.google.android.apps.maps", "com.google.android.youtube",
                        "com.android.vending", "com.google.android.gm",
                        "com.google.android.apps.photos", "com.google.android.calendar",
                        "com.google.android.dialer", "com.google.android.apps.messaging",
                        "com.tencent.mm", "com.tencent.mobileqq", "com.eg.android.AlipayGphone",
                        "com.jingdong.app.mall", "com.xunmeng.pinduoduo", "com.sina.weibo",
                        "com.ss.android.ugc.aweme", "com.zhiliaoapp.musically",
                        "com.netease.cloudmusic", "com.taobao.idlefish"};
                java.util.ArrayList<DvmObject> list = new java.util.ArrayList<>();
                DvmClass pi = vm.resolveClass("android/content/pm/PackageInfo");
                for (String p : pkgs) list.add(pi.newObject(p));
                for (int i = 0; i < 180; i++) list.add(pi.newObject("com.android.app" + i));
                return vm.resolveClass("java/util/ArrayList").newObject(list);
            }
            // File
            case "java/io/File->getAbsolutePath()Ljava/lang/String;":
            case "java/io/File->getPath()Ljava/lang/String;":
                return new StringObject(vm, String.valueOf(dvmObject.getValue()));
            case "java/io/File->exists()Z":
                return DvmBoolean.valueOf(vm, new java.io.File(String.valueOf(dvmObject.getValue())).exists());
            case "java/io/File->mkdirs()Z":
                return DvmBoolean.valueOf(vm, true);
            case "java/io/File->isDirectory()Z":
                return DvmBoolean.valueOf(vm, true);
            // 原有回调
            case "java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;":
                // 伪造常规 Android 栈，防止 SDK 探测宿主真实 Java 环境
                DvmClass ste = vm.resolveClass("java/lang/StackTraceElement");
                return new ArrayObject(
                        ste.newObject("dalvik.system.VMStack.getThreadStackTrace"),
                        ste.newObject("com.taobao.taobao.main"));
            case "java/lang/StackTraceElement->getClassName()Ljava/lang/String;":
            case "java/lang/StackTraceElement->getMethodName()Ljava/lang/String;":
            case "java/lang/StackTraceElement->getFileName()Ljava/lang/String;":
                Object v = dvmObject.getValue();
                return new StringObject(vm, v == null ? "" : String.valueOf(v));
            case "java/lang/StackTraceElement->isNativeMethod()Z":
                return DvmBoolean.valueOf(vm, false);
            case "java/lang/StackTraceElement->getLineNumber()I":
                return DvmInteger.valueOf(vm, 0);
            case "android/app/Application->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, PROCESS_NAME);
            case "android/content/ContentResolver->call(Landroid/net/Uri;Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)Landroid/os/Bundle;":
                return vm.resolveClass("android/os/Bundle").newObject(null);
            case "android/os/Bundle->getString(Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "");
            case "android/os/Bundle->getBytes(Ljava/lang/String;)[B":
                return new ByteArray(vm, new byte[0]);
            case "java/net/NetworkInterface->getHardwareAddress()[B":
                return new ByteArray(vm, macAddress());
            default:
                return traceMissing(signature, super.callObjectMethodV(vm, dvmObject, signature, vaList));
        }
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (signature.endsWith("SensorEventWrapper->timestamp:J")
                || signature.endsWith("SensorEvent->timestamp:J")) {
            Object v = dvmObject.getValue();
            if (v instanceof java.util.Map) {
                Object t = ((java.util.Map<?, ?>) v).get("timestamp");
                if (t instanceof Number) return ((Number) t).longValue();
            }
            return System.nanoTime();
        }
        return traceMissing(signature, super.getLongField(vm, dvmObject, signature));
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (signature.endsWith("SensorEventWrapper->accuracy:I")
                || signature.endsWith("SensorEventWrapper->sensorType:I")
                || signature.endsWith("SensorEvent->accuracy:I")) {
            Object v = dvmObject.getValue();
            if (v instanceof java.util.Map) {
                Object t = ((java.util.Map<?, ?>) v).get(
                        signature.endsWith("accuracy:I") ? "accuracy" : "sensorType");
                if (t instanceof Number) return ((Number) t).intValue();
            }
            return 1;
        }
        if (signature.contains("DisplayMetrics->widthPixels")
                || signature.contains("DisplayMetrics->heightPixels")) {
            return 1080;
        }
        if (signature.contains("DisplayMetrics->densityDpi")) return 420;
        if (signature.contains("Display$Mode->getModeId")) return 1;
        if (signature.contains("Display$Mode->getPhysicalWidth")) return 1080;
        if (signature.contains("Display$Mode->getPhysicalHeight")) return 2400;
        if (signature.endsWith("DhcpInfo->gateway:I")) return 0;
        return traceMissing(signature, super.getIntField(vm, dvmObject, signature));
    }

    @Override
    public float getFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (signature.contains("DisplayMetrics->density")) return 2.75f;
        if (signature.contains("DisplayMetrics->scaledDensity")) return 2.75f;
        if (signature.contains("DisplayMetrics->xdpi")) return 420f;
        if (signature.contains("DisplayMetrics->ydpi")) return 420f;
        if (signature.contains("Display$Mode->getRefreshRate")) return 60f;
        return traceMissing(signature, super.getFloatField(vm, dvmObject, signature));
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        switch (signature) {
            case "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper->values:[F":
                return new com.github.unidbg.linux.android.dvm.array.FloatArray(vm,
                        new float[]{0.1f, 0.2f, 0.3f});
            case "android/hardware/SensorEvent->values:[F":
                return new com.github.unidbg.linux.android.dvm.array.FloatArray(vm,
                        new float[]{0.1f, 0.2f, 0.3f});
            case "android/hardware/SensorEvent->sensor:Landroid/hardware/Sensor;": {
                Object v = dvmObject.getValue();
                Object s = v instanceof java.util.Map ? ((java.util.Map<?, ?>) v).get("sensor") : null;
                return s instanceof DvmObject ? (DvmObject<?>) s
                        : vm.resolveClass("android/hardware/Sensor").newObject(1);
            }
            case "android/app/ApplicationInfo->sourceDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->sourceDir:Ljava/lang/String;":
            case "android/app/ApplicationInfo->publicSourceDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->publicSourceDir:Ljava/lang/String;":
            case "android/app/ApplicationInfo->scanSourceDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->scanSourceDir:Ljava/lang/String;":
                return new StringObject(vm, CODE_PATH);
            case "android/app/ApplicationInfo->dataDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->dataDir:Ljava/lang/String;":
                return new StringObject(vm, DATA_DIR);
            case "android/app/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;":
                return new StringObject(vm, "/data/app/~~9j0QgXp3hA0yWk1VcJ2ZPw==/com.taobao.taobao-VeK8mPqLr2XwYz0aB1cD6e==/lib/arm64");
            case "android/app/ApplicationInfo->nativeLibraryRootDir:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->nativeLibraryRootDir:Ljava/lang/String;":
                return new StringObject(vm, "/data/app/~~9j0QgXp3hA0yWk1VcJ2ZPw==/com.taobao.taobao-VeK8mPqLr2XwYz0aB1cD6e==/lib");
            case "android/app/ApplicationInfo->packageName:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->packageName:Ljava/lang/String;":
                return new StringObject(vm, PROCESS_NAME);
            case "android/app/ApplicationInfo->processName:Ljava/lang/String;":
            case "android/content/pm/ApplicationInfo->processName:Ljava/lang/String;":
                return new StringObject(vm, PROCESS_NAME);
            case "android/app/ActivityThread->mActivities:Landroid/util/ArrayMap;":
                return vm.resolveClass("android/util/ArrayMap")
                        .newObject(new java.util.LinkedHashMap<String, Object>());
            case "android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;":
                // 字段存在但值为 null：SDK 会自行通过 sourceDir 读 base.apk 验签
                return null;
            case "android/content/pm/PackageInfo->versionName:Ljava/lang/String;": {
                Object v = dvmObject.getValue();
                return new StringObject(vm, v instanceof String ? "10.0.0" : deviceVersion);
            }
            case "android/content/pm/PackageInfo->packageName:Ljava/lang/String;": {
                Object v = dvmObject.getValue();
                return new StringObject(vm, v instanceof String ? (String) v : PROCESS_NAME);
            }
            case "android/content/pm/PackageInfo->versionCode:I":
                return DvmInteger.valueOf(vm, 1006910);
            default:
                return traceMissing(signature, super.getObjectField(vm, dvmObject, signature));
        }
    }
}

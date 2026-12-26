package com.github.unidbg.linux.android.dvm.api;

import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Android 系统属性与 Build 字段的运行时来源（fork 定制）。
 *
 * 上游 AbstractJni 对 android.os.Build / SystemProperties 的读取直接抛
 * UnsupportedOperationException。这里提供可配置的真机语义：
 *   - 默认值对应 Google Pixel 2（walleye）/ Android 8.1.0 / OPM1.171019.011；
 *   - 外部可用 -Dunidbg.env.<key>=<value> 或 AndroidEnvironment.set() 覆盖；
 *   - 不伪造签名输出（x-sign / x-sgext / x-umt 仍由 SO 自己生成）。
 */
public final class AndroidEnvironment {

    private static final AndroidEnvironment INSTANCE = new AndroidEnvironment();

    private final Map<String, String> values = new LinkedHashMap<String, String>();

    private AndroidEnvironment() {
        // 版本链来自 AOSP android-8.1.0_r1：build_id.mk(BUILD_ID)、
        // version_defaults.mk(PLATFORM_VERSION/SDK/SECURITY_PATCH)、Build.java(VERSION_CODES.O_MR1)。
        // 设备静态键来自 OPM1.171019.011 的 Pixel 2 (walleye) build.prop。
        set("BRAND", "google");
        set("MANUFACTURER", "Google");
        set("MODEL", "Pixel 2");
        set("DEVICE", "walleye");
        set("PRODUCT", "walleye");
        set("NAME", "walleye");
        set("BOARD", "walleye");
        set("HARDWARE", "walleye");
        set("CHIPNAME", "qcom");
        set("FINGERPRINT", "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys");
        set("ID", "OPM1.171019.011");
        set("DISPLAY", "OPM1.171019.011");
        set("TYPE", "user");
        set("TAGS", "release-keys");
        set("USER", "android-build");
        set("HOST", "wpdu8.hot.corp.google.com");
        set("BOOTLOADER", "mw8998-002.0066.00");
        set("RADIO", "g8998-00164-1710262031");
        set("SERIAL", "1A071FDEE000AB");
        set("VERSION.RELEASE", "8.1.0");
        set("VERSION.SDK", "27");
        set("VERSION.INCREMENTAL", "4448085");
        set("VERSION.CODENAME", "REL");
        set("VERSION.BASE_OS", "");
        set("VERSION.SECURITY_PATCH", "2017-12-05");
        set("VERSION.PREVIEW_SDK_INT", "0");
        set("RELEASE", "8.1.0");
        set("INCREMENTAL", "4448085");
        set("CODENAME", "REL");
        set("BASE_OS", "");
        set("SUPPORTED_ABIS", "arm64-v8a,armeabi-v7a,armeabi");
        set("SUPPORTED_32_BIT_ABIS", "armeabi-v7a,armeabi");
        set("SUPPORTED_64_BIT_ABIS", "arm64-v8a");
        set("ABI", "arm64-v8a");
        set("CPU_ABI", "arm64-v8a");
        set("CPU_ABI2", "armeabi-v7a");
        set("VERSION.ALL_CODENAMES", "REL");

        // SystemProperties 常用只读键（与 Build 字段同源，可被 -Dunidbg.env.* 覆盖）
        set("ro.product.brand", "google");
        set("ro.product.manufacturer", "Google");
        set("ro.product.model", "Pixel 2");
        set("ro.product.device", "walleye");
        set("ro.product.name", "walleye");
        set("ro.product.board", "walleye");
        set("ro.product.cpu.abi", "arm64-v8a");
        set("ro.product.cpu.abilist", "arm64-v8a,armeabi-v7a,armeabi");
        set("ro.product.cpu.abilist32", "armeabi-v7a,armeabi");
        set("ro.product.cpu.abilist64", "arm64-v8a");
        set("ro.product.locale", "en-US");
        set("ro.product.first_api_level", "26");
        set("ro.build.version.release", "8.1.0");
        set("ro.build.version.sdk", "27");
        set("ro.build.version.preview_sdk", "0");
        set("ro.build.version.codename", "REL");
        set("ro.build.version.all_codenames", "REL");
        set("ro.build.version.incremental", "4448085");
        set("ro.build.version.security_patch", "2017-12-05");
        set("ro.build.version.base_os", "");
        set("ro.build.id", "OPM1.171019.011");
        set("ro.build.display.id", "OPM1.171019.011");
        set("ro.build.type", "user");
        set("ro.build.tags", "release-keys");
        set("ro.build.user", "android-build");
        set("ro.build.host", "wpdu8.hot.corp.google.com");
        set("ro.build.date", "Mon Nov 13 02:53:45 UTC 2017");
        set("ro.build.date.utc", "1510541625");
        set("ro.build.flavor", "walleye-user");
        set("ro.build.product", "walleye");
        set("ro.build.description", "walleye-user 8.1.0 OPM1.171019.011 4448085 release-keys");
        set("ro.build.fingerprint", "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys");
        set("ro.build.characteristics", "nosdcard");
        set("ro.build.expect.bootloader", "mw8998-002.0066.00");
        set("ro.build.expect.baseband", "g8998-00164-1710262031");
        set("ro.serialno", "1A071FDEE000AB");
        set("ro.boot.serialno", "1A071FDEE000AB");
        set("ro.secure", "1");
        set("ro.debuggable", "0");
        set("ro.hardware", "walleye");
        set("ro.hardware.chipname", "qcom");
        set("ro.zygote", "zygote64_32");
        set("ro.treble.enabled", "true");
        set("ro.sf.lcd_density", "420");
        set("ro.telephony.default_network", "10");
        set("persist.sys.dalvik.vm.lib.2", "libart.so");
        set("persist.sys.timezone", "Asia/Shanghai");
        set("persist.sys.language", "en");
        set("persist.sys.country", "US");
        set("dalvik.vm.isa.arm64.variant", "cortex-a73");
        set("dalvik.vm.isa.arm64.features", "default");
        set("dalvik.vm.isa.arm.variant", "cortex-a73");
        set("dalvik.vm.isa.arm.features", "default");
        set("dalvik.vm.stack-trace-dir", "/data/anr");
        set("net.bt.name", "Android");
        set("gsm.version.baseband", "g8998-00164-1710262031");
        set("gsm.sim.operator.alpha", "China Mobile");
        set("wifi.interface", "wlan0");
        // Pixel 2（walleye）OPM1 真机 build.prop 静态键，与 DeviceEnvironment 的 67 键模板同源。
        set("ro.dalvik.vm.native.bridge", "0");
        set("dalvik.vm.heapstartsize", "8m");
        set("dalvik.vm.heapsize", "512m");
        set("ro.opengles.version", "196610");
        set("ro.config.ringtone", "Over_the_Horizon.ogg");
        set("ro.config.notification_sound", "Skyline.ogg");
        set("ro.config.alarm_alert", "Morning_Flower.ogg");
        set("net.hostname", "Pixel2");

        // 系统服务采集值：运行态占位，可由 -Dunidbg.env.<key> 覆盖；不伪造签名输出。
        // 不再使用 AVD/QEMU 默认值（10.0.2.15 / AndroidAP / 00:11:22:33:*），避免模拟器痕迹。
        set("IMEI", "357142061234567");
        set("IMSI", "460001234567890");
        set("ICCID", "89860000000000000000");
        set("MCCMNC", "46000");
        set("OPERATOR", "China Mobile");
        set("LINE1", "");
        // Google OUI（F4:F5:D8 / 3C:5A:B4）与 Pixel 2 品牌一致。
        set("MAC", "F4:F5:D8:1A:2B:3C");
        set("SSID", "HomeWiFi");
        set("BSSID", "3C:5A:B4:0A:1B:2C");
        set("IP", "192.168.1.15");
        set("ANDROID_ID", "a1b2c3d4e5f60718");
        set("BLUETOOTH_ADDRESS", "F4:F5:D8:1A:2B:3D");
        // AOSP TelephonyManager / WifiManager 只读语义（中国区 SIM，与 MCCMNC=46000 同源）。
        set("SIM_COUNTRY", "cn");
        set("NETWORK_COUNTRY", "cn");
        set("DATA_STATE", "3");       // TelephonyManager.DATA_CONNECTED
        set("DATA_ACTIVITY", "0");    // TelephonyManager.DATA_ACTIVITY_NONE
        set("WIFI_STATE", "3");       // WifiManager.WIFI_STATE_ENABLED
        set("PHONE_TYPE", "1");       // TelephonyManager.PHONE_TYPE_GSM
        set("SIM_STATE", "5");        // TelephonyManager.SIM_STATE_READY
        set("NETWORK_TYPE", "13");    // TelephonyManager.NETWORK_TYPE_LTE

        // 更多系统服务只读语义（AOSP android-8.1.0_r1 标准常量，均可 -Dunidbg.env.* 覆盖）
        set("BATTERY_LEVEL", "100");
        set("BATTERY_SCALE", "100");
        set("BATTERY_PLUGGED", "2");       // BATTERY_PLUGGED_AC
        set("BATTERY_STATUS", "5");        // BATTERY_STATUS_FULL
        set("BATTERY_HEALTH", "2");        // BATTERY_HEALTH_GOOD
        set("BATTERY_TEMPERATURE", "250");
        set("BATTERY_VOLTAGE", "4200");
        set("RINGER_MODE", "2");           // AudioManager.RINGER_MODE_NORMAL
        set("STREAM_VOLUME", "15");
        set("SCREEN_BRIGHTNESS", "128");
        set("SCREEN_WIDTH", "1080");
        set("SCREEN_HEIGHT", "1920");
        set("DENSITY_DPI", "420");
        set("SENSOR_COUNT", "8");
    }

    public static AndroidEnvironment instance() {
        return INSTANCE;
    }

    public synchronized void set(String key, String value) {
        if (key != null && value != null) values.put(key, value);
    }

    public String get(String key, String def) {
        if (key == null || key.isEmpty()) return def;
        String override = System.getProperty("unidbg.env." + key);
        if (override != null) return override;
        String v = values.get(key);
        return v == null ? def : v;
    }

    /** Build 字段读取：兼容 Build->FIELD 与 Build$VERSION->FIELD 两种签名形式。 */
    public DvmObject<?> buildField(BaseVM vm, String signature) {
        String field = fieldName(signature);
        if (field == null) return null;
        if ("SUPPORTED_ABIS".equals(field) || "SUPPORTED_32_BIT_ABIS".equals(field)
                || "SUPPORTED_64_BIT_ABIS".equals(field)) {
            String def = "SUPPORTED_32_BIT_ABIS".equals(field) ? "armeabi-v7a,armeabi"
                    : "SUPPORTED_64_BIT_ABIS".equals(field) ? "arm64-v8a" : "arm64-v8a,armeabi-v7a,armeabi";
            String abis = get(field, def);
            return ArrayObject.newStringArray(vm, abis.split(","));
        }
        String value = get(field, null);
        if (value == null) return null;
        return new StringObject(vm, value);
    }

    public Integer buildInt(String signature) {
        String field = fieldName(signature);
        if (field == null) return null;
        // AOSP Build.VERSION.SDK_INT 直接读 ro.build.version.sdk；VERSION.RELEASE 只作兜底。
        if ("SDK_INT".equals(field)) {
            return systemPropertyInt("ro.build.version.sdk", sdkInt(get("VERSION.RELEASE", "8.1.0")));
        }
        if ("PREVIEW_SDK_INT".equals(field)) {
            return systemPropertyInt("ro.build.version.preview_sdk", 0);
        }
        return null;
    }

    /** SystemProperties.get：先查 ro.* 键，再按 Build 字段短名回退。 */
    public String systemProperty(String key, String def) {
        if (key == null || key.isEmpty()) return def;
        String v = get(key, null);
        if (v != null) return v;
        if (key.startsWith("ro.product.")) {
            v = get(key.substring("ro.product.".length()).toUpperCase(), null);
        }
        if (v == null && key.startsWith("ro.build.version.")) {
            v = get("VERSION." + key.substring("ro.build.version.".length()).toUpperCase(), null);
        }
        return v == null ? def : v;
    }

    public String serviceString(String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        if (signature.startsWith("android/telephony/TelephonyManager")) {
            if (method.equals("getDeviceId") || method.equals("getImei")) return get("IMEI", "");
            if (method.equals("getSubscriberId")) return get("IMSI", "");
            if (method.equals("getSimSerialNumber")) return get("ICCID", "");
            if (method.equals("getNetworkOperator") || method.equals("getSimOperator")) return get("MCCMNC", "");
            if (method.equals("getNetworkOperatorName") || method.equals("getSimOperatorName")) return get("OPERATOR", "");
            if (method.equals("getSimCountryIso")) return get("SIM_COUNTRY", "cn");
            if (method.equals("getNetworkCountryIso")) return get("NETWORK_COUNTRY", "cn");
            if (method.equals("getLine1Number")) return get("LINE1", "");
            if (method.equals("getDeviceSoftwareVersion")) return get("VERSION.INCREMENTAL", "");
        }
        if (signature.startsWith("android/net/wifi/WifiManager")) {
            if (method.equals("getMacAddress")) return get("MAC", "");
        }
        if (signature.startsWith("android/net/wifi/WifiInfo")) {
            if (method.equals("getMacAddress")) return get("MAC", "");
            if (method.equals("getSSID")) return get("SSID", "");
            if (method.equals("getBSSID")) return get("BSSID", "");
        }
        if (signature.startsWith("android/net/NetworkInfo")) {
            if (method.equals("getTypeName")) return "WIFI";
            if (method.equals("getSubtypeName")) return "LTE";
        }
        if (signature.startsWith("android/location/Location")) {
            if (method.equals("getProvider")) return "gps";
        }
        if (signature.startsWith("android/net/ConnectivityManager")) {
            if (method.equals("getNetworkTypeName")) return "WIFI";
        }
        if (signature.startsWith("android/view/Display")) {
            if (method.equals("getName")) return "Built-in Screen";
        }
        return null;
    }

    public Integer serviceInt(String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        if (signature.startsWith("android/telephony/TelephonyManager")) {
            if (method.equals("getPhoneType")) return systemPropertyInt("PHONE_TYPE", 1);
            if (method.equals("getSimState")) return systemPropertyInt("SIM_STATE", 5);
            if (method.equals("getNetworkType") || method.equals("getDataType")) return systemPropertyInt("NETWORK_TYPE", 13);
            if (method.equals("getDataState")) return systemPropertyInt("DATA_STATE", 3);
            if (method.equals("getDataActivity")) return systemPropertyInt("DATA_ACTIVITY", 0);
        }
        if (signature.startsWith("android/net/wifi/WifiManager") && method.equals("getWifiState")) {
            return systemPropertyInt("WIFI_STATE", 3);
        }
        if (signature.startsWith("android/net/wifi/WifiInfo")) {
            if (method.equals("getIpAddress")) return ipToInt(get("IP", "192.168.1.15"));
            if (method.equals("getLinkSpeed")) return 72;
            if (method.equals("getRssi")) return -52;
            if (method.equals("getNetworkId")) return 0;
        }
        if (signature.startsWith("android/os/BatteryManager")) {
            if (method.equals("getIntProperty") || method.equals("getBatteryLevel")) return systemPropertyInt("BATTERY_LEVEL", 100);
            if (method.equals("getScaledIntProperty")) return systemPropertyInt("BATTERY_SCALE", 100);
        }
        if (signature.startsWith("android/hardware/SensorManager")) {
            if (method.equals("getSensors")) return systemPropertyInt("SENSOR_COUNT", 8);
        }
        if (signature.startsWith("android/app/ActivityManager")) {
            // Pixel 2 为 4GB RAM：常规堆上限 256MB，large heap 512MB。
            if (method.equals("getMemoryClass")) return 256;
            if (method.equals("getLargeMemoryClass")) return 512;
        }
        if (signature.startsWith("android/media/AudioManager")) {
            if (method.equals("getRingerMode")) return systemPropertyInt("RINGER_MODE", 2);
            if (method.equals("getStreamVolume")) return systemPropertyInt("STREAM_VOLUME", 15);
            if (method.equals("getStreamMaxVolume")) return 15;
        }
        if (signature.startsWith("android/view/Display")) {
            if (method.equals("getWidth")) return systemPropertyInt("SCREEN_WIDTH", 1080);
            if (method.equals("getHeight")) return systemPropertyInt("SCREEN_HEIGHT", 1920);
            if (method.equals("getOrientation")) return 1;  // Surface.ROTATION_90
        }
        if (signature.startsWith("android/os/Process")) {
            if (method.equals("myUid")) return 10000;
        }
        if (signature.startsWith("android/os/UserHandle")) {
            if (method.equals("myUserId")) return 0;
        }
        return null;
    }

    public Boolean serviceBoolean(String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        if (method.equals("isWifiEnabled") || method.equals("isConnected")
                || method.equals("isAvailable") || method.equals("isConnectedOrConnecting")) return true;
        // 真机定位不是 mock provider；网络未漫游。
        if (signature.startsWith("android/location/Location") && method.equals("isFromMockProvider")) return false;
        if (signature.startsWith("android/telephony/TelephonyManager")) {
            if (method.equals("isNetworkRoaming")) return false;
            if (method.equals("hasIccCard")) return true;
        }
        if (signature.startsWith("android/content/pm/PackageManager") && method.equals("hasSystemFeature")) return true;
        if (signature.startsWith("android/app/KeyguardManager") && method.equals("inKeyguardRestrictedInputMode")) return false;
        if (signature.startsWith("android/os/PowerManager") && method.equals("isScreenOn")) return true;
        if (signature.startsWith("android/media/AudioManager") && method.equals("isMusicActive")) return false;
        return null;
    }

    public DvmObject<?> serviceObject(BaseVM vm, String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        if (method.equals("getConnectionInfo")) {
            return vm.resolveClass("android/net/wifi/WifiInfo").newObject("wifi");
        }
        if (method.equals("getActiveNetworkInfo") || method.equals("getNetworkInfo")) {
            return vm.resolveClass("android/net/NetworkInfo").newObject("WIFI");
        }
        if (method.equals("getDefaultSensor")) {
            return vm.resolveClass("android/hardware/Sensor").newObject("accelerometer");
        }
        if (method.equals("getSensorList")) {
            return ArrayObject.newStringArray(vm, "accelerometer", "gyroscope", "magnetometer",
                    "light", "proximity", "step_counter");
        }
        if (method.equals("getLastKnownLocation")) {
            return vm.resolveClass("android/location/Location").newObject("gps");
        }
        if (method.equals("getRunningAppProcesses") || method.equals("getInstalledPackages")
                || method.equals("getInstalledApplications")) {
            return new com.github.unidbg.linux.android.dvm.ArrayListObject(
                    vm, java.util.Collections.emptyList());
        }
        if (method.equals("getProperties")) {
            // ConnectivityManager.getAllNetworks / LocationManager.getProviders 等返回字符串列表
            return ArrayObject.newStringArray(vm, "WIFI", "MOBILE");
        }
        if (method.equals("getDefaultDisplay")) {
            return vm.resolveClass("android/view/Display").newObject("Built-in Screen");
        }
        return null;
    }

    public Long serviceLong(String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        if (signature.startsWith("android/os/SystemClock")) {
            if (method.equals("elapsedRealtime") || method.equals("uptimeMillis")) {
                return Long.valueOf(System.nanoTime() / 1000000L);
            }
        }
        if (signature.startsWith("android/os/Process") && method.equals("myPid")) {
            return Long.valueOf(1000L);
        }
        if (signature.startsWith("android/os/SystemClock") && method.equals("nanoTime")) {
            return Long.valueOf(System.nanoTime());
        }
        if (signature.startsWith("android/os/StatsLog") || signature.startsWith("android/os/Trace")) {
            return Long.valueOf(0L);
        }
        return null;
    }

    public Float serviceFloat(String signature) {
        String method = methodName(signature);
        if ("getAccuracy".equals(method)) return Float.valueOf(10f);
        return null;
    }

    public Double serviceDouble(String signature) {
        String method = methodName(signature);
        if (method == null) return null;
        // 与 mtop.lat / mtop.lng 同源（真机抓包值），避免与签名 payload 的经纬度字段冲突。
        if (method.equals("getLatitude")) return Double.valueOf(37.42195d);
        if (method.equals("getLongitude")) return Double.valueOf(-122.084013d);
        return null;
    }

    public int systemPropertyInt(String key, int def) {
        String v = systemProperty(key, null);
        if (v == null) return def;
        try {
            return Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    public boolean systemPropertyBoolean(String key, boolean def) {
        String v = systemProperty(key, null);
        if (v == null) return def;
        if ("true".equalsIgnoreCase(v) || "1".equals(v)) return true;
        if ("false".equalsIgnoreCase(v) || "0".equals(v)) return false;
        return def;
    }

    public String contextPathForSignature(String signature, String packageName) {
        String method = methodName(signature);
        if (method == null) return null;
        String pkg = packageName == null || packageName.isEmpty() ? "com.taobao.taobao" : packageName;
        if (method.equals("getFilesDir")) return "/data/user/0/" + pkg + "/files";
        if (method.equals("getCacheDir")) return "/data/user/0/" + pkg + "/cache";
        if (method.equals("getDataDir")) return "/data/user/0/" + pkg;
        if (method.equals("getPackageCodePath") || method.equals("getPackageResourcePath")) {
            return "/data/app/" + pkg + "/base.apk";
        }
        if (method.equals("getExternalFilesDir")) return "/sdcard/Android/data/" + pkg + "/files";
        return null;
    }

    private static String methodName(String signature) {
        int arrow = signature.indexOf("->");
        if (arrow < 0) return null;
        int paren = signature.indexOf('(', arrow);
        if (paren < 0) return null;
        return signature.substring(arrow + 2, paren);
    }

    private static int ipToInt(String ip) {
        String[] p = ip.split("\\.");
        int v = 0;
        for (String s : p) {
            try {
                v = (v << 8) | (Integer.parseInt(s.trim()) & 0xff);
            } catch (NumberFormatException e) {
                return 0;
            }
        }
        return v;
    }

    private static String fieldName(String signature) {
        int arrow = signature.indexOf("->");
        if (arrow < 0) return null;
        int colon = signature.indexOf(':', arrow);
        if (colon < 0) return null;
        String s = signature.substring(arrow + 2, colon);
        if (s.startsWith("VERSION.")) return s.substring("VERSION.".length());
        return s;
    }

    private static int sdkInt(String release) {
        if (release == null) return 27;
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
}

package com.taobao.search.config;

import com.alibaba.fastjson.JSONObject;
import com.taobao.search.login.RealDeviceProfile;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Android 环境基线：把设备画像与 build.prop / 运行时属性绑定到同一份来源。
 *
 * 设计约束：
 *   - 只补系统可见属性，不伪造 native 输出字段（x-sgext / x-umt / x-sign 仍由 SO 自己生成）；
 *   - build.prop 只放真机静态键；DNS 是 DHCP 运行时属性，不写进 build.prop；
 *   - 所有值可被 -Dsg.* 覆盖，便于单变量 A/B。
 */
public final class DeviceEnvironment {

    private static final String DEVICE_NAME = "coral";
    private static final String BUILD_ID = "SP1A.210812.016";
    private static final String INCREMENTAL = "7744874";
    private static final String SECURITY_PATCH = "2021-10-05";

    /** 纯模拟 Google Pixel 4 XL（coral）/ Android 12 / SP1A.210812.016，与 fork 的 AndroidEnvironment 同源。 */
    private static final String[][] TEMPLATE = {
            {"ro.product.manufacturer", "Google"},
            {"ro.product.brand", "google"},
            {"ro.product.model", "Pixel 4 XL"},
            {"ro.product.device", "coral"},
            {"ro.product.name", "coral"},
            {"ro.product.board", "coral"},
            {"ro.product.cpu.abi", "arm64-v8a"},
            {"ro.product.cpu.abilist", "arm64-v8a,armeabi-v7a,armeabi"},
            {"ro.product.cpu.abilist32", "armeabi-v7a,armeabi"},
            {"ro.product.cpu.abilist64", "arm64-v8a"},
            {"ro.product.locale", "en-US"},
            {"ro.product.first_api_level", "29"},
            {"ro.build.version.release", "12"},
            {"ro.build.version.sdk", "31"},
            {"ro.build.version.preview_sdk", "0"},
            {"ro.build.version.codename", "REL"},
            {"ro.build.version.all_codenames", "REL"},
            {"ro.build.version.incremental", "7744874"},
            {"ro.build.version.security_patch", "2021-10-05"},
            {"ro.build.version.base_os", ""},
            {"ro.build.id", "SP1A.210812.016"},
            {"ro.build.display.id", "SP1A.210812.016"},
            {"ro.build.type", "user"},
            {"ro.build.tags", "release-keys"},
            {"ro.build.user", "android-build"},
            {"ro.build.host", "abfarm2004"},
            {"ro.build.date", "Mon Sep 13 18:16:12 UTC 2021"},
            {"ro.build.date.utc", "1631561772"},
            {"ro.build.flavor", "coral-user"},
            {"ro.build.product", "coral"},
            {"ro.build.description", "coral-user 12 SP1A.210812.016 7744874 release-keys"},
            {"ro.build.fingerprint", "google/coral/coral:12/SP1A.210812.016/7744874:user/release-keys"},
            {"ro.build.characteristics", "device"},
            {"ro.build.expect.bootloader", "c2b7-1.0-5584120"},
            {"ro.build.expect.baseband", "g8450-00115-210519-M8998-002"},
            {"ro.hardware", "coral"},
            {"ro.hardware.chipname", "qcom"},
            {"ro.serialno", "8B4X1P4XLC000A17"},
            {"ro.boot.serialno", "8B4X1P4XLC000A17"},
            {"ro.debuggable", "0"},
            {"ro.secure", "1"},
            {"ro.zygote", "zygote64_32"},
            {"ro.treble.enabled", "true"},
            {"ro.dalvik.vm.native.bridge", "0"},
            {"dalvik.vm.heapstartsize", "8m"},
            {"dalvik.vm.heapsize", "512m"},
            {"dalvik.vm.isa.arm64.variant", "cortex-a73"},
            {"dalvik.vm.isa.arm64.features", "default"},
            {"dalvik.vm.isa.arm.variant", "cortex-a73"},
            {"dalvik.vm.isa.arm.features", "default"},
            {"dalvik.vm.stack-trace-dir", "/data/anr"},
            {"net.bt.name", "Android"},
            {"ro.opengles.version", "196610"},
            {"ro.sf.lcd_density", "420"},
            {"ro.config.ringtone", "Over_the_Horizon.ogg"},
            {"ro.config.notification_sound", "Skyline.ogg"},
            {"ro.config.alarm_alert", "Morning_Flower.ogg"},
            {"persist.sys.dalvik.vm.lib.2", "libart.so"},
            {"persist.sys.timezone", "Asia/Shanghai"},
            {"persist.sys.language", "en"},
            {"persist.sys.country", "US"},
            {"ro.telephony.default_network", "10"},
            {"gsm.version.baseband", "g8450-00115-210519-M8998-002"},
            {"gsm.sim.operator.alpha", "China Mobile"},
            {"net.hostname", "Pixel4XL"},
            // 真机 build.prop 不含 ro.*.qemu；显式写 0 反而暴露模拟器检测痕迹，故不落盘。
            {"wifi.interface", "wlan0"}
    };

    /** build.prop 中真机常见的静态键（审计用；DNS 不属于这一类）。 */
    public static final String[] EXPECTED_BUILD_PROP_KEYS = {
            "ro.build.fingerprint", "ro.product.model", "ro.product.brand",
            "ro.build.version.release", "ro.build.version.sdk", "ro.serialno",
            "gsm.sim.operator.alpha", "wifi.interface", "ro.secure", "ro.debuggable"
    };

    private static final DeviceEnvironment INSTANCE = new DeviceEnvironment();

    private final LinkedHashMap<String, String> props = new LinkedHashMap<String, String>();
    private volatile RealDeviceProfile profile;
    private volatile File buildPropFile;

    private DeviceEnvironment() {
        for (String[] kv : TEMPLATE) props.put(kv[0], kv[1]);
    }

    public static DeviceEnvironment instance() {
        return INSTANCE;
    }

    /** 由 DeviceProfileService 在画像加载后调用；同一 profile 驱动所有环境层。 */
    public synchronized void configure(RealDeviceProfile p) {
        if (p == null) return;
        profile = p;
        set("ro.product.brand", p.deviceBrand);
        set("ro.product.manufacturer", p.deviceBrand);
        set("ro.product.model", p.deviceModel);
        // device/name/board 是系统内部代号（coral），不是营销型号（Pixel 4 XL）。
        set("ro.product.device", DEVICE_NAME);
        set("ro.product.name", DEVICE_NAME);
        set("ro.product.board", DEVICE_NAME);
        set("ro.hardware", DEVICE_NAME);
        set("net.hostname", p.deviceModel == null ? DEVICE_NAME : p.deviceModel.replaceAll("\\s+", ""));
        set("ro.build.version.release", p.osVersion);
        set("ro.build.version.sdk", sdkOf(p.osVersion));
        set("ro.build.id", BUILD_ID);
        set("ro.build.display.id", BUILD_ID);
        set("ro.build.version.incremental", INCREMENTAL);
        set("ro.build.version.security_patch", SECURITY_PATCH);
        set("ro.build.description", DEVICE_NAME + "-user " + p.osVersion + " " + BUILD_ID + " " + INCREMENTAL + " release-keys");
        set("ro.build.fingerprint", p.deviceBrand + "/" + DEVICE_NAME + "/" + DEVICE_NAME + ":"
                + p.osVersion + "/" + BUILD_ID + "/" + INCREMENTAL + ":user/release-keys");
        // 系统语言是设备设置，与 HTTP 请求 locale 解耦：请求 locale 仍由 profile.locale 提供给登录层。
        // 真机静态键：WIFI 是 build.prop 可见的网络类型，DNS 只作为运行时属性存在。
        set("wifi.interface", System.getProperty("sg.wifi.interface", "wlan0"));
        if (p.netType != null && !p.netType.isEmpty() && !"WIFI".equalsIgnoreCase(p.netType)) {
            set("wifi.interface", System.getProperty("sg.wifi.interface", "rmnet0"));
        }
        buildPropFile = null;
    }

    public String get(String key) {
        String override = System.getProperty("sg.prop." + key);
        return override != null ? override : props.get(key);
    }

    /** 生成/缓存 build.prop 文件，供 IOResolver 映射 /system/build.prop。 */
    public synchronized File buildPropFile() {
        if (buildPropFile != null && buildPropFile.isFile()) return buildPropFile;
        try {
            Path dir = Paths.get("target");
            Files.createDirectories(dir);
            Path f = dir.resolve("generated-build.prop");
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, String> e : props.entrySet()) {
                String value = get(e.getKey());
                if (value == null || value.isEmpty()) continue;
                sb.append(e.getKey()).append('=').append(value).append('\n');
            }
            Files.write(f, sb.toString().getBytes(StandardCharsets.UTF_8));
            buildPropFile = f.toFile();
            return buildPropFile;
        } catch (Exception e) {
            return null;
        }
    }

    /** 审计摘要：属性缺口、同源一致性、运行时属性来源说明。 */
    public JSONObject audit() {
        JSONObject o = new JSONObject(true);
        o.put("profileLoaded", profile != null);
        if (profile != null) {
            o.put("brand", profile.deviceBrand);
            o.put("model", profile.deviceModel);
            o.put("osVersion", profile.osVersion);
            o.put("utdid", profile.utdid);
        }
        File f = buildPropFile();
        java.util.List<String> keys = new java.util.ArrayList<String>();
        if (f != null && f.isFile()) {
            try {
                for (String line : Files.readAllLines(f.toPath(), StandardCharsets.UTF_8)) {
                    int i = line.indexOf('=');
                    if (i > 0) keys.add(line.substring(0, i).trim());
                }
            } catch (Exception ignored) {
            }
        }
        java.util.List<String> missing = new java.util.ArrayList<String>();
        for (String key : EXPECTED_BUILD_PROP_KEYS) {
            if (!keys.contains(key)) missing.add(key);
        }
        o.put("buildPropKeyCount", keys.size());
        o.put("missingBuildPropKeys", missing);

        JSONObject runtime = new JSONObject(true);
        runtime.put("wifi.interface", get("wifi.interface"));
        runtime.put("net.dns1", System.getProperty("sg.net.dns1", ""));
        runtime.put("note", "DNS 来自 DHCP，不属于 build.prop；未配置时不伪造");
        o.put("runtimeProperties", runtime);
        return o;
    }

    private static void set(String key, String value) {
        if (value == null || value.isEmpty()) return;
        INSTANCE.props.put(key, value);
    }

    private static String sdkOf(String release) {
        if (release == null) return "27";
        String r = release.trim();
        if (r.equals("8.1") || r.startsWith("8.1.")) return "27";
        if (r.equals("8") || r.startsWith("8.")) return "26";
        if (r.equals("15") || r.startsWith("15.")) return "35";
        if (r.equals("14") || r.startsWith("14.")) return "34";
        if (r.equals("13") || r.startsWith("13.")) return "33";
        if (r.equals("12") || r.startsWith("12.")) return "31";
        if (r.equals("11") || r.startsWith("11.")) return "30";
        return "27";
    }
}

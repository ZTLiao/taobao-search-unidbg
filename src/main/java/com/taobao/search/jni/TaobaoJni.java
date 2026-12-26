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
    private static volatile String buildModel = "Pixel 4 XL";
    private static volatile String buildDevice = "coral";
    private static volatile String buildProduct = "coral";
    private static volatile String buildOs = "12";
    private static volatile int buildSdk = 31;
    private static volatile String buildFingerprint =
            "google/coral/coral:12/SP1A.210812.016/7744874:user/release-keys";

    /**
     * 真机动态采集值覆盖表（cmd -> 当次采集值）。
     *
     * 依据：frida 冷启动采集（tools/probe_devinfo_remote.py）显示 DeviceInfoCapturer 的
     * cmd146 每次冷启动都不同（104468217856 / 104917803008 / 104286224384），
     * 不是固定常量；历史代码把它硬编码成单一值，与真机不同构。
     * 该表由探针/调用方注入当次真机采集值；为空时回退到系统属性或历史默认值。
     * 生产签名链路默认不注入（保持既有行为），只在同源回放时填充。
     */
    private static volatile java.util.Map<Integer, String> deviceInfoOverrides =
            new java.util.concurrent.ConcurrentHashMap<Integer, String>();

    /** 注入/清空真机采集的 DeviceInfo 值；传入 null 或空 map 表示清空回退默认。 */
    public static void setDeviceInfoOverrides(java.util.Map<Integer, String> overrides) {
        deviceInfoOverrides = (overrides == null || overrides.isEmpty())
                ? new java.util.concurrent.ConcurrentHashMap<Integer, String>()
                : new java.util.concurrent.ConcurrentHashMap<Integer, String>(overrides);
    }

    /** 读取某个 cmd 的真机覆盖值；无覆盖返回 null。 */
    private static String overrideOf(int cmd) {
        String v = deviceInfoOverrides.get(cmd);
        return v == null ? null : v;
    }

    /** 只读诊断：返回当前 DeviceInfo 值（含覆盖优先级），供离线回归验证还原逻辑。 */
    public static String deviceInfoValueForTest(int cmd) {
        return deviceInfoString(cmd);
    }

    /**
     * 从真机采集 JSON 载入 DeviceInfo 覆盖表（同源回放用）。
     * 支持两种结构：
     *   - 顶层数组：{"events":[{"t":"S","cmd":146,"len":12,"val":"104286224384"}, ...]}
     *   - 顶层 strHits：{"strHits":{"cmd146":1,...},"events":[...]}（以 events 为准）
     * 只取 t=S 且 val 非空的事件；同一 cmd 取最后一个（真机采集按时间顺序，后者为当次值）。
     * 用 fastjson 解析（工程已有依赖），不引入新依赖。
     */
    public static int loadDeviceInfoOverrides(String jsonPath) {
        try {
            String text = new String(java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get(jsonPath)), java.nio.charset.StandardCharsets.UTF_8);
            com.alibaba.fastjson.JSONObject obj = com.alibaba.fastjson.JSON.parseObject(text);
            com.alibaba.fastjson.JSONArray events = obj.getJSONArray("events");
            if (events == null) return 0;
            java.util.Map<Integer, String> loaded = new java.util.HashMap<Integer, String>();
            int spCount = 0;
            for (int i = 0; i < events.size(); i++) {
                com.alibaba.fastjson.JSONObject e = events.getJSONObject(i);
                // DeviceInfoCapturer 的 cmd 值
                Integer cmd = e.getInteger("cmd");
                String val = e.getString("val");
                if (cmd != null && val != null && !val.isEmpty()) {
                    loaded.put(cmd, val);   // 后者覆盖前者
                }
                // SharedPreferences 值（t=SP 或 key 形如 SP:xxx）——真机 SG 初始化期读取，
                // unidbg 默认全空；一并还原，避免只补 cmd 而漏掉 SP 设备态。
                String type = e.getString("t");
                String key = e.getString("key");
                if ("SP".equals(type) && key != null && val != null && !val.isEmpty()) {
                    SP_STORE.put(key, val);
                    spCount++;
                }
            }
            setDeviceInfoOverrides(loaded);
            if (Boolean.getBoolean("sg.trace.deviceinfo")) {
                System.out.println("[DEVINFO_OVERRIDE] loaded " + loaded.size()
                        + " cmds + " + spCount + " SP values from " + jsonPath);
            }
            return loaded.size();
        } catch (Exception ex) {
            if (Boolean.getBoolean("sg.trace.deviceinfo")) {
                System.out.println("[DEVINFO_OVERRIDE] load failed: " + ex.getMessage());
            }
            return -1;
        }
    }

    private static volatile com.github.unidbg.AndroidEmulator emulator;
    private static volatile DvmObject<?> sensorListener;
    private static final java.util.Map<String, DvmObject<?>> requestStListeners =
            new java.util.concurrent.ConcurrentHashMap<String, DvmObject<?>>();
    private static final String SET_REQUEST_ST_LISTENER =
            "mtopsdk/mtop/intf/MtopSetting->setMtopRequestStListener(Ljava/lang/String;Lmtopsdk/mtop/common/MtopRequestStListener;)V";

    /** 只读探针回调：默认 null，不影响生产签名行为。 */
    public static volatile java.util.function.BiConsumer<String, String> PROBE_MAP_PUT;

    // ===== 续七十一：按真机 x-sgext 全链路采集结果在 unidbg 模拟信息来源 =====
    // 真机 trace: target/sgext-article-chain.json
    //   SP:      SPUtility2.readFromSPUnified("LOCAL_DEVICE_INFO",
    //              "982c1b269b8e023e5aede2421cbf9c48", null) -> UTDID
    //   DEVCMD:  DeviceInfoCapturer.doCommandForString:
    //              122=com.taobao.taobao, 123=10.69.0, 135=UTDID,
    //              146=104212074496, 104=null, 109=null
    //   SCREEN:  cmd14=1080x2210（冷启动期 Display 读取，70102 窗口内不再调用）
    //   NONCE:   java.security.SecureRandom.nextBytes(byte[16]) × 7
    //   TIME:    native clock_gettime(CLOCK_MONOTONIC) / gettimeofday + Java currentTimeMillis
    //   FILES:   sgFile.lock / rt_storage.lock / SG_INNER_DATA_AVMP / .cd78eccde0 / SGMANAGER_DATA2
    // 默认关闭（-Dsg.article.sources=true 开启），保证既有回归基线可 A/B 对照。
    private static volatile boolean articleSourcesEnabled =
            Boolean.getBoolean("sg.article.sources");
    /** 真机返回 Java null 的 DeviceInfoCapturer cmd（不能与空串混同）。 */
    private static final java.util.Set<Integer> ARTICLE_NULL_CMDS =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    private static final java.util.Map<String, String> ARTICLE_SOURCE_META =
            new java.util.concurrent.ConcurrentHashMap<String, String>();
    private static final java.util.concurrent.atomic.AtomicInteger ARTICLE_NONCE_CALLS =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final java.util.concurrent.atomic.AtomicInteger ARTICLE_SP_LOCAL_HITS =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final String ARTICLE_LOCAL_DEVICE_INFO_KEY =
            "982c1b269b8e023e5aede2421cbf9c48";
    private static final String ARTICLE_CMD146_DEFAULT = "104212074496";
    private static volatile java.util.Random articleNonceRandom;

    /** 从真机全链路采集 JSON 装载 x-sgext 信息来源，在 unidbg JNI 层逐项模拟。 */
    public static int loadArticleChainSources(String jsonPath) {
        articleSourcesEnabled = true;
        ARTICLE_NULL_CMDS.clear();
        ARTICLE_NONCE_CALLS.set(0);
        ARTICLE_SP_LOCAL_HITS.set(0);
        int loaded = 0;
        try {
            if (jsonPath == null || jsonPath.trim().isEmpty()
                    || !java.nio.file.Files.isRegularFile(java.nio.file.Paths.get(jsonPath))) {
                ARTICLE_SOURCE_META.put("SRC_JSON", "<inline>");
                initArticleNonceRandom();
                return 0;
            }
            String text = new String(java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get(jsonPath)), java.nio.charset.StandardCharsets.UTF_8);
            com.alibaba.fastjson.JSONObject obj = com.alibaba.fastjson.JSON.parseObject(text);
            com.alibaba.fastjson.JSONArray events = obj.getJSONArray("events");
            java.util.Map<Integer, String> cmds = new java.util.HashMap<Integer, String>();
            java.util.Set<String> opened = new java.util.TreeSet<String>();
            int nonces = 0;
            if (events != null) {
                for (int i = 0; i < events.size(); i++) {
                    com.alibaba.fastjson.JSONObject e = events.getJSONObject(i);
                    String tag = e.getString("tag");
                    com.alibaba.fastjson.JSONArray args = e.getJSONArray("args");
                    String ret = e.getString("ret");
                    if ("SP".equals(tag) && args != null && args.size() >= 2 && ret != null) {
                        String group = args.getString(0);
                        String key = args.getString(1);
                        if (key != null && !key.isEmpty() && !"null".equals(ret)) {
                            SP_STORE.put(key, ret);
                            if ("LOCAL_DEVICE_INFO".equals(group)) {
                                ARTICLE_SOURCE_META.put("SP_LOCAL_DEVICE_INFO", key + " -> " + ret);
                                deviceUtdid = ret;
                                deviceMac = resolveMac(ret);
                            }
                            loaded++;
                        }
                    } else if ("DEVCMD".equals(tag) && args != null && args.size() >= 1) {
                        try {
                            int cmd = Integer.parseInt(args.getString(0));
                            if (ret == null || "null".equals(ret)) {
                                ARTICLE_NULL_CMDS.add(cmd);
                            } else {
                                cmds.put(cmd, ret);
                            }
                            loaded++;
                        } catch (NumberFormatException ignored) { }
                    } else if ("NONCE".equals(tag)) {
                        nonces++;
                    } else if ("OPEN".equals(tag) && e.getString("path") != null) {
                        String p = e.getString("path");
                        if (p.startsWith("/data/user/0/com.taobao.taobao/")) opened.add(p);
                    }
                }
            }
            setDeviceInfoOverrides(cmds);
            ARTICLE_SOURCE_META.put("DEVCMD", cmds.toString());
            ARTICLE_SOURCE_META.put("DEVCMD_NULL", ARTICLE_NULL_CMDS.toString());
            ARTICLE_SOURCE_META.put("NONCE_COUNT", String.valueOf(nonces));
            ARTICLE_SOURCE_META.put("STATE_FILES", String.valueOf(opened.size()));
            ARTICLE_SOURCE_META.put("SRC_JSON", jsonPath == null ? "<inline>" : jsonPath);
            initArticleNonceRandom();
            if (Boolean.getBoolean("sg.trace.article.sources")) {
                System.out.println("[ARTICLE_SRC] loaded=" + loaded + " SP_LOCAL="
                        + ARTICLE_SOURCE_META.get("SP_LOCAL_DEVICE_INFO")
                        + " DEVCMD=" + ARTICLE_SOURCE_META.get("DEVCMD")
                        + " NULL=" + ARTICLE_SOURCE_META.get("DEVCMD_NULL")
                        + " NONCE=" + nonces);
            }
        } catch (Throwable t) {
            System.out.println("[ARTICLE_SRC] load failed: " + t);
            initArticleNonceRandom();
            return -1;
        }
        return loaded;
    }

    private static synchronized void initArticleNonceRandom() {
        String seed = System.getProperty("sg.fixed.random.seed", "0x12345678");
        long v;
        try { v = Long.decode(seed); } catch (NumberFormatException e) { v = seed.hashCode(); }
        articleNonceRandom = new java.util.Random(v ^ 0x53654758L);
    }

    /** 诊断：导出本轮模拟的 x-sgext 来源命中计数。 */
    public static java.util.Map<String, Object> articleSourceStatus() {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<String, Object>();
        out.put("enabled", articleSourcesEnabled);
        out.put("spLocalDeviceInfoHits", ARTICLE_SP_LOCAL_HITS.get());
        out.put("secureRandomNextBytesCalls", ARTICLE_NONCE_CALLS.get());
        out.put("meta", new java.util.LinkedHashMap<String, String>(ARTICLE_SOURCE_META));
        return out;
    }

    /** 模拟真机 java.security.SecureRandom.nextBytes(byte[16]) 的确定性加密 nonce。 */
    private static void simulateSecureRandomNextBytes(DvmObject<?> arrayArg) {
        ARTICLE_NONCE_CALLS.incrementAndGet();
        if (arrayArg == null) return;
        byte[] out = bytesArg(arrayArg);
        if (out == null || out.length == 0) return;
        java.util.Random r;
        synchronized (TaobaoJni.class) {
            if (articleNonceRandom == null) initArticleNonceRandom();
            r = articleNonceRandom;
        }
        // 每次调用独立派生，避免不同请求复用同一段 nonce；固定种子下可复现。
        java.util.Random call = new java.util.Random(r.nextLong()
                ^ (ARTICLE_NONCE_CALLS.get() * 0x9E3779B97F4A7C15L));
        byte[] nonce = new byte[out.length];
        call.nextBytes(nonce);
        if (arrayArg instanceof ByteArray) {
            ((ByteArray) arrayArg).setData(0, nonce);
        } else {
            System.arraycopy(nonce, 0, out, 0, out.length);
        }
        if (Boolean.getBoolean("sg.trace.article.sources")) {
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < Math.min(8, nonce.length); i++) {
                hex.append(String.format("%02x", nonce[i] & 0xff));
            }
            System.out.println("[ARTICLE_SRC] SecureRandom.nextBytes#" + ARTICLE_NONCE_CALLS.get()
                    + " len=" + out.length + " head=" + hex);
        }
    }

    /** SecException 构造探针：传入 code，回调内可读 native LR/栈回溯定位错误码组装点。 */
    public static volatile java.util.function.IntConsumer SEC_EXCEPTION_PROBE;

    /** SG_NET 响应诊断探针：(url, response) -> void；默认 null，零开销。 */
    public static volatile java.util.function.BiConsumer<String, String> SG_NET_RESP_PROBE;
    /** SG_NET 请求体诊断探针：(url, body) -> void；默认 null，零开销。 */
    public static volatile java.util.function.BiConsumer<String, byte[]> SG_NET_REQ_PROBE;
    public static volatile java.util.function.BiConsumer<String, java.util.Map<String, String>> SG_NET_HEADER_PROBE;
    public static volatile java.util.function.Function<String, java.util.Map<String, String>> SG_NET_HEADER_OVERRIDE;
    /** SG_NET 请求体离线替换器：body -> body；默认 null，零开销，仅用于纯服务端受控 A/B。 */
    public static volatile java.util.function.Function<byte[], byte[]> SG_NET_REQ_OVERRIDE;
    public static volatile java.util.function.Function<String, byte[]> SG_NET_RESP_OVERRIDE;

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
                m.put("timestamp", wallTimeNanos());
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
     * @param internalName 系统内部代号（Pixel 4 XL 为 coral）；为空时才回退到营销型号。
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
    /** 诊断：导出当前 JNI 设备态快照（不含敏感 token 明文）。 */
    public static java.util.Map<String, String> debugState() {
        java.util.Map<String, String> m = new java.util.LinkedHashMap<String, String>();
        m.put("deviceUtdid", deviceUtdid);
        m.put("devicePackage", devicePackage);
        m.put("deviceVersion", deviceVersion);
        m.put("deviceAndroidId", deviceAndroidId);
        m.put("deviceMac", java.util.Base64.getEncoder().encodeToString(deviceMac));
        m.put("buildManufacturer", buildManufacturer);
        m.put("buildBrand", buildBrand);
        m.put("buildModel", buildModel);
        m.put("buildDevice", buildDevice);
        m.put("buildProduct", buildProduct);
        m.put("buildOs", buildOs);
        m.put("buildSdk", String.valueOf(buildSdk));
        m.put("buildFingerprint", buildFingerprint);
        m.put("preferredUmtLen", String.valueOf(preferredUmt() == null ? 0 : preferredUmt().length()));
        return m;
    }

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
    /** 真机冷启动抓到的 DeviceInfoCapturer 独有 cmd 语义值（target/devinfo-real-coldstart.json）。 */
    private static String realDeviceInfoValue(int cmd) {
        switch (cmd) {
            case 0:   return "";                                  // 真机 len=0
            case 21:  return deviceVersion;                        // 真机 = 版本名 10.69.0
            case 23:  return deviceUtdid;                          // 真机 = UTDID
            case 104: return "";                                  // 真机 len=0
            case 109: return "";                                  // 真机 len=0
            case 146: return System.getProperty("sg.deviceinfo.cmd146",
                    articleSourcesEnabled ? ARTICLE_CMD146_DEFAULT : "104468217856");
            default:  return null;                                // 未覆盖的 cmd 走原逻辑
        }
    }

    private static String deviceInfoString(int cmd) {
        traceDevCmd(cmd);
        if (Boolean.getBoolean("sg.trace.deviceinfo")) {
            System.out.println("[DEVINFO_STR] cmd=" + cmd);
        }
        // 优先级 1：当次真机采集覆盖值（同源回放时由 probe 注入；生产默认空表）。
        String injected = overrideOf(cmd);
        if (injected != null) return injected;
        // 优先级 1b：续七十一真机全链路语义——104/109 返回 Java null，不是空串。
        if (articleSourcesEnabled && ARTICLE_NULL_CMDS.contains(cmd)) return null;
        // 优先级 2：诊断开关，按真机冷启动抓到的语义值覆盖 6 个采集 cmd。
        // 默认关闭，仅 -Dsg.deviceinfo.real-values=true 生效；值为真机同源，不含签名产物。
        if (Boolean.getBoolean("sg.deviceinfo.real-values")) {
            String real = realDeviceInfoValue(cmd);
            if (real != null) return real;
        }
        if (Boolean.getBoolean("sg.pad.deviceinfo") && cmd >= 0 && cmd <= 36) {
            return repeat('X', 200);
        }
        switch (cmd) {
            // 真机冷启动实测（tools/probe_devinfo_remote.py, devinfo-real-coldstart.json）：
            // cmd0 len=0 空串；cmd21 len=7 版本名；cmd23 len=24 UTDID；cmd104/109 len=0 空串。
            // 旧版 cmd0="1"/cmd21="CN"/cmd23="1" 与真机不同构，已按 ground truth 修正。
            case 0:    return "";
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
            // x-sgext 字段包含分辨率（看雪 292631）：真机 riskControlInfo.screenSize=1080x2210，
            // 旧硬编码 1080x1920 会让 SG native 采集的指纹 A 与真机不一致。
            case 14:   return System.getProperty("sg.deviceinfo.screen", "1080x2210");
            case 15:   return "420";
            case 16:   return "1";
            case 17:   return "google";
            case 18:   return "qcom";
            case 19:   return "arm64-v8a";
            case 20:   return "zh_CN";
            case 21:   return deviceVersion;   // 真机 = 版本名 10.69.0（原 "CN" 错误）
            case 22:   return "WIFI";
            case 23:   return deviceUtdid;     // 真机 = UTDID（原 "1" 错误）
            case 24:   return "0";
            case 26:   return "1";
            case 29:   return deviceUtdid;
            case 36:   return devicePackage;
            case 104:  return "";              // 真机 len=0
            case 109:  return "";              // 真机 len=0
            case 121:  return "";
            case 122:  return devicePackage;
            case 123:  return deviceVersion;
            case 126:  return "";
            case 130:  return deviceAndroidId;
            case 135:  return deviceUtdid;
            // cmd146: 真机冷启动实测为 12 位数字串，但每次冷启动都不同（动态值），
            // 不是固定常量。优先级：注入值 > 系统属性 sg.deviceinfo.cmd146 > 历史默认。
            case 146:  return System.getProperty("sg.deviceinfo.cmd146",
                    articleSourcesEnabled ? ARTICLE_CMD146_DEFAULT : "104468217856");
            case 147:  return "";
            default:   return "";
        }
    }

    private static final String DEVICE_INFO_SIG =
            "com/taobao/wireless/security/adapter/datacollection/DeviceInfoCapturer->doCommandForString(I)Ljava/lang/String;";

    /** 真机 cmd104/109 返回 Java null，需保留 null 而非转成空串。 */
    private static DvmObject<?> deviceInfoObject(BaseVM vm, int cmd) {
        String v = deviceInfoString(cmd);
        return v == null ? null : new StringObject(vm, v);
    }

    /** SPUtility2.readFromSPUnified 模拟：真机 LOCAL_DEVICE_INFO 缓存保存当前设备 UTDID。 */
    private static String spUnifiedValue(String key) {
        String v = SP_STORE.getOrDefault(key, "");
        if (v.isEmpty() && articleSourcesEnabled && ARTICLE_LOCAL_DEVICE_INFO_KEY.equals(key)) {
            v = deviceUtdid == null ? "" : deviceUtdid;
        }
        if (!v.isEmpty() && ARTICLE_LOCAL_DEVICE_INFO_KEY.equals(key)) {
            ARTICLE_SP_LOCAL_HITS.incrementAndGet();
        }
        return v;
    }

    private static <T> T traceMissing(String signature, T value) {
        if (callLogEnabled) bump(MISS_LOG, signature);
        if (Boolean.getBoolean("sg.jni.missing")) log.info("MISS {}", signature);
        return value;
    }

    /** 探针：只在实际调用前后打开，避免全量日志淹没。 */
    public static volatile boolean traceJni = false;

    /**
     * Native 调用日志收集器（还原辅助）：记录本次 JVM 内所有被 JNI 层处理的方法签名与
     * DeviceInfo 命令号的出现次数。默认关闭（-Dsg.calllog=true 开启），不影响生产签名。
     * 用途：跑一次纯本地 70102 签名后 dump，得到"哪些 native 回调被消费、哪些是 MISS"清单，
     * 作为把占位回调替换为真机同构还原的依据。
     */
    private static final java.util.Map<String, java.util.concurrent.atomic.AtomicInteger> CALL_LOG =
            new java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicInteger>();
    private static final java.util.Map<String, java.util.concurrent.atomic.AtomicInteger> MISS_LOG =
            new java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicInteger>();
    private static final java.util.Map<String, java.util.concurrent.atomic.AtomicInteger> DEVCMD_LOG =
            new java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicInteger>();
    private static volatile boolean callLogEnabled = Boolean.getBoolean("sg.calllog");

    private static void bump(java.util.Map<String, java.util.concurrent.atomic.AtomicInteger> m, String key) {
        java.util.concurrent.atomic.AtomicInteger c = m.get(key);
        if (c == null) {
            c = new java.util.concurrent.atomic.AtomicInteger(0);
            java.util.concurrent.atomic.AtomicInteger prev = m.putIfAbsent(key, c);
            if (prev != null) c = prev;
        }
        c.incrementAndGet();
    }

    private static void traceCall(String signature) {
        if (callLogEnabled) bump(CALL_LOG, signature);
        if (traceJni) System.out.println("[JNI] " + signature);
    }

    /** 由 DeviceInfoCapturer 回调记录命令号调用次数。 */
    private static void traceDevCmd(int cmd) {
        if (callLogEnabled) bump(DEVCMD_LOG, String.valueOf(cmd));
    }

    /** 导出 native 调用日志（JSON 字符串）；未开启时返回空对象。 */
    public static String dumpCallLog() {
        com.alibaba.fastjson.JSONObject out = new com.alibaba.fastjson.JSONObject();
        out.put("enabled", callLogEnabled);
        out.put("jniCalls", sortedMap(CALL_LOG));
        out.put("deviceInfoCmds", sortedMap(DEVCMD_LOG));
        out.put("missMethods", sortedMap(MISS_LOG));
        if (articleSourcesEnabled) out.put("articleSources", articleSourceStatus());
        return out.toJSONString();
    }

    private static java.util.Map<String, Integer> sortedMap(
            java.util.Map<String, java.util.concurrent.atomic.AtomicInteger> src) {
        java.util.Map<String, Integer> out = new java.util.TreeMap<String, Integer>();
        for (java.util.Map.Entry<String, java.util.concurrent.atomic.AtomicInteger> e : src.entrySet()) {
            out.put(e.getKey(), e.getValue().get());
        }
        return out;
    }

    /** 清空调用日志（探针间隔离用）。 */
    public static void clearCallLog() {
        CALL_LOG.clear(); MISS_LOG.clear(); DEVCMD_LOG.clear();
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        switch (signature) {
            case "com/alibaba/wireless/security/open/SecException-><init>(Ljava/lang/String;I)V":
            case "com/alibaba/wireless/security/open/SecException-><init>(Ljava/lang/String;II)V":
                // native 构造异常对象（错误路径缓存或上报用），返回空实例
                int seCode = vaList.getIntArg(1);
                if (Boolean.getBoolean("sg.trace.jni")) {
                    System.out.println("[SG_SECEX] " + signature + " msg=" + stringArg(vaList.getObjectArg(0))
                            + " code=" + seCode);
                }
                if (SEC_EXCEPTION_PROBE != null) {
                    try { SEC_EXCEPTION_PROBE.accept(seCode); } catch (Throwable ignored) { }
                }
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
                int seCodeV = varArg.getIntArg(1);
                if (Boolean.getBoolean("sg.trace.jni")) {
                    System.out.println("[SG_SECEX] " + signature + " msg=" + stringArg(varArg.getObjectArg(0))
                            + " code=" + seCodeV);
                }
                if (SEC_EXCEPTION_PROBE != null) {
                    try { SEC_EXCEPTION_PROBE.accept(seCodeV); } catch (Throwable ignored) { }
                }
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
                // SDK 内部加载版本号（对应 init 链 10102）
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
                return new StringObject(vm, "7744874");
            case "com/taobao/android/tiga/TigaJniBridge$TIGACommonChangingType->kTGCTExperimental:Lcom/taobao/android/tiga/TigaJniBridge$TIGACommonChangingType;":
                // 真机初始化期 Singleton 读取的 TIGA 枚举常量；未匹配时 SG 初始化中断。
                return vm.resolveClass("com/taobao/android/tiga/TigaJniBridge$TIGACommonChangingType")
                        .newObject("kTGCTExperimental");
            default:
                return traceMissing(signature, super.getStaticObjectField(vm, dvmClass, signature));
        }
    }

    @Override
    public DvmObject callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        // 真机初始化期：InetAddress.getByAddress(String, byte[], int) 静态回调
        if (GET_BY_ADDRESS_SIG.equals(signature)) {
            return initPhaseCallback(vm, null, signature, bytesArg(varArg.getObjectArg(1)));
        }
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
            String key = varArg.getObjectArg(1) == null ? "" : String.valueOf(varArg.getObjectArg(1).getValue());
            String stored = SP_STORE.get(key);
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_READSS] key=" + key + " -> " + (stored == null ? "<null>" : "len=" + stored.length()));
            }
            return new StringObject(vm, stored == null ? "" : stored);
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
            return deviceInfoObject(vm, varArg.getIntArg(0));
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
            return deviceInfoObject(vm, varArg.getIntArg(0));
        }
        // 设备信息采集：按 libsgmain 插件 dex 的命令号表返回真实语义值
        if (DEVICE_INFO_SIG.equals(signature)) {
            int cmd = varArg.getIntArg(0);
            String v = deviceInfoString(cmd);
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_DEV] cmd=" + cmd + " -> " + v);
            }
            return v == null ? null : new StringObject(vm, v);
        }
        // SPUtility2 SharedPreferences 读（续七十一：真机设备 id 来自 LOCAL_DEVICE_INFO）
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->readFromSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(signature)) {
            DvmObject<?> a1 = varArg.getObjectArg(1);
            String key = a1 == null ? "" : String.valueOf(a1.getValue());
            String v = spUnifiedValue(key);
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
        // 真机初始化期：InetAddress.getByAddress(String, byte[], int) 静态回调
        if (GET_BY_ADDRESS_SIG.equals(signature)) {
            return initPhaseCallback(vm, null, signature, bytesArg(vaList.getObjectArg(1)));
        }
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
                return DvmLong.valueOf(vm, elapsedRealtime());
            case "com/taobao/wireless/security/adapter/common/SPUtility2->readFromSPUnified(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;":
                DvmObject<?> spk = vaList.getObjectArg(1);
                return new StringObject(vm, spUnifiedValue(spk == null ? "" : String.valueOf(spk.getValue())));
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
                    String key = vaList.getObjectArg(1) == null ? "" : String.valueOf(vaList.getObjectArg(1).getValue());
                    String stored = SP_STORE.get(key);
                    if (Boolean.getBoolean("sg.trace.jni")) {
                        System.out.println("[SG_READSS] key=" + key + " -> " + (stored == null ? "<null>" : "len=" + stored.length()));
                    }
                    return new StringObject(vm, stored == null ? "" : stored);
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
                    return deviceInfoObject(vm, vaList.getIntArg(0));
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
                    return deviceInfoObject(vm, vaList.getIntArg(0));
                }
                if (DEVICE_INFO_SIG.equals(signature)) {
                    int cmd = vaList.getIntArg(0);
                    String v = deviceInfoString(cmd);
                    if (Boolean.getBoolean("sg.trace.jni")) {
                        System.out.println("[SG_DEV_V] cmd=" + cmd + " -> " + v);
                    }
                    return v == null ? null : new StringObject(vm, v);
                }
                return traceMissing(signature, super.callStaticObjectMethodV(vm, dvmClass, signature, vaList));
        }
    }

    // ===== 真机环境画像（路径需与 10101 init 参数同域）=====
    public static final String DATA_DIR = "/data/user/0/com.taobao.taobao";
    public static final String CODE_PATH = "/data/app/~~9j0QgXp3hA0yWk1VcJ2ZPw==/com.taobao.taobao-VeK8mPqLr2XwYz0aB1cD6e==/base.apk";

    // ===== Build 设备指纹（纯模拟 Google Pixel 4 XL / Android 12）=====
    // SG 的 DeviceInfoCapturer 采集设备指纹时会读 android.os.Build.* 静态字段。
    // 与 config/simulated-device.json、fork 的 AndroidEnvironment、DeviceEnvironment 同源。
    public static final String BUILD_MANUFACTURER = "Google";
    public static final String BUILD_BRAND = "google";
    public static final String BUILD_MODEL = "Pixel 4 XL";
    public static final String BUILD_DEVICE = "coral";
    public static final String BUILD_PRODUCT = "coral";
    public static final String BUILD_BOARD = "coral";
    public static final String BUILD_HARDWARE = "coral";
    public static final String BUILD_FINGERPRINT =
            "google/coral/coral:12/SP1A.210812.016/7744874:user/release-keys";
    public static final String BUILD_ID = "SP1A.210812.016";
    public static final String BUILD_DISPLAY = "SP1A.210812.016";

    /** 看雪 293456 思路：固定 wall clock / 单调时钟，保证 A/B trace 只差目标输入。 */
    private static long wallTimeMillis() {
        String fixed = System.getProperty("sg.fixed.time.ms", System.getenv("TAOBAO_WALL_TIME_MS"));
        if (fixed != null && !fixed.isEmpty()) {
            try { return Long.parseLong(fixed); } catch (NumberFormatException ignored) { }
        }
        return System.currentTimeMillis();
    }

    private static long wallTimeNanos() {
        String fixed = System.getProperty("sg.fixed.time.ns", System.getenv("TAOBAO_WALL_TIME_NS"));
        if (fixed != null && !fixed.isEmpty()) {
            try { return Long.parseLong(fixed); } catch (NumberFormatException ignored) { }
        }
        return System.nanoTime();
    }

    /** 诊断开关：sg.clock.elapsed-fixed 固定 elapsedRealtime，验证 70102 非确定性是否源于单调时钟。 */
    private static long elapsedRealtime() {
        String fixed = System.getProperty("sg.clock.elapsed-fixed");
        if (fixed != null && !fixed.isEmpty()) {
            try { return Long.parseLong(fixed); } catch (NumberFormatException ignored) { }
        }
        return wallTimeNanos() / 1_000_000L;
    }

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if ("android/os/SystemClock->elapsedRealtime()J".equals(signature)) {
            return elapsedRealtime();
        }
        return traceMissing(signature, super.callStaticLongMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if ("android/os/SystemClock->elapsedRealtime()J".equals(signature)) {
            return elapsedRealtime();
        }
        return traceMissing(signature, super.callStaticLongMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (signature.contains("HttpClientUtils->downloadFile")) {
            if (Boolean.getBoolean("sg.trace.jni")) System.out.println("[SG_DL] static downloadFile -> true");
            return true;
        }
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->writeSS(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z".equals(signature)) {
            return true;
        }
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false; // 监控/全链路采集开关：模拟环境统一关闭
        }
        if (signature.contains("ABGlobal->isFeatureOpened")) {
            boolean value = Boolean.parseBoolean(System.getProperty("sg.ab.feature", "true"));
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_AB] isFeatureOpened arg1=" + stringArg(varArg.getObjectArg(1))
                        + " -> " + value);
            }
            return value;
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
        if (signature.contains("HttpClientUtils->downloadFile")) {
            if (Boolean.getBoolean("sg.trace.jni")) System.out.println("[SG_DL] static downloadFileV -> true");
            return true;
        }
        if ("com/taobao/wireless/security/adapter/common/SPUtility2->writeSS(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z".equals(signature)) {
            return true;
        }
        if (signature.startsWith("com/alibaba/wireless/security/framework/ApmMonitorAdapter->")) {
            return false;
        }
        if (signature.contains("ABGlobal->isFeatureOpened")) {
            boolean value = Boolean.parseBoolean(System.getProperty("sg.ab.feature", "true"));
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_AB] isFeatureOpenedV arg1=" + stringArg(vaList.getObjectArg(1))
                        + " -> " + value);
            }
            return value;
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
        // SG worker 线程下载配置/插件；super 实现会抛 UnsupportedOperationException 杀死线程，
        // 导致 UMID onUpdated 回调链中断。这里吞掉并报告成功，让回调链继续。
        if (signature.contains("HttpClientUtils->downloadFile")) {
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_DL] downloadFile -> true (signature=" + signature + ")");
            }
            return true;
        }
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
        if (signature.contains("HttpClientUtils->downloadFile")) {
            if (Boolean.getBoolean("sg.trace.jni")) {
                System.out.println("[SG_DL] downloadFileV -> true");
            }
            return true;
        }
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
        if (articleSourcesEnabled
                && "java/security/SecureRandom->nextBytes([B)V".equals(signature)) {
            simulateSecureRandomNextBytes(varArg.getObjectArg(0));
            return;
        }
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
        if (articleSourcesEnabled
                && "java/security/SecureRandom->nextBytes([B)V".equals(signature)) {
            simulateSecureRandomNextBytes(vaList.getObjectArg(0));
            return;
        }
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

    // ===== 真机冷启动初始化期 JNI 回调还原 =====
    // 依据：tools/probe_jni_remote.py 采集的 target/real-jni-groundtruth.json
    // （methods=1064 / calls=500）。其中 8 类方法在真机初始化期被 native 实际调用，
    // 本地补环境 0 覆盖。它们来自 SPDY/TNET 网络库、java.net.InetAddress、反射框架，
    // 不属于 70102 签名摘要的直接输入（本地签名期 MISS=0 已证明签名链路未触发），
    // 但补全可让补环境与真机同构、消除潜在 MISS。返回值按真机 retRefs 语义还原：
    //   getSSLMeta/getSSLPublicKey -> null（真机句柄 0x0）
    //   commonCacheLoad           -> null（cache miss，真机多数为 0x0）
    //   InetAddress.getAddress    -> 回传 getByAddress 包装进对象的 byte[]
    //   getRawType/getGenericParameterTypes/getContextClassLoader -> 合理占位对象
    private static final String GET_BY_ADDRESS_SIG =
            "java/net/InetAddress->getByAddress(Ljava/lang/String;[BI)Ljava/net/InetAddress;";

    /** 只读诊断：判定某签名是否属于真机初始化期回调还原集合（供离线回归验证）。 */
    public static boolean isInitPhaseSignatureForTest(String signature) {
        return GET_BY_ADDRESS_SIG.equals(signature) || isInitPhaseInstanceSignature(signature);
    }

    private static boolean isInitPhaseInstanceSignature(String signature) {
        return signature.equals("java/net/InetAddress->getAddress()[B")
                || signature.contains("getSSLMeta(")
                || signature.contains("getSSLPublicKey(")
                || signature.contains("commonCacheLoad(")
                || signature.endsWith("->getRawType()Ljava/lang/reflect/Type;")
                || signature.endsWith("->getGenericParameterTypes()[Ljava/lang/reflect/Type;")
                || signature.endsWith("->getContextClassLoader()Ljava/lang/ClassLoader;")
                // ClassLoader 链与反射成员查询（真机冷启动 ../reflect 高频调用）
                || signature.endsWith("->getParent()Ljava/lang/ClassLoader;")
                || signature.contains("getDeclaredMethod(")
                || signature.contains("getDeclaredField(");
    }

    /**
     * 初始化期回调统一还原。argBytes 仅 getByAddress 使用（native 传入的 IP 字节）。
     * 调用方先用 isInitPhaseInstanceSignature / GET_BY_ADDRESS_SIG 判定命中。
     */
    private static DvmObject initPhaseCallback(BaseVM vm, DvmObject dvmObject,
                                               String signature, byte[] argBytes) {
        if (GET_BY_ADDRESS_SIG.equals(signature)) {
            return vm.resolveClass("java/net/InetAddress").newObject(
                    argBytes == null ? new byte[0] : argBytes);
        }
        if ("java/net/InetAddress->getAddress()[B".equals(signature)) {
            Object v = dvmObject == null ? null : dvmObject.getValue();
            return new ByteArray(vm, v instanceof byte[] ? (byte[]) v : new byte[0]);
        }
        if (signature.contains("getSSLMeta(") || signature.contains("getSSLPublicKey(")) {
            return null;
        }
        if (signature.contains("commonCacheLoad(")) {
            return null;
        }
        if (signature.endsWith("->getRawType()Ljava/lang/reflect/Type;")) {
            return vm.resolveClass("java/lang/Class").newObject("java/lang/Object");
        }
        if (signature.endsWith("->getGenericParameterTypes()[Ljava/lang/reflect/Type;")) {
            return new ArrayObject();
        }
        if (signature.endsWith("->getContextClassLoader()Ljava/lang/ClassLoader;")) {
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        if (signature.endsWith("->getParent()Ljava/lang/ClassLoader;")) {
            // 真机父加载器链：部分为空(0x0)、部分非空；统一返回 ClassLoader 占位，
            // native 只判空/继续向上遍历，不会因非 null 改变签名摘要输入。
            return vm.resolveClass("java/lang/ClassLoader").newObject(null);
        }
        if (signature.contains("getDeclaredMethod(")) {
            return vm.resolveClass("java/lang/reflect/Method").newObject(null);
        }
        if (signature.contains("getDeclaredField(")) {
            return vm.resolveClass("java/lang/reflect/Field").newObject(null);
        }
        // 兜底：调用方已用 isInitPhaseInstanceSignature / GET_BY_ADDRESS_SIG 判定命中，
        // 正常不会走到这里；保守返回 null 让 native 自行降级，而不是抛异常中断签名。
        return traceMissing(signature, (DvmObject) null);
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
        if (SG_NET_REQ_PROBE != null) {
            try { SG_NET_REQ_PROBE.accept(url, body); } catch (Throwable ignored) { }
        }
        if (url == null || url.isEmpty()) return "400|empty url";
        // 纯服务端受控 A/B：在 SG native 完成硬件明文压缩/加密之后，替换实际发出的请求体。
        // 探针在替换前采集原始 body，保证 baseline 与 override 两组可逐字节对照。
        if (SG_NET_REQ_OVERRIDE != null && body != null && body.length > 0) {
            try {
                byte[] replaced = SG_NET_REQ_OVERRIDE.apply(body);
                if (replaced != null && replaced.length > 0) {
                    body = replaced;
                    log.info("[SG_NET] 应用 SG_NET_REQ_OVERRIDE url={} len={}", url, body.length);
                } else {
                    log.warn("[SG_NET] 忽略非法 SG_NET_REQ_OVERRIDE 结果 url={} len={}",
                            url, replaced == null ? -1 : replaced.length);
                }
            } catch (Throwable t) {
                log.warn("[SG_NET] SG_NET_REQ_OVERRIDE 异常: {}", t.toString());
            }
        }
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
            final java.util.Map<String, String> effHeaders;
            if (SG_NET_HEADER_OVERRIDE != null) {
                java.util.Map<String, String> ov = SG_NET_HEADER_OVERRIDE.apply(url);
                effHeaders = ov == null ? headers : ov;
            } else {
                effHeaders = headers;
            }
            if (SG_NET_HEADER_PROBE != null) {
                try { SG_NET_HEADER_PROBE.accept(url, effHeaders); } catch (Throwable ignored) { }
            }
            if (effHeaders != null) {
                for (java.util.Map.Entry<String, String> e : effHeaders.entrySet()) {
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
            byte[] respBytes = out.toByteArray();
            // 真机 Java 层 sendReportBridge 返回的是解压后的 JSON 字符串；
            // 直接把 gzip 原始字节按 UTF-8 解码会产生 U+FFFD，导致 SG native 无法解析完整 dt。
            if (respBytes.length > 2 && (respBytes[0] & 0xff) == 0x1f && (respBytes[1] & 0xff) == 0x8b) {
                try (java.util.zip.GZIPInputStream gz = new java.util.zip.GZIPInputStream(
                        new java.io.ByteArrayInputStream(respBytes))) {
                    java.io.ByteArrayOutputStream gzOut = new java.io.ByteArrayOutputStream();
                    byte[] gbuf = new byte[4096];
                    int gn;
                    while ((gn = gz.read(gbuf)) > 0) gzOut.write(gbuf, 0, gn);
                    respBytes = gzOut.toByteArray();
                    log.info("[SG_NET] gzip 响应已解压 {} -> {} bytes", out.size(), respBytes.length);
                } catch (Throwable ge) {
                    log.warn("[SG_NET] gzip 解压失败，保留原始字节: {}", ge.toString());
                }
            }
            String response = new String(respBytes, java.nio.charset.StandardCharsets.UTF_8);
            if (SG_NET_RESP_OVERRIDE != null) {
                try {
                    byte[] rep = SG_NET_RESP_OVERRIDE.apply(url);
                    if (rep != null && rep.length > 0) {
                        response = new String(rep, java.nio.charset.StandardCharsets.UTF_8);
                        log.info("[SG_NET] 应用 SG_NET_RESP_OVERRIDE url={} len={}", url, response.length());
                    }
                } catch (Throwable t) {
                    log.warn("[SG_NET] SG_NET_RESP_OVERRIDE 异常: {}", t.toString());
                }
            }
            log.info("[SG_NET] {} -> {} bytes={} responseLen={}",
                    url, code, body == null ? 0 : body.length, response.length());
            if (SG_NET_RESP_PROBE != null) {
                try { SG_NET_RESP_PROBE.accept(url, response); } catch (Throwable ignored) { }
            }
            if (url.contains("ynuf.aliapp.org")
                    && !"false".equalsIgnoreCase(System.getProperty("sg.umid.adopt-ck", "true"))) {
                // UMID ck 是 32 位十六进制会话 cookie；真机 70102 的 preferredUmt（sub_10B554
                // 返回值 / 40B state 块的 24B umt 来源）是 32 字符 base64 设备 umt，二者不同源。
                // 纯服务端同源态下必须保留 profile/long-wua-state 注入的 umt，否则：
                //   1) x-sign 的 state40 被外网 ck 覆盖，与 x-umt / data.riskControlInfo.umidToken 脱节；
                //   2) 每次 UMID 服务签发新 ck 都改变 x-sign，离线复算与 PROG 对账全部失效。
                // 显式 -Dsg.umid.adopt-ck=false 可关闭采纳（PureServerSignExport 默认启用）。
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
                try {
                    com.github.unidbg.arm.backend.Backend bk = emulator.getBackend();
                    long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                    long base = com.taobao.search.sign.SecurityGuardEngine.moduleOrNull() == null
                            ? 0L : com.taobao.search.sign.SecurityGuardEngine.moduleOrNull().base;
                    log.info("[SG_NET_CALLER] lr=0x{} rel=0x{} url={}", Long.toHexString(lr),
                            base == 0 ? "?" : Long.toHexString(lr - base), url);
                } catch (Throwable ignored) { }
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

    static {
        // 补环境排查开关：预置真机 SG 初始化期从 SharedPreferences 读取的设备态缓存 key。
        // 真机冷启动 trace（tools/probe_sp_coldstart.py）显示这些 key 有值，unidbg 全空。
        // 默认关闭，不影响生产行为。仅补环境缓存值，不注入任何签名字段。
        String prime = System.getProperty("sg.sp.prime");
        if (prime != null && !prime.isEmpty()) {
            try {
                String text = new String(java.nio.file.Files.readAllBytes(
                        java.nio.file.Paths.get(prime)), java.nio.charset.StandardCharsets.UTF_8);
                com.alibaba.fastjson.JSONArray arr = com.alibaba.fastjson.JSON.parseArray(text);
                for (int i = 0; i < arr.size(); i++) {
                    com.alibaba.fastjson.JSONObject o = arr.getJSONObject(i);
                    String k = o.getString("key");
                    String v = o.getString("val");
                    if (k != null && v != null && !v.isEmpty()) {
                        SP_STORE.put(k, v);
                        System.out.println("[SG_SP_PRIME] " + k + " = " + v);
                    }
                }
            } catch (Throwable t) {
                System.out.println("[SG_SP_PRIME] failed: " + t);
            }
        }
        // 内联形式：key1=val1,key2=val2（便于快速实验）
        String inline = System.getProperty("sg.sp.prime.inline");
        if (inline != null && !inline.isEmpty()) {
            for (String pair : inline.split(",")) {
                int eq = pair.indexOf('=');
                if (eq > 0) {
                    SP_STORE.put(pair.substring(0, eq), pair.substring(eq + 1));
                    System.out.println("[SG_SP_PRIME] inline " + pair.substring(0, eq));
                }
            }
        }
    }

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
            case "com/taobao/android/tiga/TigaJniBridge->setCommonChanging(Ljava/lang/String;Ljava/lang/String;Lcom/taobao/android/tiga/TigaJniBridge$TIGACommonChangingType;)I":
                if (Boolean.getBoolean("sg.trace.jni")) {
                    DvmObject<?> a0 = varArg.getObjectArg(0), a1 = varArg.getObjectArg(1), a2 = varArg.getObjectArg(2);
                    System.out.println("[TIGA] setCommonChanging k=" + (a0 == null ? "" : a0.getValue())
                            + " v=" + (a1 == null ? "" : a1.getValue())
                            + " type=" + (a2 == null ? "" : a2.getValue()));
                }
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
        // 真机初始化期实例回调：InetAddress.getAddress / SPDY SSL / commonCacheLoad / 反射
        if (isInitPhaseInstanceSignature(signature)) {
            return initPhaseCallback(vm, dvmObject, signature, null);
        }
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
            if (signature.contains(")J")) return DvmLong.valueOf(vm, wallTimeMillis());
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
        // 真机初始化期实例回调：InetAddress.getAddress / SPDY SSL / commonCacheLoad / 反射
        if (isInitPhaseInstanceSignature(signature)) {
            return initPhaseCallback(vm, dvmObject, signature, null);
        }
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
            if (signature.contains(")J")) return DvmLong.valueOf(vm, wallTimeMillis());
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
            return wallTimeNanos();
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

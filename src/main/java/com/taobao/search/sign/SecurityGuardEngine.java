package com.taobao.search.sign;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.Jni;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.memory.Memory;
import com.taobao.search.jni.TaobaoJni;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SecurityGuard 签名引擎：真实模拟 libsgmainso-6.8.261102.so。
 *
 * 链路（全部实测验证）：
 *   1. 加载 SO + JNI_OnLoad（RegisterNatives -> JNICLibrary.doCommandNative）
 *   2. 10102 ("main", "6.8.261102", so路径)  -> Integer(0)
 *   3. 10101 (Context,3,"",app_SGLib,"",pkg,ver,"12",pkg,1,plugin) -> Integer(0)
 *   4. 10103/10104 插件就绪通知 -> null
 *   5. 70102 签名（12 参数） -> HashMap{x-sign, x-mini-wua, x-sgext, x-umt}
 *
 * 必须使用 unicorn 后端（dynarmic 不支持该 SO 的 AVMP 指令）。
 * 环境必须先于 SO 加载就位（IOResolver + JNI + NativeLoader）。
 */
public class SecurityGuardEngine {

    private static final Logger log = LoggerFactory.getLogger(SecurityGuardEngine.class);

    private static SecurityGuardEngine instance;

    /**
     * JNI 探针注入点：诊断用动态代理可在这里挂入，捕获 SG native 的全部 Java 回调。
     * 生产环境保持 null，走 {@link TaobaoJni}。
     */
    private static volatile Jni jniOverride;

    public static void setJniOverride(Jni jni) {
        jniOverride = jni;
    }

    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;
    private final DvmClass jnicLibrary;

    private final String appKey;
    private final String pkg = "com.taobao.taobao";
    private final String appVersion;
    private final String sdkVersion = "6.8.261102";

    private volatile boolean initialized = false;

    /** 诊断用：清空单例，便于 probe 切换 appKey 重建引擎。生产请勿调用。 */
    public static synchronized void resetForProbe() {
        if (instance != null && instance.emulator != null) {
            try { instance.emulator.close(); } catch (Throwable ignore) { }
        }
        instance = null;
    }

    public static synchronized SecurityGuardEngine getInstance(
            String soPath, String apkPath, String mainZipPath, String totemPath,
            String appKey, String appVersion, boolean verbose) {
        if (instance == null) {
            instance = new SecurityGuardEngine(soPath, apkPath, mainZipPath, totemPath,
                    appKey, appVersion, verbose);
        }
        return instance;
    }

    private SecurityGuardEngine(String soPath, String apkPath, String mainZipPath,
                                String totemPath, String appKey, String appVersion, boolean verbose) {
        this.appKey = appKey;
        this.appVersion = appVersion;

        // JNA 已在 pom 中统一为 5.10.0（自带 darwin-aarch64 原生库），
        // 不再需要 jna_silicon/NativeLoader 预引导（其解压的 4.5.2 原生库会因版本不符被 JNA 5.10 拒绝）。

        AndroidEmulatorBuilder builder = AndroidEmulatorBuilder.for64Bit();
        builder.setProcessName(pkg);
        emulator = builder.build();
        TaobaoJni.setEmulator(emulator);

        // IO 映射：SO 回读自身 / 插件 zip / APK / 图腾；SGLib 插件 so 给空占位
        emulator.getSyscallHandler().addIOResolver(new IOResolver<AndroidFileIO>() {
            @Override
            public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emu, String path, int oflags) {
                if (Boolean.getBoolean("sg.trace.io")) {
                    System.out.println("[SG_IO] oflags=" + oflags + " path=" + path);
                }
                File f = mapFile(path, soPath, apkPath, mainZipPath, totemPath);
                if (f != null && f.exists()) {
                    return FileResult.success(new SimpleFileIO(oflags, f, path));
                }
                if (path.equals("/system/build.prop")) {
                    File bp = new File("target/fake-build.prop");
                    if (bp.isFile()) {
                        return FileResult.success(new SimpleFileIO(oflags, bp, path));
                    }
                }
                // 真机 SG token 缓存 rootfs：让 SG native 读到真实 umid/token 数据，
                // 从源头产出合法 x-sign + x-umt（默认关闭，用 -Dsg.rootfs=true 开启）
                if (Boolean.getBoolean("sg.rootfs")) {
                    File rf = mapRootfs(path);
                    if (rf != null && rf.isFile()) {
                        if (Boolean.getBoolean("sg.trace.io")) System.out.println("[SG_IO] ROOTFS HIT " + path);
                        return FileResult.success(new SimpleFileIO(oflags, rf, path));
                    }
                }
                if (path.contains("app_SGLib") && path.endsWith(".so")) {
                    return FileResult.success(new ByteArrayFileIO(oflags, path, new byte[0]));
                }
                return null;
            }
        });

        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));

        File apk = new File(apkPath);
        vm = emulator.createDalvikVM(apk.exists() ? apk : null);
        Jni injected = jniOverride;
        vm.setJni(injected == null ? new TaobaoJni() : injected);
        vm.setVerbose(verbose);

        DalvikModule dm = vm.loadLibrary(new File(soPath), true);
        module = dm.getModule();
        hookLiblogAssert();
        dm.callJNI_OnLoad(emulator);
        log.info("SecurityGuard SO 加载完成 base=0x{} JNI_OnLoad OK", Long.toHexString(module.base));

        jnicLibrary = vm.resolveClass("com/taobao/wireless/security/adapter/JNICLibrary");
    }

    /** 把 /data/user/0/com.taobao.taobao/... 映射到 target/rootfs/default/ 下的真机 dump。 */
    private static File mapRootfs(String path) {
        String root = System.getProperty("sg.rootfs.dir", "target/rootfs/default");
        String rel = path;
        if (path.startsWith("/data/user/0/com.taobao.taobao/")) {
            rel = "data/user/0/com.taobao.taobao/" + path.substring("/data/user/0/com.taobao.taobao/".length());
        } else if (path.startsWith("/data/data/com.taobao.taobao/")) {
            rel = "data/user/0/com.taobao.taobao/" + path.substring("/data/data/com.taobao.taobao/".length());
        } else {
            return null;
        }
        return new File(root + "/" + rel);
    }

    private static File mapFile(String path, String soPath, String apkPath,
                                String mainZipPath, String totemPath) {
        if (path.endsWith("libsgmainso-6.8.261102.so")) return new File(soPath);
        if (path.endsWith("libsgmain.so")) return new File(mainZipPath);
        if (path.endsWith("com.taobao.taobao.apk") || path.endsWith("base.apk")) return new File(apkPath);
        if (path.endsWith("yw_1222.jpg")) return new File(totemPath);
        if (path.endsWith("yw_1222_midability.jpg"))
            return new File(totemPath.replace("yw_1222.jpg", "yw_1222_midability.jpg"));
        return null;
    }

    private void hookLiblogAssert() {
        try {
            Module liblog = emulator.getMemory().findModule("liblog.so");
            if (liblog == null) return;
            com.github.unidbg.Symbol sym = liblog.findSymbolByName("__android_log_assert", false);
            if (sym == null) return;
            com.github.unidbg.hook.hookzz.Dobby dobby =
                    com.github.unidbg.hook.hookzz.Dobby.getInstance(emulator);
            dobby.replace(sym, new com.github.unidbg.hook.ReplaceCallback() {
                @Override
                public com.github.unidbg.arm.HookStatus onCall(Emulator<?> emu, long origin) {
                    log.debug("__android_log_assert bypassed");
                    return com.github.unidbg.arm.HookStatus.LR(emu, 0);
                }
            });
        } catch (Throwable t) {
            log.warn("hook __android_log_assert 失败: {}", t.getMessage());
        }
    }

    private synchronized DvmObject<?> doCommand(int cmd, ArrayObject args) {
        return jnicLibrary.callStaticJniMethodObject(emulator,
                "doCommandNative(I[Ljava/lang/Object;)Ljava/lang/Object;", cmd, args);
    }

    /** init 链：10102 -> 10101 -> 10103/10104（幂等，状态在 native 内累积） */
    public synchronized void ensureInitialized() {
        if (initialized) return;
        doCommand(10102, new ArrayObject(
                new StringObject(vm, "main"),
                new StringObject(vm, sdkVersion),
                new StringObject(vm, new File(soPathOf()).getAbsolutePath())));

        DvmObject<?> ctx = vm.resolveClass("android/content/Context").newObject(null);
        DvmObject<?> plugin = vm.resolveClass(
                "com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin").newObject(null);
        DvmObject<?> r1 = doCommand(10101, new ArrayObject(
                ctx,
                DvmInteger.valueOf(vm, 3),
                new StringObject(vm, ""),
                new StringObject(vm, "/data/user/0/com.taobao.taobao/app_SGLib"),
                new StringObject(vm, ""),
                new StringObject(vm, pkg),
                new StringObject(vm, appVersion),
                new StringObject(vm, "12"),
                new StringObject(vm, pkg),
                DvmInteger.valueOf(vm, 1),
                plugin));
        log.info("SG 10101 init ret={}", r1 == null ? "null" : r1.getValue());

        doCommand(10103, new ArrayObject());
        doCommand(10104, new ArrayObject());
        initialized = true;
    }

    private String soPathOf() {
        return SgPaths.soPath();
    }

    /**
     * 签名：执行 70102，返回 {x-sign, x-mini-wua, x-sgext, x-umt}（Map 的 value 是真实 Map 中取出的字符串）。
     *
     * 修复 ILEGAL_SIGN：payload 必须是真机完整的 15 段 INPUT（utdid&uid&...&x-features&7空位），
     * 且 utdid/deviceId/sid/t/dataMd5 必须与本次 HTTP 请求实际下发的值严格一致。
     * 旧实现用硬编码 utdid + 只有 3 段的 payload，必然被网关判签名非法。
     */
    /** 在第一次任何 SG 调用前写入设备身份，避免 WUA 先初始化时读到空 utdid。 */
    public synchronized void configure(SignContext ctx) {
        if (ctx == null) return;
        TaobaoJni.configureDevice(ctx.getUtdid(), pkg, appVersion,
                System.getProperty("sg.android-id", ""));
    }

    public synchronized Map<String, String> sign(String api, String version, String data,
                                                 String requestId, long t, SignContext ctx) {
        // 关键：70102 期间 SG native 会通过 DeviceInfoCapturer.doCommandForString(135)
        // 回调读取 UTDID，122/123 读包名与版本名。必须让 JNI 返回值与 payload 同源，
        // 否则 SG 采集不到设备身份 -> x-sign 周期填充 + x-umt 全零。
        TaobaoJni.configureDevice(ctx.getUtdid(), pkg, appVersion,
                System.getProperty("sg.android-id", ""));

        ensureInitialized();
        String dataMd5 = md5(data);
        String payload = ctx.buildInput(appKey, dataMd5, t, api, version);
        log.info("70102 payload(前120字符)={}", payload.length() > 120 ? payload.substring(0, 120) : payload);
        DvmObject<?> ret = doCommand(70102, new ArrayObject(
                new StringObject(vm, appKey),          // 0 appkey
                new StringObject(vm, payload),         // 1 data(INPUT)
                DvmBoolean.valueOf(vm, false),         // 2 useWua（unidbg 下 false 产出的 x-sign 才被登录网关接受）
                DvmInteger.valueOf(vm, 0),             // 3 env
                new StringObject(vm, api),             // 4 api
                new StringObject(vm, "pageId=&pageName=com.taobao.tao.welcome.Welcome"), // 5 extendParas
                null,                                  // 6 authCode
                null,                                  // 7 signKey
                realMiniWua() == null ? null : new StringObject(vm, realMiniWua()), // 8 miniWua
                new StringObject(vm, requestId),       // 9 requestId
                DvmInteger.valueOf(vm, 0),             // 10 bizId
                DvmInteger.valueOf(vm, 0)));           // 11 flag
        Map<String, String> headers = new LinkedHashMap<>();
        if (ret != null && ret.getValue() instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) ret.getValue();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    headers.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        return headers;
    }

    /**
     * 【仅 JNI 链路自检，已废弃，切勿用于真实网关请求】
     * 保留仅为兼容旧探针调用：payload 用硬编码 utdid + 空字段，非真机完整结构，
     * 生成的 x-sign 发给 acs.m.taobao.com 会被判 FAIL_SYS_ILLEGAL_SIGN。
     * 真实请求必须走 {@link #sign(String, String, String, String, long, SignContext)}，
     * 由 {@link SignContext#buildInput} 生成与本次请求头一致的设备身份与完整 INPUT。
     */
    @Deprecated
    public synchronized Map<String, String> sign(String api, String version, String data,
                                                 String requestId) {
        return sign(api, version, data, requestId, System.currentTimeMillis() / 1000,
                new SignContext("at88wsLQ2wUDACdd6tSLBrZ7", "", "", "", "", "", "27", "", ""));
    }

    /**
     * 登录 SDK 走 securitybody WUA 通道，而非 70102 x-sign。
     *
     * 精确参数顺序来自反编译：
     *   SDK: SecurityGuardManagerWraper.getSecurityBodyOpen -> 
     *        ISecurityBodyComponent.getSecurityBodyDataEx(String.valueOf(t), appkey, "", null, 4, env)
     *   SG 插件 dex: C0082.getSecurityBodyDataEx ->
     *        doCommand(20102, {str, str2, Integer(i), str3, m260(hashMap), Integer(i2)})
     * 因此 native 六参数为：{毫秒时间戳, appKey, 4, "", "", env}。
     * 旧实现的 env 放在下标 2、8 放在下标 5，是错误顺序，产出的 WUA 不会被登录风控认可。
     */
    public synchronized String getWua(String timestamp, String appKey, int env) {
        ensureInitialized();
        // m260(null) 返回空串；参数4 必须是 StringObject 而不是 HashMap 对象，
        // 否则 native 会抛 DvmObject cannot be cast to StringObject。
        DvmObject<?> ret;
        try {
            ret = doCommand(20102, new ArrayObject(
                    new StringObject(vm, timestamp),       // 0 str: 毫秒时间戳
                    new StringObject(vm, nz(appKey)),      // 1 str2: appKey
                    DvmInteger.valueOf(vm, 4),             // 2 i: 固定 4
                    new StringObject(vm, ""),              // 3 str3
                    new StringObject(vm, ""),              // 4 m260(null)
                    DvmInteger.valueOf(vm, env)));         // 5 i2: alimmsdk_env (生产 0)
        } catch (Throwable t) {
            log.warn("SG 20102 WUA 调用异常: {}", t.getMessage());
            return "";
        }
        if (ret == null || ret.getValue() == null) return "";
        Object v = ret.getValue();
        // 20102 返回可能是 DvmObject 包装的 String，也可能直接是 String
        if (v instanceof DvmObject) return String.valueOf(((DvmObject<?>) v).getValue());
        return String.valueOf(v);
    }

    /**
     * UMID 初始化链路（反编译 DeviceSecuritySDKImpl，2026-11-26）：
     *   22303 setOnlineHost("ynuf.aliapp.org")  -> 设置 token 下发 host
     *   22301 initUMID(env)                      -> 触发 native 生成/拉取 token
     *   22302 getSecurityToken(env, true)        -> 读回 token（32/24 位，未就绪返回全零 24 位）
     *
     * 实测（UmidChainProbe）：unidbg 内 22301 返回 1、但 22302 恒为全零——
     * 因为真机 token 由 native 自有 HTTP 桥向 ynuf.aliapp.org 拉取，属于 native
     * 运行时态，Java 侧（SP/rootfs/UMID API）注入与 22301 均无法产出。
     * 因此本方法保留完整链路调用，作为「链路已建立」的证据与探针入口；
     * 若 native 某次真产出有效 token 则返回它，否则返回空串交给 config umt 兜底。
     */
    public synchronized String initUmidAndGetToken(int env, String onlineHost) {
        ensureInitialized();
        try {
            doCommand(22303, new ArrayObject(new StringObject(vm, nz(onlineHost))));
            DvmObject<?> init = doCommand(22301, new ArrayObject(DvmInteger.valueOf(vm, env)));
            log.info("SG UMID 22301 init ret={}", init == null ? "null" : init.getValue());
            DvmObject<?> tokenObj = doCommand(22302, new ArrayObject(
                    DvmInteger.valueOf(vm, env), DvmBoolean.valueOf(vm, true)));
            String token = tokenObj == null || tokenObj.getValue() == null
                    ? "" : String.valueOf(tokenObj.getValue());
            boolean valid = token.length() == 32 || (token.length() == 24 && !token.matches("0+"));
            log.info("SG UMID 22302 token len={} valid={}", token.length(), valid);
            return valid ? token : "";
        } catch (Throwable t) {
            log.warn("SG UMID 初始化链路异常: {}", t.getMessage());
            return "";
        }
    }

    /** AMDC 签名（反编译 C0136/C0146：ISecureSignatureComp.signRequest requestType=3 -> doCommand 10401）。
     *  实测 unidbg：参数经 HashMap.keySet()/toArray() 完整传入后，native 抛 SecException(608)
     *  —— 签名密钥材料属 native 运行时态，unidbg 无真机会话态时不可用。返回 null 表示不可用。 */
    /** 诊断：按原生命令号直调并返回 Map（不经过业务封装）。 */
    public synchronized Map<String, String> rawCommand(int cmd, Object... args) {
        ensureInitialized();
        DvmObject<?>[] list = new DvmObject<?>[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            if (a == null) list[i] = null;
            else if (a instanceof Boolean) list[i] = DvmBoolean.valueOf(vm, (Boolean) a);
            else if (a instanceof Integer) list[i] = DvmInteger.valueOf(vm, (Integer) a);
            else list[i] = new StringObject(vm, String.valueOf(a));
        }
        DvmObject<?> ret = doCommand(cmd, new ArrayObject(list));
        Map<String, String> out = new LinkedHashMap<>();
        if (ret != null && ret.getValue() instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) ret.getValue()).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        } else if (ret != null && ret.getValue() != null) {
            out.put("_value", String.valueOf(ret.getValue()));
        }
        return out;
    }

    /** 诊断：直接走 SG 中间层 Java 组件 getSecurityFactors，验证 x-gst 产出。 */
    @SuppressWarnings({"unchecked", "rawtypes"})
    public synchronized Map<String, String> unifiedFactors(String input, String appKey, String api) {
        ensureInitialized();
        try {
            DvmClass managerClass = vm.findClass(
                    "com/alibaba/wireless/security/open/SecurityGuardManager");
            log.info("unifiedFactors findClass={}", managerClass);
            if (managerClass == null) {
                managerClass = vm.resolveClass(
                        "com/alibaba/wireless/security/open/SecurityGuardManager");
            }
            DvmObject<?> context = vm.resolveClass("android/content/Context").newObject(null);
            DvmObject<?> manager = managerClass.callStaticJniMethodObject(emulator,
                    "getInstance(Landroid/content/Context;)Lcom/alibaba/wireless/security/open/SecurityGuardManager;",
                    context);
            if (manager == null) return new LinkedHashMap<>();
            DvmClass unified = vm.resolveClass(
                    "com/alibaba/wireless/security/open/middletier/IUnifiedSecurityComponent");
            DvmObject<?> comp = manager.callJniMethodObject(emulator,
                    "getInterface(Ljava/lang/Class;)Ljava/lang/Object;", unified);
            if (comp == null) return new LinkedHashMap<>();

            HashMap<String, Object> page = new HashMap<>();
            page.put("pageId", "");
            page.put("pageName", "com.taobao.tao.welcome.Welcome");
            HashMap<String, Object> factors = new HashMap<>();
            factors.put("appkey", appKey);
            factors.put("data", input);
            factors.put("useWua", Boolean.FALSE);
            factors.put("env", 0);
            factors.put("authCode", "");
            factors.put("extendParas", page);
            factors.put("requestId", "r_" + System.currentTimeMillis() / 1000);
            factors.put("api", api);
            factors.put("mtopBusiness", "false");
            DvmObject<?> mapObj = vm.resolveClass("java/util/HashMap").newObject(factors);
            DvmObject<?> ret = comp.callJniMethodObject(emulator,
                    "getSecurityFactors(Ljava/util/HashMap;)Ljava/util/HashMap;", mapObj);
            Map<String, String> out = new LinkedHashMap<>();
            if (ret != null && ret.getValue() instanceof Map) {
                for (Map.Entry<?, ?> e : ((Map<?, ?>) ret.getValue()).entrySet()) {
                    if (e.getKey() != null && e.getValue() != null) {
                        out.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                    }
                }
            }
            return out;
        } catch (Throwable t) {
            log.warn("unifiedFactors 调用失败: {}", t.toString());
            return new LinkedHashMap<>();
        }
    }

    /** 直接向 SG 注入传感器事件（70603），绕过未被调用的 Java SensorManager 回调。 */
    public synchronized void feedSensorData(int count) {
        ensureInitialized();
        try {
            DvmClass wrapper = vm.resolveClass(
                    "com/alibaba/wireless/security/middletierplugin/open/sensor/SensorEventWrapper");
            DvmObject<?>[] arr = new DvmObject<?>[count];
            for (int i = 0; i < count; i++) {
                java.util.HashMap<String, Object> m = new java.util.HashMap<>();
                m.put("timestamp", System.nanoTime());
                m.put("accuracy", 3);
                m.put("sensorType", 1);
                arr[i] = wrapper.newObject(m);
            }
            doCommand(70603, new ArrayObject(
                    DvmInteger.valueOf(vm, count), new ArrayObject(arr)));
        } catch (Throwable t) {
            log.warn("70603 传感器注入失败: {}", t.toString());
        }
    }

    public synchronized String amdcSign(String input, String appKey, String authCode) {
        ensureInitialized();
        try {
            java.util.LinkedHashMap<String, Object> map = new java.util.LinkedHashMap<String, Object>();
            map.put("INPUT", input);
            DvmObject<?> mapObj = vm.resolveClass("java/util/HashMap").newObject(map);
            DvmObject<?> ret = doCommand(10401, new ArrayObject(
                    mapObj,
                    new StringObject(vm, nz(appKey)),
                    DvmInteger.valueOf(vm, 3),            // requestType=3 HMAC-SHA1
                    new StringObject(vm, nz(authCode)),
                    DvmBoolean.valueOf(vm, true)));
            return ret == null || ret.getValue() == null ? "" : String.valueOf(ret.getValue());
        } catch (Throwable t) {
            log.warn("SG AMDC 10401 签名异常: {}", t.getMessage());
            return "";
        }
    }

    /** 复刻 UserTrackUFWrapper：把上一次四头写入 SG 的 ut-uf-factors（10503 type=8）。 */
    public synchronized void putUtFactors(String value) {
        ensureInitialized();
        DvmObject<?> ret = doCommand(10503, new ArrayObject(
                DvmInteger.valueOf(vm, 8),
                new StringObject(vm, "ut-uf-factors"),
                new com.github.unidbg.linux.android.dvm.array.ByteArray(
                        vm, nz(value).getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                DvmInteger.valueOf(vm, 0)));
        log.info("10503 put ut-uf-factors len={} ret={}", value == null ? 0 : value.length(),
                ret == null ? "null" : ret.getValue());
    }

    /** AMDC secData 加密：doCommand(10601, [op=1(enc)/2(dec), alg=16, 1, appKey, data, authCode])。 */
    public synchronized String amdcCrypt(int op, String appKey, String data, String authCode) {
        ensureInitialized();
        try {
            com.github.unidbg.linux.android.dvm.array.ArrayObject args =
                    new com.github.unidbg.linux.android.dvm.array.ArrayObject(
                            DvmInteger.valueOf(vm, op),
                            DvmInteger.valueOf(vm, 16),
                            DvmInteger.valueOf(vm, 1),
                            new StringObject(vm, nz(appKey)),
                            new com.github.unidbg.linux.android.dvm.array.ByteArray(vm, data.getBytes("UTF-8")),
                            new StringObject(vm, nz(authCode)));
            DvmObject<?> ret = doCommand(10601, args);
            return ret == null || ret.getValue() == null ? "" : String.valueOf(ret.getValue());
        } catch (Throwable t) {
            log.warn("SG AMDC 10601 crypt 异常: {}", t.getMessage());
            return "";
        }
    }

    /** 兼容旧探针：无 appKey 时按空串处理。生产请调用三参数版本。 */
    public synchronized String getWua(String timestamp, int env) {
        return getWua(timestamp, "", env);
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private volatile String realMiniCache;
    private volatile long realMiniReadAt;

    /** 可选的上一轮真机 x-mini-wua 快照，作为 70102 arg8 注入。 */
    private String realMiniWua() {
        long now = System.currentTimeMillis();
        if (realMiniCache != null && now - realMiniReadAt < 60000) return realMiniCache;
        realMiniReadAt = now;
        try {
            java.io.File f = new java.io.File(
                    System.getProperty("sg.miniwua.file", "target/real-miniwua.txt"));
            if (f.isFile() && f.length() > 20 && f.length() < 4096) {
                String s = new String(java.nio.file.Files.readAllBytes(f.toPath()),
                        java.nio.charset.StandardCharsets.US_ASCII).trim();
                if (s.length() > 20) { realMiniCache = s; return s; }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    private static String md5(String s) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
            byte[] b = md.digest(s.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x", x & 0xff));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public boolean isAvailable() {
        return jnicLibrary != null && module != null;
    }
}

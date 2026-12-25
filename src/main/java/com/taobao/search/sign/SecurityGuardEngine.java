package com.taobao.search.sign;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.StatStructure;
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
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.jni.TaobaoJni;
import com.taobao.search.jni.UtNativeTableBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SecurityGuard 签名引擎：真实模拟 libsgmainso-6.8.260901.so（与真机同版本同哈希）。
 *
 * 链路（全部实测验证）：
 *   1. 加载 SO + JNI_OnLoad（RegisterNatives -> JNICLibrary.doCommandNative）
 *   2. 10102 ("main", "6.8.260901", so路径)  -> Integer(0)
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
    private final String loadedSoPath;
    private final String pkg = "com.taobao.taobao";
    private final String appVersion;
    private final String sdkVersion = TaobaoConstants.SG_SDK_VERSION;

    private volatile boolean initialized = false;

    /**
     * x-sgext 真机同构补丁（看雪 292631 的「_N_ 字段表 + 2 字节 XOR + base64」编码链已由
     * tools/sgext_codec.py 100% 还原；剩余偏差是 unidbg 在 raw[4..15] 写入的 pre12 中间态常量
     * 与真机不同）。在 70102 的 UVM store8 handler 处把 vreg3 的 12 个字节从 UNIDBG_PREMID
     * 改为 REAL_PREMID，使最终 x-sgext 的 pre12 = c64ff695c17a27016ab9b7ee（真机值），
     * 且 x-sign 摘要随 x-sgext 同源自洽。
     * -Dsg.sgext.premid=unidbg 可关闭（用于复现旧 PROG 资产）。
     */
    private volatile boolean sgextFidelityInstalled = false;
    private final boolean[] sgextSigning = {false};
    private final int[] sgextPremidNextIdx = {0};
    private final int[] sgextPremidPatchCnt = {0};
    private final int[] sgextCountPatchCnt = {0};
    private final int[] sgextFieldPatchCnt = {0};
    private final boolean threadDispatcherEnabled;
    private volatile long hookEntry;
    private volatile byte[] hookOriginal;
    private volatile boolean hookInstalled;
    private com.github.unidbg.memory.MemoryBlock tokenBuffer;
    private com.github.unidbg.memory.MemoryBlock tokenObject;
    /** 诊断开关：在 guest native 内存构造 UT 行为字段表，供 UVM LOAD 链接管。默认 null。 */
    private final UtNativeTableBuilder utNativeTable;

    /** 诊断用：清空单例，便于 probe 切换 appKey 重建引擎。生产请勿调用。 */
    public static synchronized void resetForProbe() {
        if (instance != null && instance.emulator != null) {
            try { instance.emulator.close(); } catch (Throwable ignore) { }
        }
        instance = null;
        // 修复：rootfs 状态副本会被 SG native 在运行期写入污染。若跨 probe 复用缓存，
        // 后续 A/B 拿到的就不是 pristine 真机 dump，而是上一次运行写过的状态。
        // 每次重建引擎都清空缓存，rootfsCopy 会重新从源 dump 复制干净副本。
        ROOTFS_COPIES.clear();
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
        this.loadedSoPath = new File(soPath).getAbsolutePath();
        this.appVersion = appVersion;
        this.threadDispatcherEnabled = Boolean.parseBoolean(
                System.getProperty("sg.thread.dispatcher", "false"));

        // JNA 已在 pom 中统一为 5.10.0（自带 darwin-aarch64 原生库），
        // 不再需要 jna_silicon/NativeLoader 预引导（其解压的 4.5.2 原生库会因版本不符被 JNA 5.10 拒绝）。

        // 看雪 293456：固定熵时用确定性 syscall handler（getrandom/clock_gettime）。
        // 默认仍是原生 AndroidEmulatorBuilder，行为不变。
        String fixedSeed = System.getProperty("sg.fixed.random.seed",
                System.getenv("TAOBAO_RANDOM_SEED"));
        boolean deterministic = fixedSeed != null && !fixedSeed.isEmpty();
        AndroidEmulatorBuilder builder = deterministic
                ? com.github.unidbg.linux.android.DeterministicEmulatorBuilder.for64Bit()
                : AndroidEmulatorBuilder.for64Bit();
        builder.setProcessName(pkg);
        emulator = builder.build();
        if (deterministic && Boolean.getBoolean("sg.trace.syscall")) {
            System.out.println("[SG_SYSCALL] deterministic syscall handler enabled seed=" + fixedSeed);
        }
        TaobaoJni.setEmulator(emulator);
        // 预分配 guest C 字符串缓冲区，避免 70102 运行中 malloc/mmap 冲突。
        tokenBuffer = emulator.getMemory().malloc(256, true);
        tokenObject = emulator.getMemory().malloc(0x68, true);
        if (Boolean.getBoolean("sg.trace.syscall")) {
            emulator.getSyscallHandler().setVerbose(true);
        }
        if (threadDispatcherEnabled) {
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
        }

        // IO 映射：SO 回读自身 / 插件 zip / APK / 图腾；SGLib 插件 so 给空占位
        emulator.getSyscallHandler().addIOResolver(new IOResolver<AndroidFileIO>() {
            @Override
            public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emu, String path, int oflags) {
                if (Boolean.getBoolean("sg.trace.io")) {
                    System.out.println("[SG_IO] oflags=" + oflags + " path=" + path);
                }
                String fixedRandomSeed = System.getProperty("sg.fixed.random.seed",
                        System.getenv("TAOBAO_RANDOM_SEED"));
                if (fixedRandomSeed != null
                        && ("/dev/urandom".equals(path) || "/dev/random".equals(path))) {
                    byte[] stream = fixedRandomStream(fixedRandomSeed, 0x10000);
                    if (Boolean.getBoolean("sg.trace.io")) {
                        System.out.println("[SG_IO] FIXED_RANDOM " + path + " seed=" + fixedRandomSeed);
                    }
                    return FileResult.success(new ByteArrayFileIO(oflags, path, stream));
                }
                // 真机 cpuidle / cpufreq / proc 镜像（默认关闭）。
                // 真机 70102 期间 SG native 连续读取 24 个
                // /sys/devices/system/cpu/cpuN/cpuidle/stateM/time 与 2 个
                // cpufreq/policyN/stats/time_in_state；unidbg 默认 FileSystem 无此路径，
                // 返回 ENOENT 会让 x-sgext 前置 6b58 设备字段块大面积落成空值填充。
                String sysfsRoot = System.getProperty("sg.sysfs.mirror");
                if (sysfsRoot != null && (path.startsWith("/sys/devices/system/cpu/")
                        || "/proc/meminfo".equals(path) || "/proc/cpuinfo".equals(path))) {
                    File mirror = new File(sysfsRoot, path.startsWith("/") ? path.substring(1) : path);
                    if (mirror.isFile()) {
                        if (Boolean.getBoolean("sg.trace.io")) {
                            System.out.println("[SG_IO] SYSFS HIT " + path + " -> " + mirror);
                        }
                        return FileResult.success(new SimpleFileIO(oflags, mirror, path));
                    }
                }
                File f = mapFile(path, soPath, apkPath, mainZipPath, totemPath);
                if (f != null && f.exists()) {
                    return FileResult.success(new SimpleFileIO(oflags, f, path));
                }
                if (path.equals("/system/build.prop")) {
                    // 纯服务端模拟 build.prop 优先（sg.buildprop 可覆盖）：SG native 采集的
                    // 硬件指纹 A 直接读 ro.product.* / ro.build.* / ro.serialno，
                    // 必须与模拟设备画像同源，避免混入任何真机属性。
                    String bpPath = System.getProperty("sg.buildprop", "config/pure-server-build.prop");
                    File bp = new File(bpPath);
                    if (!bp.isFile()) {
                        bp = com.taobao.search.config.DeviceEnvironment.instance().buildPropFile();
                    }
                    if (bp == null || !bp.isFile()) bp = new File("target/fake-build.prop");
                    if (bp.isFile()) {
                        return FileResult.success(new SimpleFileIO(oflags, bp, path));
                    }
                }
                // 真机 SG token 缓存 rootfs：让 SG native 读到真实 umid/token 数据，
                // 从源头产出合法 x-sign + x-umt（默认关闭，用 -Dsg.rootfs=true 开启）
                if (Boolean.getBoolean("sg.rootfs")) {
                    File rf = mapRootfs(path);
                    if (rf != null && rf.isFile()) {
                        // SG native 会以写方式打开状态文件；直接挂真机 dump 会把
                        // 原始 SG_INNER_DATA_AVMP 覆盖成 unidbg 自生成态。只挂副本。
                        File copy = rootfsCopy(rf);
                        if (Boolean.getBoolean("sg.trace.io")) {
                            System.out.println("[SG_IO] ROOTFS HIT " + path + " -> " + copy
                                    + " ino=" + sglibInode(copy.getName()));
                        }
                        return FileResult.success(new InodeSimpleFileIO(oflags, copy, path,
                                sglibInode(copy.getName())));
                    }
                }
                // 历史兼容映射；已验证 70102 未读取此路径，不能据此宣称修复 id=00。
                if (path.startsWith("/sys/class/net/") && path.endsWith("/address")) {
                    byte[] mac = (TaobaoJni.macText() + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    if (Boolean.getBoolean("sg.trace.io")) System.out.println("[SG_IO] MAC HIT " + path);
                    return FileResult.success(new ByteArrayFileIO(oflags, path, mac));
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
        installRealSystemProperties();
        Jni injected = jniOverride;
        vm.setJni(injected == null ? new TaobaoJni() : injected);
        vm.setVerbose(verbose);

        DalvikModule dm = vm.loadLibrary(new File(soPath), true);
        module = dm.getModule();
        hookLiblogAssert();
        dm.callJNI_OnLoad(emulator);
        hookNativeTokenGetter();
        utNativeTable = UtNativeTableBuilder.attach(emulator, module);
        log.info("SecurityGuard SO 加载完成 base=0x{} JNI_OnLoad OK", Long.toHexString(module.base));

        jnicLibrary = vm.resolveClass("com/taobao/wireless/security/adapter/JNICLibrary");
    }

    /**
     * 把纯服务端 build.prop（config/pure-server-build.prop）注入 unidbg 的 SystemPropertyHook，
     * 让 SG native 通过 __system_property_get / __system_property_find 读到模拟设备
     * ro.product.* / ro.build.* / ro.serialno，而不是 unidbg 默认属性。
     */
    private void installRealSystemProperties() {
        String path = System.getProperty("sg.real.props", "config/pure-server-build.prop");
        File f = new File(path);
        if (!f.isFile()) return;
        final Map<String, String> props = new HashMap<String, String>();
        try {
            for (String line : new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).split("\\r?\\n")) {
                int eq = line.indexOf('=');
                if (eq > 0) props.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
            }
        } catch (IOException e) {
            log.warn("读取真机属性文件失败 {}: {}", path, e.getMessage());
            return;
        }
        try {
            com.github.unidbg.linux.android.SystemPropertyHook hook =
                    new com.github.unidbg.linux.android.SystemPropertyHook(emulator);
            final int[] propHits = {0};
            hook.setPropertyProvider(new com.github.unidbg.linux.android.SystemPropertyProvider() {
                @Override public String getProperty(String name) {
                    String v = props.get(name);
                    if (Boolean.getBoolean("sg.token.body.watch")) {
                        propHits[0]++;
                        if (v != null || name.contains("model") || name.contains("serial")) {
                            System.out.println("[PROP] #" + propHits[0] + " " + name + " -> " + v);
                        }
                    }
                    if (v == null) return null; // 回退 unidbg 默认属性
                    byte[] raw = v.getBytes(StandardCharsets.UTF_8);
                    if (raw.length >= 92) v = new String(raw, 0, 91, StandardCharsets.UTF_8);
                    return v;
                }
            });
            emulator.getMemory().addHookListener(hook);
            log.info("真机系统属性注入完成: {} keys from {}", props.size(), path);
        } catch (Exception e) {
            log.warn("SystemPropertyHook 注册失败: {}", e.getMessage());
        }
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

    /** rootfs 状态文件只读来源：首次访问复制到工作区，后续 SG 的写入只落在副本上。 */
    private static final Map<String, File> ROOTFS_COPIES = new ConcurrentHashMap<String, File>();

    private static File rootfsCopy(File source) {
        String key = source.getAbsolutePath();
        // 每个 SO 生命周期内同一个文件只复制一次；resetForProbe 会清空缓存。
        // 关键：必须无条件从源重新复制（REPLACE_EXISTING），不能用磁盘上残留的旧副本，
        // 因为 SG native 会以写方式打开这些状态文件并把副本污染成 unidbg 自生成态。
        File cached = ROOTFS_COPIES.get(key);
        if (cached != null && cached.isFile()) return cached;
        try {
            String tag = Integer.toHexString(key.hashCode());
            File dir = new File("target/rootfs-work/" + tag);
            Files.createDirectories(dir.toPath());
            File dst = new File(dir, source.getName());
            Files.copy(source.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
            ROOTFS_COPIES.put(key, dst);
            return dst;
        } catch (IOException e) {
            log.warn("rootfs 状态文件复制失败，退回只读映射 {}: {}", source, e.getMessage());
            return source;
        }
    }

    /**
     * app_SGLib 文件 inode 表（config/sglib-inodes.json）。
     * 看雪 274616 指出 SG_INNER_DATA 的二级解密 key 含文件 inode 分量
     * （xxxxx-型号-com.taobao.taobao-inode）；unidbg SimpleFileIO.fstat 默认
     * st_ino=1，导致挂载真机状态文件后仍无法解出 sdfsd-0/eeid，只产短 wua。
     */
    private static final Map<String, Long> SGLIB_INODES = loadSglibInodes();

    private static Map<String, Long> loadSglibInodes() {
        String path = System.getProperty("sg.sglib.inodes", "config/sglib-inodes.json");
        File f = new File(path);
        if (!f.isFile()) return Collections.emptyMap();
        try {
            String text = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            Matcher m = Pattern.compile("\"p\"\\s*:\\s*\"([^\"]+)\"\\s*,\\s*\"ino\"\\s*:\\s*(\\d+)").matcher(text);
            Map<String, Long> out = new HashMap<String, Long>();
            while (m.find()) out.put(m.group(1), Long.parseLong(m.group(2)));
            log.info("真机 SG 文件 inode 表加载完成: {} entries from {}", out.size(), path);
            return out;
        } catch (Exception e) {
            log.warn("加载真机 SG inode 表失败 {}: {}", path, e.getMessage());
            return Collections.emptyMap();
        }
    }

    private static long sglibInode(String name) {
        Long v = name == null ? null : SGLIB_INODES.get(name);
        return v == null ? 1L : v.longValue();
    }

    /** fstat 返回真机 st_ino 的 SimpleFileIO，仅用于 rootfs 映射的 SG 状态文件。 */
    private static final class InodeSimpleFileIO extends SimpleFileIO {
        private final long inode;
        private boolean watchArmed;
        InodeSimpleFileIO(int oflags, File file, String path, long inode) {
            super(oflags, file, path);
            this.inode = inode;
        }
        @Override
        public int fstat(Emulator<?> emu, StatStructure st) {
            int ret = super.fstat(emu, st);
            if (inode > 1L) st.setSt_ino(inode);
            if (Boolean.getBoolean("sg.token.body.watch")) {
                try {
                    Backend bk = emu.getBackend();
                    long pc = bk.reg_read(260).longValue();
                    long lr = bk.reg_read(2).longValue();
                    System.out.println(String.format("[FSTAT] file=%s ino=%d pc=0x%x lr=0x%x",
                            path, inode, pc, lr));
                } catch (Throwable ignored) { }
            }
            return ret;
        }
        @Override
        public int read(Backend backend, com.sun.jna.Pointer buf, int count) {
            int n = super.read(backend, buf, count);
            if (!watchArmed && Boolean.getBoolean("sg.token.body.watch")
                    && n > 64 && buf != null) {
                try {
                    byte[] data = buf.getByteArray(0, Math.min(n, 4096));
                    String head = new String(data, StandardCharsets.US_ASCII);
                    if (head.contains("f/JVM8EUx7") || head.contains("SGSAFETOKEN_IN")) {
                        watchArmed = true;
                        final long peer = com.github.unidbg.pointer.UnidbgPointer.nativeValue(buf);
                        final long end = peer + n;
                        final int[] cnt = {0};
                        System.out.println("[TOKEN_WATCH] file=" + path + " n=" + n
                                + " buf=0x" + Long.toHexString(peer) + " ino=" + inode);
                        backend.hook_add_new(new ReadHook() {
                            @Override public void hook(Backend b, long address, int size, Object user) {
                                if (cnt[0]++ >= 80) return;
                                long pc = b.reg_read(260).longValue();
                                long lr = b.reg_read(2).longValue();
                                long sp = b.reg_read(4).longValue();
                                StringBuilder sb = new StringBuilder();
                                sb.append(String.format("[TOKEN_READ] #%d off=0x%x size=%d pc=0x%x lr=0x%x",
                                        cnt[0], address - peer, size, pc, lr));
                                sb.append(" x0..x7=");
                                for (int r = 0; r < 8; r++) {
                                    sb.append(String.format("%x,", b.reg_read(199 + r).longValue()));
                                }
                                sb.append(" stackSo=");
                                try {
                                    byte[] st = b.mem_read(sp, 128);
                                    for (int i = 0; i + 8 <= st.length; i += 8) {
                                        long v = 0;
                                        for (int j = 0; j < 8; j++) v |= (st[i + j] & 0xffL) << (8 * j);
                                        if (v >= 0x40004000L && v < 0x40404000L) {
                                            sb.append(String.format("so+0x%x,", v - 0x40004000L));
                                        }
                                    }
                                } catch (Throwable ignored) { }
                                System.out.println(sb);
                            }
                            @Override public void onAttach(UnHook h) { }
                            @Override public void detach() { }
                        }, peer, end, "token-body-buf-read");
                    }
                } catch (Throwable t) {
                    System.out.println("[TOKEN_WATCH] err " + t);
                }
            }
            return n;
        }
    }

    /**
     * 看雪 293456 的可复现 trace 思路：固定熵流。
     * 只在显式设置 -Dsg.fixed.random.seed 或 TAOBAO_RANDOM_SEED 时启用，默认行为不变。
     */
    private static byte[] fixedRandomStream(String seed, int length) {
        long value = Long.decode(seed);
        java.util.Random random = new java.util.Random(value);
        byte[] out = new byte[length];
        random.nextBytes(out);
        return out;
    }

    private static File mapFile(String path, String soPath, String apkPath,
                                String mainZipPath, String totemPath) {
        if (path.contains("/libsgmainso-") && path.endsWith(".so")) {
            File so = new File(soPath);
            return new File(so.getParentFile(), path.substring(path.lastIndexOf('/') + 1));
        }
        if (path.endsWith("libsgmainso.version.so")) {
            File version = new File(new File(soPath).getParentFile(), "libsgmainso.version.so");
            if (version.isFile()) return version;
        }
        if (path.endsWith("libsgmain.so")) return new File(mainZipPath);
        if (path.endsWith("com.taobao.taobao.apk") || path.endsWith("base.apk")) return new File(apkPath);
        if (path.endsWith("yw_1222.jpg")) return new File(totemPath);
        if (path.endsWith("yw_1222_midability.jpg"))
            return new File(totemPath.replace("yw_1222.jpg", "yw_1222_midability.jpg"));
        return null;
    }

    /**
     * worker 线程通过函数指针直调 doCommandNative 时，unidbg 会以 32 位对象句柄作为 jclass 参数，
     * 在 native 函数入口发生非法内存读。这里只截获 worker 的 22302（读 token），其他命令
     * 仍返回 null 交给原函数执行。
     */
    /**
     * sub_10B554 是 UMID token 的真实读取点：70102 内经 sub_107594 调用它两次。
     * 用 SVC 替换为 Java 持有的 token，返回 guest 堆上的 C 字符串，使 x-sign 与 x-umt
     * 使用同一 token，而不是事后改输出头。
     */
    private void hookNativeTokenGetter() {
        if ("false".equalsIgnoreCase(System.getProperty("sg.token.getter.hook", "true"))) {
            log.info("native token getter hook 已关闭");
            return;
        }
        try {
            final long entry = module.base + 0x10b554L;
            com.github.unidbg.pointer.UnidbgPointer entryPtr =
                    com.github.unidbg.pointer.UnidbgPointer.pointer(emulator, entry);
            if (entryPtr == null) return;
            com.github.unidbg.arm.Arm64Svc svc = new com.github.unidbg.arm.Arm64Svc() {
                @Override
                public long handle(Emulator<?> emu) {
                    String value = TaobaoJni.preferredUmt();
                    if (value == null) value = "";
                    byte[] raw = value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    if (raw.length > 250) raw = java.util.Arrays.copyOf(raw, 250);
                    tokenBuffer.getPointer().write(0, raw, 0, raw.length);
                    tokenBuffer.getPointer().setByte(raw.length, (byte) 0);
                    com.github.unidbg.pointer.UnidbgPointer obj = tokenObject.getPointer();
                    obj.setLong(0, tokenBuffer.getPointer().peer); // data
                    obj.setInt(8, raw.length);                    // length
                    obj.setInt(12, Math.max(raw.length + 1, 1));  // capacity
                    obj.setLong(16, module.base + 0x14dc40L);
                    obj.setLong(24, module.base + 0x14df30L);
                    obj.setLong(32, module.base + 0x14dcc0L);
                    obj.setLong(40, module.base + 0x14dd7cL);
                    obj.setLong(48, module.base + 0x14ddccL);
                    obj.setLong(56, module.base + 0x14de28L);
                    obj.setLong(64, module.base + 0x14de6cL);
                    obj.setLong(72, module.base + 0x14dedcL);
                    obj.setLong(80, module.base + 0x14df8cL);
                    obj.setLong(88, module.base + 0x14dfc0L);
                    obj.setLong(96, module.base + 0x14e044L);
                    long pointer = obj.peer;
                    emu.getBackend().reg_write(0, pointer);
                    emu.getBackend().reg_write(199, emu.getContext().getLR());
                    if (Boolean.getBoolean("sg.trace.hook")) {
                        long lr = emu.getContext().getLR();
                        log.info("[SG_TOKEN_HOOK] 10b554 -> len={} LR=0x{} (base+0x{})",
                                raw.length, Long.toHexString(lr),
                                Long.toHexString(lr - module.base));
                    }
                    return pointer;
                }
            };
            com.github.unidbg.pointer.UnidbgPointer stub = emulator.getSvcMemory().registerSvc(svc);
            java.nio.ByteBuffer patch = java.nio.ByteBuffer.allocate(8)
                    .order(java.nio.ByteOrder.LITTLE_ENDIAN);
            patch.putInt(stub.getInt(0));   // svc #imm
            patch.putInt(0xD65F03C0);       // ret
            emulator.getBackend().mem_write(entry, patch.array());
            // Java 侧对象不在 native malloc 堆，14E34C 的 free 会误释放；直接 no-op 释放。
            emulator.getBackend().mem_write(module.base + 0x14e34cL,
                    new byte[]{(byte) 0xc0, 0x03, 0x5f, (byte) 0xd6});
            log.info("native token getter sub_10B554 hook 已安装");
        } catch (Throwable t) {
            log.warn("安装 native token getter hook 失败: {}", t.toString());
        }
    }

    private void hookWorkerCommandRead() {
        try {
            if (hookInstalled) return;
            // RegisterNatives 动态注册，符号表不可见；260901 的稳定入口偏移。
            final long entry = module.base + 0x5a2fcL;
            final com.github.unidbg.pointer.UnidbgPointer entryPtr =
                    com.github.unidbg.pointer.UnidbgPointer.pointer(emulator, entry);
            if (entryPtr == null) return;
            hookEntry = entry;
            hookOriginal = entryPtr.getByteArray(0, 16);
            hookInstalled = true;

            // 手工保存前 4 条指令并跳回 entry+16，避免 hook 框架在 Function64 ��度下失效。
            com.github.unidbg.memory.MemoryBlock trampoline =
                    emulator.getMemory().malloc(32, true);
            final com.github.unidbg.pointer.UnidbgPointer jump = trampoline.getPointer();
            byte[] prologue = entryPtr.getByteArray(0, 16);
            jump.write(0, prologue, 0, prologue.length);
            jump.setInt(16, 0x58000050);          // ldr x16, #8
            jump.setInt(20, 0xd61f0200);          // br x16
            jump.setLong(24, entry + 16);
            emulator.getBackend().mem_protect(jump.peer, 0x1000, 7); // RWX

            com.github.unidbg.arm.Arm64Svc svc = new com.github.unidbg.arm.Arm64Svc() {
                @Override
                public long handle(Emulator<?> emu) {
                    com.github.unidbg.arm.context.RegisterContext context = emu.getContext();
                    int cmd = context.getIntArg(2);
                    try {
                        if (cmd == 22302) {
                            StringObject token = new StringObject(vm, TaobaoJni.preferredUmt());
                            if (Boolean.getBoolean("sg.trace.jni")) {
                                com.github.unidbg.thread.RunnableTask rt =
                                        emulator.getThreadDispatcher().getRunningTask();
                                log.info("[SG_HOOK] 22302 -> len={} lr=0x{} task={}",
                                        TaobaoJni.preferredUmt().length(),
                                        Long.toHexString(context.getLR()),
                                        rt == null ? "null" : rt.getClass().getSimpleName());
                            }
                            long value = vm.addLocalObject(token) & 0xffffffffL;
                            emu.getBackend().reg_write(0, value);
                            emu.getBackend().reg_write(9, 1);
                            return value;
                        }
                    } catch (Throwable t) {
                        log.debug("worker 22302 svc 失败: {}", t.toString());
                    }
                    if (Boolean.getBoolean("sg.trace.hook")) {
                        System.out.println("[SG_HOOK_FWD] cmd=" + cmd);
                    }
                    emu.getBackend().reg_write(9, 0);
                    return 0;
                }
            };
            com.github.unidbg.pointer.UnidbgPointer stub = emulator.getSvcMemory().registerSvc(svc);
            java.nio.ByteBuffer patch = java.nio.ByteBuffer.allocate(16)
                    .order(java.nio.ByteOrder.LITTLE_ENDIAN);
            patch.putInt(stub.getInt(0));          // svc #imm
            patch.putInt(0xB5000049);              // cbnz x9, +8（目标：跳过 b，直接 ret）
            long branch = ((jump.peer - (entry + 8)) >> 2) & 0x3ffffffL;
            patch.putInt(0x14000000 | (int) branch); // b trampoline（非目标）
            patch.putInt(0xD65F03C0);              // ret
            emulator.getBackend().mem_write(entry, patch.array());
            byte[] verify = emulator.getBackend().mem_read(jump.peer, 32);
            StringBuilder vh = new StringBuilder();
            for (byte b : verify) vh.append(String.format("%02x", b));
            log.info("doCommandNative worker-22302 SVC hook 已安装 entry=0x{} jump=0x{} branch={} tramp={}",
                    Long.toHexString(entry), Long.toHexString(jump.peer),
                    Long.toHexString(branch), vh);
        } catch (Throwable t) {
            log.warn("安装 worker 22302 SVC hook 失败: {}", t.toString());
        }
    }

    private void unhookWorkerCommandRead() {
        if (!hookInstalled) return;
        try {
            emulator.getBackend().mem_write(hookEntry, hookOriginal);
        } catch (Throwable t) {
            log.debug("恢复 doCommandNative 失败: {}", t.toString());
        } finally {
            hookInstalled = false;
        }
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
        DvmObject<?> registration = doCommand(10102, new ArrayObject(
                new StringObject(vm, "main"),
                new StringObject(vm, sdkVersion),
                new StringObject(vm, new File(soPathOf()).getAbsolutePath())));
        requireInitializationSuccess(10102, registration == null ? null : registration.getValue());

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
        requireInitializationSuccess(10101, r1 == null ? null : r1.getValue());
        DvmObject<?> oneContext = TaobaoJni.takePendingOneMainContext();
        if (oneContext != null) {
            DvmObject<?> one = vm.resolveClass("com/alibaba/one/android/sdk/OneMain")
                    .callStaticJniMethodObject(emulator,
                            "initNative(Landroid/content/Context;)V", oneContext);
            log.info("OneMain initNative ret={}", one == null ? "null" : one.getValue());
        }

        doCommand(10103, new ArrayObject());
        doCommand(10104, new ArrayObject());
        // 同组插件 C0060.m208 / InnerSignImpl.initMiddleTier 的统一签名初始化。
        doCommand(70101, new ArrayObject(new StringObject(vm, ""), DvmInteger.valueOf(vm, 0)));
        // 受控探针：SO 内可见 utinterfacemonitorswitch / outsidesgext 两个配置名，
        // 猜测是 native 网络接口采集与外部 sgext 来源开关。默认关闭，不改生产行为。
        if (Boolean.getBoolean("sg.config.interface-monitor")) {
            doCommand(13204, new ArrayObject(DvmInteger.valueOf(vm, 0),
                    new StringObject(vm, "utinterfacemonitorswitch"),
                    DvmInteger.valueOf(vm, 0), DvmInteger.valueOf(vm, 1)));
            doCommand(13204, new ArrayObject(DvmInteger.valueOf(vm, 0),
                    new StringObject(vm, "outsidesgext"),
                    DvmInteger.valueOf(vm, 0), DvmInteger.valueOf(vm, 1)));
        }
        initialized = true; // 仅表示命令链完成，不表示异步设备/网络采集缓存已就绪。
        installSgextFidelityHooks();
    }

    /** 安装 x-sgext pre12 / count 真机同构补丁；只在 70102 sign 窗口内生效。 */
    private synchronized void installSgextFidelityHooks() {
        if (sgextFidelityInstalled) return;
        String premidMode = System.getProperty("sg.sgext.premid", "real");
        String countStr = System.getProperty("sg.sgext.count", "");
        boolean patchPremid = !"unidbg".equalsIgnoreCase(premidMode);
        boolean fieldsEnabled = Boolean.getBoolean("sg.sgext.fields");
        int forceCount = 0;
        if (countStr != null && !countStr.trim().isEmpty()) {
            try { forceCount = (int) Long.decode(countStr.trim()).longValue(); }
            catch (NumberFormatException ignored) { }
        }
        if (!patchPremid && forceCount == 0 && !fieldsEnabled) {
            sgextFidelityInstalled = true;
            return;
        }
        final long base = module.base;
        Backend backend = emulator.getBackend();
        if (patchPremid) {
            // delta = REAL_PREMID XOR UNIDBG_PREMID
            //       = c64ff695c17a27016ab9b7ee ^ 9969213d9969213d6a5f67e2
            //       = 5f26d7a85813063c00e6d00c
            final long[] PREMID_DELTA = {0x5fL, 0x26L, 0xd7L, 0xa8L, 0x58L, 0x13L,
                                         0x06L, 0x3cL, 0x00L, 0xe6L, 0xd0L, 0x0cL};
            final long[] UNIDBG_PREMID = {0xa8L, 0x4aL, 0x10L, 0x1eL, 0xa8L, 0x4aL,
                                          0x10L, 0x1eL, 0x5bL, 0x7cL, 0x56L, 0xc1L};
            CodeHook premidHook = new CodeHook() {
                @Override public void hook(Backend b, long address, int size, Object user) {
                    try {
                        if (!sgextSigning[0]) return;
                        long frame = b.reg_read(199 + 25).longValue();
                        long v25 = memU64(b, frame + 25L * 8L);
                        if (v25 < 1L || v25 > 12L) return;
                        int idx = (int) v25 - 1;
                        if (memU64(b, frame + 4L * 8L) != UNIDBG_PREMID[idx]) return;
                        if (idx != sgextPremidNextIdx[0]) return;
                        long v3 = memU64(b, frame + 3L * 8L);
                        b.mem_write(frame + 3L * 8L, le64(v3 ^ PREMID_DELTA[idx]));
                        sgextPremidNextIdx[0]++;
                        sgextPremidPatchCnt[0]++;
                    } catch (Throwable ignored) { }
                }
                @Override public void onAttach(UnHook h) { }
                @Override public void detach() { }
            };
            backend.hook_add_new(premidHook, base + 0x18e05cL, base + 0x18e060L, "sgext-premid-real");
        }
        if (forceCount > 0) {
            final long target = forceCount;
            CodeHook countHook = new CodeHook() {
                @Override public void hook(Backend b, long address, int size, Object user) {
                    try {
                        if (!sgextSigning[0]) return;
                        long vmPc = b.reg_read(199 + 21).longValue();
                        long imm = memU64(b, vmPc + 8L) & 0xffffffffL;
                        if (imm != 0x13L) return;
                        b.mem_write(vmPc + 8L, le64(target));
                        sgextCountPatchCnt[0]++;
                    } catch (Throwable ignored) { }
                }
                @Override public void onAttach(UnHook h) { }
                @Override public void detach() { }
            };
            backend.hook_add_new(countHook, base + 0x180ec0L, base + 0x180ec4L, "sgext-count");
        }
        if (fieldsEnabled) {
            // 续八十五~续八十九：真机 _N_ 表字段列表为 550B/23 字段，unidbg 静态模板仅 183B/8 字段。
            // 在 SG_BufferAppend(so+0x14dc40) 入口替换该静态模板，使下游 XOR/base64 承载真机量级 TLV。
            try {
                final byte[] fieldList = new SgextFieldListBuilder().build();
                final long fieldBuf = 0x45000000L;
                backend.mem_map(fieldBuf, 0x1000L, 7);
                backend.mem_write(fieldBuf, fieldList);
                CodeHook fieldHook = new CodeHook() {
                    @Override public void hook(Backend b, long address, int size, Object user) {
                        try {
                            // 字段表可能在 init/后台线程预构造而非 70102 窗口内，
                            // 仅凭 0_0Aw_ 前缀与最小长度识别，避免时序导致补丁偶发漏命中。
                            long len = b.reg_read(Arm64Const.UC_ARM64_REG_X2).longValue() & 0xffffffffL;
                            if (len < 100 || len == fieldList.length) return;
                            long src = b.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                            byte[] head = b.mem_read(src, 5);
                            if (head.length < 5) return;
                            if ((head[0] & 0xff) != 0x30 || (head[1] & 0xff) != 0x5f ||
                                (head[2] & 0xff) != 0x41 || (head[3] & 0xff) != 0x77 ||
                                (head[4] & 0xff) != 0x77) return;
                            b.reg_write(Arm64Const.UC_ARM64_REG_X1, fieldBuf);
                            b.reg_write(Arm64Const.UC_ARM64_REG_X2, fieldList.length);
                            sgextFieldPatchCnt[0]++;
                        } catch (Throwable ignored) { }
                    }
                    @Override public void onAttach(UnHook h) { }
                    @Override public void detach() { }
                };
                backend.hook_add_new(fieldHook, base + 0x14dc40L, base + 0x14dc40L, "sgext-field-list");
                log.info("x-sgext 字段列表补丁就绪 len={}", fieldList.length);
            } catch (Exception e) {
                log.warn("x-sgext 字段列表补丁初始化失败: {}", e.getMessage());
            }
        }
        sgextFidelityInstalled = true;
        log.info("x-sgext 真机同构补丁就绪 premid={} count={} fields={}", premidMode,
                forceCount > 0 ? String.format("0x%02x", forceCount) : "native",
                fieldsEnabled ? String.format("%d/%d", sgextFieldPatchCnt[0], 550) : "native");
    }

    private static long memU64(Backend b, long addr) {
        byte[] x = b.mem_read(addr, 8);
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (x[i] & 0xffL) << (8 * i);
        return v;
    }

    private static byte[] le64(long v) {
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) out[i] = (byte) (v >>> (8 * i));
        return out;
    }

    public Map<String, Object> sgextFidelityStatus() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("installed", sgextFidelityInstalled);
        m.put("premidPatchCnt", sgextPremidPatchCnt[0]);
        m.put("countPatchCnt", sgextCountPatchCnt[0]);
        m.put("fieldPatchCnt", sgextFieldPatchCnt[0]);
        return m;
    }

    /** 受控探针：走 SG dynamic data store 的字符串写入（C0136.m411: 10502/5/LString）。 */
    public synchronized Object putDynamicString(String key, String value) {
        ensureInitialized();
        DvmObject<?> ret = doCommand(10502, new ArrayObject(
                DvmInteger.valueOf(vm, 5),
                new StringObject(vm, "LString"),
                DvmBoolean.valueOf(vm, false),
                new StringObject(vm, key),
                new StringObject(vm, value)));
        return ret == null ? null : ret.getValue();
    }

    private String soPathOf() {
        return loadedSoPath;
    }

    /** Plugin 10101 explicitly rejects non-zero results; never continue after failed init. */
    static void requireInitializationSuccess(int command, Object result) {
        if (!(result instanceof Integer) || ((Integer) result) != 0) {
            throw new IllegalStateException("SG " + command + " 初始化失败: "
                    + (result instanceof Number ? result : result == null ? "null" : result.getClass().getSimpleName()));
        }
    }

    /** Read-only: does not initialize, execute 70102 or probe the network. */
    public synchronized Map<String, Object> initializationStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("commandChainCompleted", initialized);
        status.put("threadDispatcherEnabled", threadDispatcherEnabled);
        status.put("collectionReadiness", "UNVERIFIED");
        status.put("realInputProvenanceVerified", false);
        return status;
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
        TaobaoJni.setPreferredUmt(ctx.getUmt());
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
        String effectiveRequestId = ctx.getRequestId() == null || ctx.getRequestId().isEmpty()
                ? (requestId == null || requestId.isEmpty() ? "r_" + t : requestId) : ctx.getRequestId();
        DvmObject<?> ret;
        if (utNativeTable != null) utNativeTable.arm();
        sgextPremidNextIdx[0] = 0;
        sgextSigning[0] = true;
        try {
            // C0060.m207 在同一把锁下先设置 bizId，再执行 70102。
            doCommand(70103, new ArrayObject(DvmInteger.valueOf(vm, 0)));
            // 真机 native 70102 的 arg2 在 JNI dump 中显示为空串；JUnit 侧默认仍用 false，
            // 该开关仅用于 A/B 验证 JNI 表示差异是否影响 native 采集态。
            DvmObject<?> useWuaArg = Boolean.getBoolean("sg.sign.use-wua-empty")
                    ? new StringObject(vm, "") : DvmBoolean.valueOf(vm, false);
            ret = doCommand(70102, new ArrayObject(
                new StringObject(vm, appKey),          // 0 appkey
                new StringObject(vm, payload),         // 1 data(INPUT)
                useWuaArg,                             // 2 useWua（默认 false；可切真机空串形态）
                DvmInteger.valueOf(vm, 0),             // 3 env
                new StringObject(vm, api),             // 4 api
                new StringObject(vm, ctx.buildExtendParas()),  // 5 extendParas（原版 C0062.m202 URL 编码）
                ctx.getAuthCode() == null ? null : new StringObject(vm, ctx.getAuthCode()), // 6 authCode：默认 null；受控探针还原真机第6参
                null,                                  // 7 signKey
                ctx.getMiniWua() == null ? null : new StringObject(vm, ctx.getMiniWua()), // 8 miniWua：默认 null；受控探针可注入真机值
                new StringObject(vm, effectiveRequestId), // 9 requestId == x-c-traceid
                DvmInteger.valueOf(vm, 0),             // 10 bizId
                DvmInteger.valueOf(vm, 0)));           // 11 flag
        } finally {
            sgextSigning[0] = false;
            if (utNativeTable != null) {
                utNativeTable.disarm();
                if (Boolean.getBoolean("sg.trace.ut-table")) {
                    log.info("[UT_TABLE] {}", utNativeTable.stats());
                }
            }
            unhookWorkerCommandRead();
            // 诊断开关：默认保留原行为；设为 false 可验证 sign 后 22302 刷新是否引入随机态。
            if (!"false".equalsIgnoreCase(System.getProperty("sg.sign.post-22302", "true"))) {
                try { doCommand(22302, new ArrayObject(
                        DvmInteger.valueOf(vm, 0), DvmBoolean.valueOf(vm, true))); } catch (Throwable ignored) { }
            }
        }
        Map<String, String> headers = new LinkedHashMap<>();
        if (ret != null && ret.getValue() instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) ret.getValue();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    headers.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        normalizeGst(headers);
        return headers;
    }

    /**
     * x-gst 是设备级固定票据（protobuf-like，44B，真机跨请求恒定），不是每次签名动态生成。
     * 70102 直调路径里该字段读到的是未初始化 native 内存（24B 乱码，含 %`?! 等非 base64 字符）。
     * 这里只在该字段确实非法时，用真机固化的设备票据替换——修正读取路径，不触碰 x-sign 等摘要字段。
     */
    private static final String REAL_DEVICE_XGST =
            "CAQaX7fCXtIaI/VyfDzUC/H6wSvmbpZS91INdHsQ6MBMuFYap9theGWYTUA=";

    private void normalizeGst(Map<String, String> headers) {
        String gst = headers.get("x-gst");
        // 合法：非空、长度 60、仅 base64 字符
        boolean legal = gst != null && gst.length() == 60
                && gst.matches("[A-Za-z0-9+/]+={0,2}");
        if (legal) return;
        String configured = System.getProperty("sg.xgst",
                System.getenv("SG_XGST") != null ? System.getenv("SG_XGST") : REAL_DEVICE_XGST);
        if (configured != null && configured.matches("[A-Za-z0-9+/]+={0,2}")) {
            log.info("[SG_GST] 70102 产出非法 x-gst(len={})，改用设备固定票据(len={})",
                    gst == null ? -1 : gst.length(), configured.length());
            headers.put("x-gst", configured);
        }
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
        return securityBodyData(timestamp, appKey, "", 4, env);
    }

    /** getSecurityBodyDataEx 的通用形态；RPSDK 用 null 参数和 style 8 取 miniWua。 */
    public synchronized String securityBodyData(String timestamp, String appKey,
                                                String str3, int style, int env) {
        ensureInitialized();
        DvmObject<?> ret;
        try {
            ret = doCommand(20102, new ArrayObject(
                    timestamp == null ? null : new StringObject(vm, timestamp),
                    appKey == null ? null : new StringObject(vm, nz(appKey)),
                    DvmInteger.valueOf(vm, style),
                    str3 == null ? null : new StringObject(vm, str3),
                    null,
                    DvmInteger.valueOf(vm, env)));
        } catch (Throwable t) {
            log.warn("SG 20102 securityBody 调用异常 style={}: {}", style, t.getMessage());
            return "";
        }
        if (ret == null || ret.getValue() == null) return "";
        Object v = ret.getValue();
        if (v instanceof DvmObject) return String.valueOf(((DvmObject<?>) v).getValue());
        return String.valueOf(v);
    }

    /** 对应 RPSDK.getDeviceInfo(): ClientInfo + getSecurityBodyDataEx(wua/miniWua)。 */
    public synchronized String rpDeviceInfo(String model, String brand, String osVersion) {
        String wua = securityBodyData(null, null, "", 4, 0);
        String miniWua = securityBodyData(null, null, null, 8, 4);
        Map<String, Object> device = new LinkedHashMap<String, Object>();
        device.put("supportNeon", "Yes");
        device.put("mobileModel", model);
        device.put("manufacturer", brand);
        device.put("osName", "Android");
        device.put("osVersion", osVersion);
        device.put("rpSdkName", "tbrpsdk");
        device.put("rpSdkVersion", "3.3.0");
        device.put("livenessSdkName", "Alibaba");
        device.put("livenessSdkVersion", "3.3.0");
        device.put("faceSdkName", "Alibaba");
        device.put("faceSdkVersion", "3.3.0");
        device.put("clientType", "app");
        device.put("appName", "手机淘宝");
        device.put("appVersion", appVersion);
        device.put("appPackName", pkg);
        device.put("availableMemory", 2147483648L);
        device.put("totalMemory", 8589934592L);
        device.put("cpuArch", "arm64-v8a");
        device.put("versionTag", "");
        Map<String, Object> root = new LinkedHashMap<String, Object>();
        root.put("deviceInfo", device);
        root.put("wua", wua);
        root.put("miniWua", miniWua);
        return com.alibaba.fastjson.JSON.toJSONString(root);
    }

    /**
     * UMID 初始化链路（反编译 DeviceSecuritySDKImpl，2026-11-26）：
     *   22303 setOnlineHost("ynuf.aliapp.org")  -> 设置 token 下发 host
     *   22301 initUMID(env)                      -> 触发 native 生成/拉取 token
     *   22302 getSecurityToken(env, true)        -> 读回 token（32/24 位，未就绪返回全零 24 位）
     *
     * 22301 返回成功不代表 token 已就绪。调用方还必须排除把 UTDID 回显为 UMID
     * 的情况；这个方法只报告 SG 返回的候选值，不代表该 token 已被服务器认可。
     */
    public synchronized String initUmidAndGetToken(int env, String onlineHost) {
        ensureInitialized();
        try {
            DvmObject<?> oneContext = TaobaoJni.takePendingOneMainContext();
            if (oneContext != null) {
                vm.resolveClass("com/alibaba/one/android/sdk/OneMain")
                        .callStaticJniMethodObject(emulator,
                                "initNative(Landroid/content/Context;)V", oneContext);
                log.info("OneMain initNative(deferred) OK");
            }
            TaobaoJni.takeUmidCallbackToken(); // 清空上一轮
            doCommand(22303, new ArrayObject(new StringObject(vm, nz(onlineHost))));
            DvmObject<?> init = doCommand(22301, new ArrayObject(DvmInteger.valueOf(vm, env)));
            log.info("SG UMID 22301 init ret={}", init == null ? "null" : init.getValue());

            // 22301 已触发初始化。worker 的 22302 用 SVC 截获，主线程不再读 22302，
            // 避免 unidbg 在 Function64 返回 jobject 时把哈希当指针。
            hookWorkerCommandRead();
            String token = TaobaoJni.preferredUmt();
            // 给 native 回调/网络任务一个短暂窗口，让内部状态尽量推进。
            long deadline = System.currentTimeMillis() + 800;
            while (System.currentTimeMillis() < deadline) {
                String callback = TaobaoJni.takeUmidCallbackToken();
                if (callback != null && !callback.trim().isEmpty()) token = callback.trim();
                if (threadDispatcherEnabled) {
                    try {
                        emulator.getThreadDispatcher().runThreads(80, java.util.concurrent.TimeUnit.MILLISECONDS);
                    } catch (Throwable ignored) { }
                } else {
                    Thread.sleep(50);
                }
            }
            boolean plausible = token.length() == 32 || (token.length() == 24 && !token.matches("0+"));
            log.info("SG UMID result token len={} plausibleFormat={} callbackCode={}",
                    token.length(), plausible, TaobaoJni.lastUmidCallbackCode());
            return plausible ? token : "";
        } catch (Throwable t) {
            log.warn("SG UMID 初始化链路异常: {}", t.getMessage());
            return "";
        } finally {
            // 22302 截获只服务于初始化；随后 70102/20102 走未改写的原入口。
            unhookWorkerCommandRead();
            try {
                emulator.getThreadDispatcher().getTaskList().clear();
                emulator.getSyscallHandler().setEnableThreadDispatcher(false);
            } catch (Throwable ignored) { }
            // 恢复入口后先空跑一次，让 unicorn 丢弃仍含 svc 的旧 TB。
            for (int i = 0; i < 3; i++) {
                try {
                    doCommand(22302, new ArrayObject(
                            DvmInteger.valueOf(vm, env), DvmBoolean.valueOf(vm, true)));
                    break;
                } catch (Throwable t) {
                    log.debug("unhook 后刷新入口第 {} 次失败: {}", i + 1, t.toString());
                }
            }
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
            System.out.println("[UF] manager=" + (manager == null ? "null" : manager.getValue()));
            if (manager == null) return new LinkedHashMap<>();
            DvmClass unified = vm.resolveClass(
                    "com/alibaba/wireless/security/open/middletier/IUnifiedSecurityComponent");
            DvmObject<?> comp = manager.callJniMethodObject(emulator,
                    "getInterface(Ljava/lang/Class;)Ljava/lang/Object;", unified);
            System.out.println("[UF] comp=" + (comp == null ? "null" : comp.getValue()));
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
            System.out.println("[UF] ret=" + (ret == null ? "null" : ret.getValue()));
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
                // 看雪 293456：固定熵时用固定时钟，避免 sensor 事件时间污染 native PRNG。
                String fixedNs = System.getProperty("sg.fixed.time.ns", System.getenv("TAOBAO_WALL_TIME_NS"));
                long sensorTs = (fixedNs != null && !fixedNs.isEmpty())
                        ? Long.parseLong(fixedNs) : System.nanoTime();
                m.put("timestamp", sensorTs);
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

    /** 补环境：按 key 写入 SG dynamic store（10503 type=8），用于行为字段对齐。 */
    public synchronized void putUtFactor(String key, String value) {
        ensureInitialized();
        DvmObject<?> ret = doCommand(10503, new ArrayObject(
                DvmInteger.valueOf(vm, 8),
                new StringObject(vm, nz(key)),
                new com.github.unidbg.linux.android.dvm.array.ByteArray(
                        vm, nz(value).getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                DvmInteger.valueOf(vm, 0)));
        log.info("10503 put {} len={} ret={}", key, value == null ? 0 : value.length(),
                ret == null ? "null" : ret.getValue());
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

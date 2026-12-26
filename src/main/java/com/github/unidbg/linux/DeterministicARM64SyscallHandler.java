package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.memory.SvcMemory;
import com.sun.jna.Pointer;

import java.util.Random;

/**
 * SG 6.8.260901 专用 ARM64 syscall handler。
 *
 * 1. Linux aarch64 syscall 补环境（始终生效，后台设备采集线程稳定运行的必要条件）：
 *    - 232 mincore：写满常驻页位图并返回 0；
 *    - 198 socket(AF_NETLINK, SOCK_RAW)：用 NetLinkSocket 承接 RTM_GETLINK 查询；
 *    - 167 prctl(PR_GET_NAME)：返回线程名；
 *    - 79 fstatat(pathname=NULL)：返回 -EFAULT，父类会 NPE；
 *    - 130 tkill(tid, sig)：sig=0 仅存活探测，返回 0（父类未覆盖会把 tid 当返回值）。
 *
 * 2. 确定性 trace 能力（仅当显式设置 -Dsg.fixed.random.seed / sg.fixed.time.* 时固定，
 *    未设置时与原生 UnixSyscallHandler 行为一致）：
 *    unidbg 默认 getrandom() 用无种子 new Random()，ARM64SyscallHandler.clock_gettime
 *    用 System.nanoTime() 差值，二者是 x-mini-wua / x-sgext 非确定性的根因；
 *    固定后可让同输入同输出，供 A/B trace 使用。
 */
public class DeterministicARM64SyscallHandler extends ARM64SyscallHandler {

    public DeterministicARM64SyscallHandler(SvcMemory svcMemory) {
        super(svcMemory);
    }

    // ===== 可选系统调用流水（研究/离线重放用，-Dsg.syscall.log=<path>） =====
    // 记录每次 svc #0 进入前的 x0..x7 与 unidbg 处理后的返回 x0，供离线重放逐条回放
    // 返回值（mmap 地址、clone tid、gettimeofday 结果等）。不设置属性时零开销。
    private static java.io.BufferedWriter SYSLOG_WRITER;
    private static String SYSLOG_PATH;
    private static long SYSLOG_COUNT;

    private static synchronized void syslogLine(String line, long maxLines) {
        try {
            String path = SYSLOG_PATH;
            if (SYSLOG_WRITER == null) {
                SYSLOG_WRITER = new java.io.BufferedWriter(new java.io.OutputStreamWriter(
                        new java.io.FileOutputStream(path, true), java.nio.charset.StandardCharsets.UTF_8));
            }
            if (SYSLOG_COUNT < maxLines) {
                SYSLOG_WRITER.write(line);
                SYSLOG_WRITER.newLine();
                SYSLOG_WRITER.flush();
                SYSLOG_COUNT++;
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void hook(com.github.unidbg.arm.backend.Backend backend, int intno, int swi, Object user) {
        String logPath = System.getProperty("sg.syscall.log");
        if (logPath == null || logPath.isEmpty() || intno != com.github.unidbg.arm.ARMEmulator.EXCP_SWI) {
            super.hook(backend, intno, swi, user);
            return;
        }
        if (SYSLOG_PATH == null || !SYSLOG_PATH.equals(logPath)) {
            SYSLOG_PATH = logPath;
            SYSLOG_WRITER = null;
            SYSLOG_COUNT = 0;
        }
        long[] pre = new long[8];
        for (int i = 0; i < 8; i++) {
            pre[i] = backend.reg_read(XREG_CONST[i]).longValue();
        }
        long nr = backend.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X8).longValue();
        // 研究/离线重放用：记录 syscall/Svc handler 对指针参数缓冲区的写入（如 fstatat 写 struct stat、
        // gettimeofday 写 timeval 等），否则重放只有 x0 返回值会让后续计算分叉。
        byte[][] preMem = new byte[4][];
        for (int i = 0; i < 4; i++) {
            preMem[i] = readQuiet(backend, pre[i], 192);
        }
        super.hook(backend, intno, swi, user);
        long ret = backend.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
        StringBuilder mw = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            if (preMem[i] == null) continue;
            byte[] post = readQuiet(backend, pre[i], preMem[i].length);
            if (post == null) continue;
            int first = -1, last = -1;
            for (int j = 0; j < preMem[i].length && j < post.length; j++) {
                if (preMem[i][j] != post[j]) {
                    if (first < 0) first = j;
                    last = j;
                }
            }
            if (first < 0) continue;
            StringBuilder hx = new StringBuilder((last - first + 1) * 2);
            for (int j = first; j <= last; j++) {
                hx.append(Character.forDigit((post[j] >> 4) & 0xf, 16));
                hx.append(Character.forDigit(post[j] & 0xf, 16));
            }
            mw.append(",[\"").append(Long.toHexString(pre[i])).append("\",")
                    .append(first).append(",\"").append(hx).append("\"]");
        }
        long maxLines = Long.getLong("sg.syscall.log.max", 500000L);
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"swi\":").append(swi).append(",\"nr\":").append(nr).append(",\"pre\":[");
        for (int i = 0; i < 8; i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(Long.toHexString(pre[i])).append('"');
        }
        sb.append("],\"ret\":\"").append(Long.toHexString(ret)).append('"');
        if (mw.length() > 0) {
            sb.append(",\"mw\":[").append(mw.substring(1)).append("]");
        }
        // handler 新分配的返回缓冲区（如 GetStringUTFChars 的 UTF-8 拷贝）不在 getMemoryMap 里，
        // 记录返回指针处内容，重放时按需映射并写入。
        byte[] rm = readQuiet(backend, ret, 256);
        if (rm != null && rm.length > 0) {
            sb.append(",\"rm\":[\"").append(Long.toHexString(ret)).append("\",\"");
            for (byte b : rm) {
                sb.append(Character.forDigit((b >> 4) & 0xf, 16));
                sb.append(Character.forDigit(b & 0xf, 16));
            }
            sb.append("\"]");
        }
        sb.append(",\"hits\":").append(AVMP_HITS).append('}');
        syslogLine(sb.toString(), maxLines);
    }

    /** 尽力读取 [addr, addr+len)（不跨页、不可读返回 null），供 syscall 写前后对比。 */
    private static byte[] readQuiet(com.github.unidbg.arm.backend.Backend backend, long addr, int len) {
        if (addr < 0x1000L || addr >= 0x0000800000000000L) return null;
        int max = (int) Math.min((long) len, 0x1000L - (addr & 0xfffL));
        if (max <= 0) return null;
        try {
            return backend.mem_read(addr, max);
        } catch (Throwable t) {
            return null;
        }
    }

    private static final int[] XREG_CONST = new int[]{
            unicorn.Arm64Const.UC_ARM64_REG_X0, unicorn.Arm64Const.UC_ARM64_REG_X1,
            unicorn.Arm64Const.UC_ARM64_REG_X2, unicorn.Arm64Const.UC_ARM64_REG_X3,
            unicorn.Arm64Const.UC_ARM64_REG_X4, unicorn.Arm64Const.UC_ARM64_REG_X5,
            unicorn.Arm64Const.UC_ARM64_REG_X6, unicorn.Arm64Const.UC_ARM64_REG_X7
    };

    /** 探针维护的当前 AVMP tail 命中计数（未启用探针时为 -1），用于给 syscall 流水标注采集步。 */
    public static volatile long AVMP_HITS = -1L;

    private static final java.util.concurrent.atomic.AtomicInteger GR_CALLS =
            new java.util.concurrent.atomic.AtomicInteger();

    @Override
    protected int getrandom(Pointer buf, int bufSize, int flags) {
        String seed = System.getProperty("sg.fixed.random.seed",
                System.getenv("TAOBAO_RANDOM_SEED"));
        if (Boolean.getBoolean("sg.trace.rand")) {
            System.out.println("[SG_RAND] getrandom call#" + GR_CALLS.incrementAndGet()
                    + " len=" + bufSize + " seed=" + seed);
        }
        if (seed == null || seed.isEmpty()) {
            return super.getrandom(buf, bufSize, flags);
        }
        long value = Long.decode(seed);
        // 每次调用生成相同固定流：以 seed + bufSize 派生，保证同输入同输出。
        Random random = new Random(value ^ (bufSize * 0x9E3779B97F4A7C15L));
        byte[] bytes = new byte[bufSize];
        random.nextBytes(bytes);
        buf.write(0, bytes, 0, bytes.length);
        if (Boolean.getBoolean("sg.trace.syscall")) {
            System.out.println("[SG_SYSCALL] FIXED getrandom len=" + bufSize + " seed=" + seed);
        }
        return bufSize;
    }

    @Override
    protected int clock_gettime(Emulator<?> emulator) {
        String fixedNs = System.getProperty("sg.fixed.time.ns",
                System.getenv("TAOBAO_WALL_TIME_NS"));
        if (fixedNs == null || fixedNs.isEmpty()) {
            return super.clock_gettime(emulator);
        }
        long fixed = Long.parseLong(fixedNs);
        com.github.unidbg.arm.backend.Backend backend = emulator.getBackend();
        int clkId = backend.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).intValue() & 0x7;
        // 仅处理支持的 clk_id，其他交回父类
        if (clkId > 7) {
            return super.clock_gettime(emulator);
        }
        // CLOCK_MONOTONIC(1) / CLOCK_BOOTTIME(7) 真机返回自开机起的纳秒，
        // 而非 epoch 墙上时钟；若显式配置 sg.fixed.monotonic.ns 则按真机语义返回。
        String monoNs = System.getProperty("sg.fixed.monotonic.ns", "");
        if ((clkId == 1 || clkId == 7) && monoNs != null && !monoNs.isEmpty()) {
            fixed = Long.parseLong(monoNs);
        }
        long tp = backend.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
        if (Boolean.getBoolean("sg.trace.rand")) {
            System.out.println("[SG_RAND] clock_gettime clk=" + clkId + " fixedNs=" + fixed);
        }
        backend.mem_write(tp, le64(fixed / 1_000_000_000L));
        backend.mem_write(tp + 8, le64(fixed % 1_000_000_000L));
        if (Boolean.getBoolean("sg.trace.syscall")) {
            System.out.println("[SG_SYSCALL] FIXED clock_gettime clk=" + clkId + " ns=" + fixed);
        }
        return 0;
    }

    @Override
    protected long currentTimeMillis() {
        String fixedMs = System.getProperty("sg.fixed.time.ms",
                System.getenv("TAOBAO_WALL_TIME_MS"));
        if (fixedMs == null || fixedMs.isEmpty()) {
            return super.currentTimeMillis();
        }
        return Long.parseLong(fixedMs);
    }

    @Override
    protected boolean handleSyscall(Emulator<?> emulator, int nr) {
        com.github.unidbg.arm.backend.Backend bk = emulator.getBackend();
        boolean trace = Boolean.getBoolean("sg.trace.net");
        if (trace) {
            long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
            long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
            long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
            long x3 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X3).longValue();
            System.out.println(String.format(
                    "[NET_SYSCALL] NR=%d x0=%d(0x%x) x1=%d(0x%x) x2=%d(0x%x) x3=%d(0x%x) LR=0x%x",
                    nr, x0, x0, x1, x1, x2, x2, x3, x3,
                    bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue()));
        }
        // 172 = __NR_getpid：unidbg 返回 JVM pid & 0x7fff（每次进程运行都不同），
        // SG 的熵池/白盒运行态会吸收它 → 同输入两次运行 x-sign nonce 仍不同。
        // 显式设置 -Dsg.fixed.pid=<n> 后固定返回值，使整轮签名的中间态可逐字节复现。
        if (nr == 172) {
            String fixedPid = System.getProperty("sg.fixed.pid");
            if (fixedPid != null && !fixedPid.isEmpty()) {
                bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, Long.parseLong(fixedPid));
                return true;
            }
        }

        // 232 = __NR_mincore(addr, len, vec)：写满常驻页位图并返回 0。
        // SG 后台设备采集线程用它探测 /proc/self/maps 对应页是否在内存，
        // 未实现时父类不写 x0，导致 addr 被当成正值错误返回、vec 保持脏数据。
        if (nr == 232) {
            long addr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
            long len = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
            long vec = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
            int pages = (int) ((len + 0xfffL) / 0x1000L);
            if (pages < 0 || pages > 0x10000 || vec == 0) {
                emulator.getMemory().setErrno(com.github.unidbg.unix.UnixEmulator.EFAULT);
                bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, (long) -com.github.unidbg.unix.UnixEmulator.EFAULT);
                return true;
            }
            byte[] residency = new byte[pages];
            java.util.Arrays.fill(residency, (byte) 1);
            bk.mem_write(vec, residency);
            bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, 0L);
            if (trace) {
                System.out.println(String.format("[SYSCALL_FIX] mincore addr=0x%x len=%d pages=%d vec=0x%x -> 0",
                        addr, len, pages, vec));
            }
            return true;
        }

        // 198 = __NR_socket(domain, type, protocol)：
        // ARM64SyscallHandler.socket() 对 AF_NETLINK + SOCK_RAW（type 低 17 位=3）
        // 直接抛 UnsupportedOperationException；真实 Linux/Android 允许它，
        // SG 借此查询 RTM_GETLINK 获取网卡/MAC 设备指纹。
        // 用项目内 NetLinkSocket（继承 SocketIO implements AndroidFileIO）承接。
        if (nr == 198) {
            int domain = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).intValue();
            int rawType = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).intValue();
            int type = rawType & 0x7ffff;
            int protocol = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).intValue();
            if (domain == 16 /* AF_NETLINK */ && type == 3 /* SOCK_RAW */) {
                int fd = getMinFd();
                fdMap.put(fd, new com.github.unidbg.linux.file.NetLinkSocket(emulator));
                bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, fd);
                if (trace) {
                    System.out.println(String.format(
                            "[SYSCALL_FIX] socket AF_NETLINK SOCK_RAW proto=%d rawType=0x%x -> fd=%d",
                            protocol, rawType, fd));
                }
                return true;
            }
        }

        // 167 = __NR_prctl(option, arg2, arg3, arg4, arg5)：
        // option=16 是 PR_GET_NAME，SG 读取新版本动态配置 blob 时通过它取线程名。
        // unidbg ARM64SyscallHandler.prctl 仅实现少数 option，其余抛
        // UnsupportedOperationException；这里补齐 PR_GET_NAME 语义。
        if (nr == 167) {
            int option = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).intValue();
            if (option == 16) {
                long buf = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                if (buf != 0) {
                    byte[] out = new byte[16];
                    byte[] name = "SG_Worker".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    System.arraycopy(name, 0, out, 0, Math.min(name.length, 15));
                    bk.mem_write(buf, out);
                }
                bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, 0L);
                if (trace) {
                    System.out.println("[SYSCALL_FIX] prctl PR_GET_NAME buf=0x" + Long.toHexString(buf));
                }
                return true;
            }
        }

        // 79 = __NR3264_fstatat(dirfd, pathname, statbuf, flags)：
        // ARM64SyscallHandler.fstatat64() 对 pathname==NULL 直接 NPE。
        // Linux/Android 实际返回 EFAULT；SG 用该空路径探测做反插桩/路径存在性判断。
        if (nr == 79) {
            long pathPtr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
            if (pathPtr == 0) {
                emulator.getMemory().setErrno(com.github.unidbg.unix.UnixEmulator.EFAULT);
                bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, (long) -com.github.unidbg.unix.UnixEmulator.EFAULT);
                if (trace) {
                    System.out.println("[SYSCALL_FIX] fstatat64 pathname=NULL -> -EFAULT");
                }
                return true;
            }
            if (trace) {
                com.sun.jna.Pointer p = com.github.unidbg.pointer.UnidbgPointer.pointer(emulator, pathPtr);
                String path = null;
                try {
                    path = p == null ? null : p.getString(0);
                } catch (Throwable ignored) {
                }
                System.out.println("[FSTATAT] pathname=0x" + Long.toHexString(pathPtr)
                        + " value=" + path + " LR=0x"
                        + Long.toHexString(bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue()));
            }
        }
        return super.handleSyscall(emulator, nr);
    }

    @Override
    protected boolean handleUnknownSyscall(Emulator<?> emulator, int nr) {
        // 130 = tkill(tid, sig)：SG 6.8.260901 后台设备采集线程通过 libmain.so+0x1a7380
        // 的 __syscall 包装调用 tkill(tid, 0) 做线程存活探测。父类 tableswitch 未覆盖 130，
        // 会把 x0(tid) 原样留作返回值，导致 0x1a7384 误判并跳到陈旧 LR、后台线程提前崩溃。
        // 按真实语义返回 0（sig=0 仅探测，不投递 POSIX 信号）。
        if (nr == 130) {
            com.github.unidbg.arm.backend.Backend bk = emulator.getBackend();
            long tid = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
            long sig = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
            if (Boolean.getBoolean("sg.trace.sigreturn")) {
                System.out.println(String.format("[TKILL] tid=0x%x sig=%d", tid, sig));
            }
            bk.reg_write(unicorn.Arm64Const.UC_ARM64_REG_X0, 0L);
            return true;
        }
        if (nr >= 125 && nr <= 140 && Boolean.getBoolean("sg.trace.sigreturn")) {
            System.out.println(String.format("[UNKNOWN_SVC] NR=%d x0=0x%x LR=0x%x",
                    nr, emulator.getBackend().reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue(),
                    emulator.getBackend().reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue()));
        }
        return super.handleUnknownSyscall(emulator, nr);
    }

    private static byte[] le64(long v) {
        return new byte[]{
                (byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24),
                (byte) (v >>> 32), (byte) (v >>> 40), (byte) (v >>> 48), (byte) (v >>> 56)
        };
    }
}

package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 只读探针：记录 70102 期间谁调用 AVMP 字节码加载器/解释器。
 * 不发包、不发短信、不改 native 状态。
 */
class SgAvmpTraceTest {
    @Test
    void traceAvmpCallers() throws Exception {
        System.setProperty("sg.thread.dispatcher", "false");
        System.setProperty("sg.rootfs", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext("fxb0kSUSKy5kr+f4p1pWvrnC",
                "uMZhXmDjS-OY0iDcwXtHGPPCLoaB-lt_Z08FXkKQWZMe", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").withRequestId("avmp-trace");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                "21646297", "10.69.10", false);
        try {
            engine.configure(ctx);
            Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu =
                    (com.github.unidbg.AndroidEmulator) ef.get(engine);
            Field mf = SecurityGuardEngine.class.getDeclaredField("module");
            mf.setAccessible(true);
            com.github.unidbg.Module mod = (com.github.unidbg.Module) mf.get(engine);
            emu.setTimeout(5_000_000L);
            engine.ensureInitialized();

            final long load = mod.base + 0x15FED4L;
            final long vmExec = mod.base + 0x1B053CL;
            final long dispatch = mod.base + 0x1B0C50L;
            final Set<Long> loadCallers = new LinkedHashSet<Long>();
            final Set<Long> execCallers = new LinkedHashSet<Long>();
            final Set<Long> dispatchCallers = new LinkedHashSet<Long>();
            com.github.unidbg.arm.backend.CodeHook hook =
                    new com.github.unidbg.arm.backend.CodeHook() {
                @Override
                public void hook(com.github.unidbg.arm.backend.Backend backend,
                                 long address, int size, Object user) {
                    if (size != 4) return;
                    try {
                        byte[] b = backend.mem_read(address, 4);
                        int insn = (b[0] & 0xff) | ((b[1] & 0xff) << 8)
                                | ((b[2] & 0xff) << 16) | ((b[3] & 0xff) << 24);
                        long callSite = address - mod.base;
                        if (callSite == 0x15fe5cL || callSite == 0x160230L
                                || callSite == 0x1600b0L) {
                            dumpLoaderArgs(backend, callSite);
                        }
                        if (callSite == 0x1A9878L || callSite == 0x1A98A4L
                                || callSite == 0x1A9970L || callSite == 0x1AC6FCL
                                || callSite == 0x1B053CL || callSite == 0x1B0C50L) {
                            dumpVmEntry(backend, callSite);
                        }
                        if ((insn & 0xfc000000) != 0x94000000) return;
                        int imm = insn & 0x03ffffff;
                        if ((imm & 0x02000000) != 0) imm |= 0xfc000000;
                        long target = address + ((long) imm << 2);
                        if (target == load && loadCallers.size() < 50)
                            loadCallers.add(address - mod.base);
                        if (target == vmExec && execCallers.size() < 50)
                            execCallers.add(address - mod.base);
                        if (target == dispatch && dispatchCallers.size() < 50)
                            dispatchCallers.add(address - mod.base);
                    } catch (Throwable ignored) { }
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            };
            emu.getBackend().hook_add_new(hook, mod.base, mod.base + mod.size, null);
            java.util.concurrent.ScheduledExecutorService deadline =
                    java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
            deadline.schedule(() -> emu.getBackend().emu_stop(), 25,
                    java.util.concurrent.TimeUnit.SECONDS);
            try {
                engine.sign("mtop.com.taobao.mloginService.prelogininfo", "1.0",
                        "{\"probe\":true}", "avmp-trace", 1796366423L, ctx);
            } finally {
                deadline.shutdownNow();
                hook.detach();
            }
            System.out.println("[SG_AVMP] loadCallers=" + hex(loadCallers));
            System.out.println("[SG_AVMP] execCallers=" + hex(execCallers));
            System.out.println("[SG_AVMP] dispatchCallers=" + hex(dispatchCallers));
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static String hex(Set<Long> offsets) {
        StringBuilder sb = new StringBuilder();
        for (long v : offsets) {
            if (sb.length() > 0) sb.append(' ');
            sb.append("0x").append(Long.toHexString(v));
        }
        return sb.toString();
    }

    private static final Set<Long> VM_SEEN = new java.util.HashSet<Long>();

    /** AVMP VM 入口只打印一次寄存器，避免刷屏。 */
    private static void dumpVmEntry(com.github.unidbg.arm.backend.Backend backend, long callSite) {
        if (!VM_SEEN.add(callSite)) return;
        StringBuilder regs = new StringBuilder();
        for (int i = 0; i <= 7; i++) {
            if (i > 0) regs.append(' ');
            regs.append("x").append(i).append("=0x")
                    .append(Long.toHexString(num(backend.reg_read(i))));
        }
        System.out.println("[SG_AVMP_VM] hit=0x" + Long.toHexString(callSite) + " " + regs);
    }

    /** 在 loader 调用点读取 x1=脚本名、x2=字节码、x3=长度；只输出名称/哈希，不落明文密钥。 */
    private static void dumpLoaderArgs(com.github.unidbg.arm.backend.Backend backend, long callSite) {
        try {
            StringBuilder regs = new StringBuilder();
            for (int i = 0; i <= 7; i++) {
                if (i > 0) regs.append(' ');
                regs.append("x").append(i).append("=0x")
                        .append(Long.toHexString(num(backend.reg_read(i))));
            }
            System.out.println("[SG_AVMP_LOADER] regs @0x" + Long.toHexString(callSite)
                    + " " + regs);
            if (callSite == 0x1600b0L) {
                long p = num(backend.reg_read(0));
                if (p > 0) {
                    byte[] raw = backend.mem_read(p, 128);
                    int end = 0;
                    while (end < raw.length && raw[end] != 0 && raw[end] >= 32 && raw[end] < 127) end++;
                    System.out.println("[SG_AVMP_LOADER] namePtr=0x" + Long.toHexString(p)
                            + " name=" + new String(raw, 0, end, StandardCharsets.US_ASCII));
                }
                return;
            }
            long namePtr = num(backend.reg_read(1));
            long dataPtr = num(backend.reg_read(2));
            long dataLen = num(backend.reg_read(3));
            String name = "?";
            if (namePtr > 0) {
                byte[] raw = backend.mem_read(namePtr, 128);
                int end = 0;
                while (end < raw.length && raw[end] != 0) end++;
                name = new String(raw, 0, end, StandardCharsets.UTF_8);
            }
            String blobSha = "absent";
            if (dataPtr > 0 && dataLen > 0 && dataLen < 1_000_000) {
                byte[] blob = backend.mem_read(dataPtr, (int) dataLen);
                byte[] sha = MessageDigest.getInstance("SHA-256").digest(blob);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 8; i++) sb.append(String.format("%02x", sha[i] & 0xff));
                blobSha = sb.toString();
            }
            System.out.println("[SG_AVMP_LOADER] site=0x" + Long.toHexString(callSite)
                    + " name=" + name + " len=" + dataLen + " sha256=" + blobSha);
        } catch (Throwable t) {
            System.out.println("[SG_AVMP_LOADER] read failed @0x"
                    + Long.toHexString(callSite) + ": " + t);
        }
    }

    private static long num(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : 0L;
    }
}

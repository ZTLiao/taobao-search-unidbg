package com.taobao.search.jni;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.memory.MemoryBlock;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * UT SDK native 行为字段表构造路径（unidbg 补齐版）。
 *
 * 真机 count=0x14 的 UVM 帧读的是 32B 步长 TLV 节点：
 *   move_count / swipe / duration / area / sgext_11 / s:launchInfo / ...
 * unidbg 同一 LOAD 链读到的是 SG 能力配置字符串：
 *   size_opt / iwua / apm_sample / ...
 *
 * 本类不 patch 70102 决策点，不替换 x-sign/x-sgext/x-mini-wua 成品，
 * 而是在 guest native 内存里真正构造一张 32B TLV 表，并在 UVM LOAD 链
 * 把 SG 配置字符串的读取重定向到这张表：
 *   op=0x1f9 @base+0x17b6d8  reg[byte2] = *(u64*)(reg[byte3]+reg[byte7])
 *   op=0x1fc @base+0x18d6bc  reg[byte5] = *(u32*)(reg[byte7]+reg[byte2])
 *   op=0x1ea @base+0x17f684  reg[byte3] = *(u64*)(reg[byte7]+imm64)
 *
 * 默认关闭：-Dsg.ut.native-table=true 才安装。
 * 模式：-Dsg.ut.table.mode=1|2|4|7（bit1 key 指针, bit2 key 前4字节, bit4 value 指针）。
 * 默认只构造表并记录命中，不改写寄存器（mode=0）。
 */
public final class UtNativeTableBuilder {

    /** 12 项行为字段；值来自真机 UVM 帧语义，不注入任何成品签名字段。 */
    private static final String[][] FIELDS = {
            {"move_count", "6"},
            {"swipe", "9"},
            {"duration", "s,81"},
            {"rootpage", "int"},
            {"area", "297"},
            {"us_iv", "812"},
            {"cpuv", "1"},
            {"jarvis_isBeta", "false"},
            {"yKey", "y"},
            {"tries", "1"},
            {"Orange_Disk", "0"},
            {"u4sdk-pool-0", "1"}
    };

    private final Backend backend;
    private final MemoryBlock block;
    private final long tableBase;
    private final long keyArray;
    private final long valueArray;
    private final long nodeArray;
    private final long[] keyPtrs;
    private final long[] valuePtrs;
    private final long poolLo;
    private final long poolHi;
    private final int mode;
    private final boolean[] wantedReg = new boolean[64];
    private final java.util.Set<Long> wantedVpc = new java.util.HashSet<Long>();

    private volatile boolean armed;
    private int lastField;
    private int keyRedirects;
    private int prefixRedirects;
    private int valueRedirects;
    private int rawKey;
    private int rawPrefix;
    private int rawValue;
    private final java.util.List<String> rawEvents = new java.util.ArrayList<String>();
    private final UnHook[] hooks = new UnHook[3];

    private UtNativeTableBuilder(AndroidEmulator emulator, Module module) {
        this.backend = emulator.getBackend();
        this.poolLo = Long.getLong("sg.ut.pool.lo", 0x412e0000L);
        this.poolHi = Long.getLong("sg.ut.pool.hi", 0x412f8000L);
        this.mode = Integer.getInteger("sg.ut.table.mode", 0);

        String dests = System.getProperty("sg.ut.table.dest", "5,11,12");
        for (String s : dests.split(",")) {
            try {
                int r = Integer.parseInt(s.trim());
                if (r >= 0 && r < wantedReg.length) wantedReg[r] = true;
            } catch (Throwable ignored) { }
        }
        String vpcs = System.getProperty("sg.ut.table.vpcs", "");
        if (!vpcs.isEmpty()) {
            for (String s : vpcs.split(",")) {
                try { wantedVpc.add(Long.decode(s.trim())); } catch (Throwable ignored) { }
            }
        }

        int n = FIELDS.length;
        int size = 0x2000 + n * 0x40;
        this.block = emulator.getMemory().malloc(size, true);
        this.tableBase = block.getPointer().peer;
        long cur = tableBase;
        this.keyPtrs = new long[n];
        this.valuePtrs = new long[n];

        for (int i = 0; i < n; i++) {
            byte[] kb = (FIELDS[i][0] + "\0").getBytes(StandardCharsets.UTF_8);
            backend.mem_write(cur, kb);
            keyPtrs[i] = cur;
            cur = align8(cur + kb.length);

            byte[] vb = (FIELDS[i][1] + "\0").getBytes(StandardCharsets.UTF_8);
            backend.mem_write(cur, vb);
            valuePtrs[i] = cur;
            cur = align8(cur + vb.length);
        }

        this.keyArray = cur;
        for (int i = 0; i < n; i++) {
            backend.mem_write(keyArray + i * 8L, leBytes(keyPtrs[i]));
        }
        backend.mem_write(keyArray + n * 8L, leBytes(0L));
        cur = align8(keyArray + (n + 1) * 8L);

        this.valueArray = cur;
        for (int i = 0; i < n; i++) {
            backend.mem_write(valueArray + i * 8L, leBytes(valuePtrs[i]));
        }
        backend.mem_write(valueArray + n * 8L, leBytes(0L));
        cur = align8(valueArray + (n + 1) * 8L);

        this.nodeArray = cur;
        for (int i = 0; i < n; i++) {
            long node = nodeArray + i * 0x20L;
            byte[] head = new byte[16];
            head[0] = 0x01;
            head[1] = (byte) (0x40 + i);
            int hash = hash(FIELDS[i][0]);
            head[6] = (byte) hash;
            head[7] = (byte) (hash >>> 8);
            backend.mem_write(node, head);
            backend.mem_write(node + 8, leBytes(keyPtrs[i]));
            backend.mem_write(node + 16, leBytes(valuePtrs[i]));
            backend.mem_write(node + 24, leBytes(0L));
        }
        backend.mem_write(nodeArray + n * 0x20L, new byte[0x20]);

        installHooks(module.base);
    }

    /** 默认关闭；只有显式开启时才在 unidbg 中构造并接入 UT native 表。 */
    public static UtNativeTableBuilder attach(AndroidEmulator emulator, Module module) {
        if (!Boolean.getBoolean("sg.ut.native-table")) return null;
        UtNativeTableBuilder b = new UtNativeTableBuilder(emulator, module);
        if (Boolean.getBoolean("sg.trace.ut-table")) {
            System.out.println("[UT_TABLE] attached base=0x" + Long.toHexString(b.tableBase)
                    + " keys=0x" + Long.toHexString(b.keyArray)
                    + " values=0x" + Long.toHexString(b.valueArray)
                    + " nodes=0x" + Long.toHexString(b.nodeArray)
                    + " mode=" + b.mode);
        }
        return b;
    }

    public void arm() {
        armed = true;
        lastField = 0;
        keyRedirects = 0;
        prefixRedirects = 0;
        valueRedirects = 0;
        rawKey = 0;
        rawPrefix = 0;
        rawValue = 0;
        rawEvents.clear();
    }

    public void disarm() {
        armed = false;
    }

    public String stats() {
        return "arm=" + armed + " mode=" + mode
                + " key=" + keyRedirects
                + " prefix=" + prefixRedirects
                + " value=" + valueRedirects
                + " raw=" + rawKey + "/" + rawPrefix + "/" + rawValue
                + " table=0x" + Long.toHexString(tableBase)
                + (Boolean.getBoolean("sg.ut.table.raw") && !rawEvents.isEmpty()
                    ? " events=" + String.join("; ", rawEvents) : "");
    }

    private void installHooks(long base) {
        // 1) op=0x1f9: key 指针装入 UVM 寄存器。
        hooks[0] = addHook(base + 0x17b6d8L, new LoadHook() {
            @Override public void onHit(Backend bk, long vpc) {
                int dst = byteAt(bk, vpc + 2);
                long loaded = reg(bk, 5);
                rawKey++;
                if (Boolean.getBoolean("sg.ut.table.raw") && rawEvents.size() < 40) {
                    rawEvents.add("key dst=" + dst + " loaded=0x" + Long.toHexString(loaded)
                            + " pool=" + inPool(loaded) + " vpc=0x" + Long.toHexString(vpc));
                }
                int idx = inPool(loaded) ? nextField() : -1;
                if ((mode & 1) != 0 && idx >= 0 && wanted(dst) && vpcOk(vpc)) {
                    bk.reg_write(199 + 5, keyPtrs[idx]);
                    keyRedirects++;
                }
            }
        });

        // 2) op=0x1fc: key 前 4 字节比较值装入 UVM 寄存器。
        hooks[1] = addHook(base + 0x18d6bcL, new LoadHook() {
            @Override public void onHit(Backend bk, long vpc) {
                int dst = byteAt(bk, vpc + 5);
                long src = reg(bk, 8) + reg(bk, 20);
                rawPrefix++;
                if (Boolean.getBoolean("sg.ut.table.raw") && rawEvents.size() < 40) {
                    rawEvents.add("prefix dst=" + dst + " src=0x" + Long.toHexString(src)
                            + " pool=" + inPool(src) + " vpc=0x" + Long.toHexString(vpc));
                }
                int idx = inPool(src) ? lastField : -1;
                if ((mode & 2) != 0 && idx >= 0 && wanted(dst) && vpcOk(vpc)) {
                    byte[] kb = FIELDS[idx][0].getBytes(StandardCharsets.UTF_8);
                    long prefix = 0;
                    for (int i = 0; i < Math.min(4, kb.length); i++) prefix |= ((long) (kb[i] & 0xff)) << (i * 8);
                    bk.reg_write(199 + 16, prefix);
                    prefixRedirects++;
                }
            }
        });

        // 3) op=0x1ea: value 指针装入 UVM 寄存器。
        hooks[2] = addHook(base + 0x17f684L, new LoadHook() {
            @Override public void onHit(Backend bk, long vpc) {
                int dst = byteAt(bk, vpc + 3);
                long loaded = reg(bk, 8);
                rawValue++;
                if (Boolean.getBoolean("sg.ut.table.raw") && rawEvents.size() < 40) {
                    rawEvents.add("value dst=" + dst + " loaded=0x" + Long.toHexString(loaded)
                            + " pool=" + inPool(loaded) + " vpc=0x" + Long.toHexString(vpc));
                }
                int idx = inPool(loaded) ? lastField : -1;
                if ((mode & 4) != 0 && idx >= 0 && wanted(dst) && vpcOk(vpc)) {
                    bk.reg_write(199 + 8, valuePtrs[idx]);
                    valueRedirects++;
                }
            }
        });
    }

    private interface LoadHook {
        void onHit(Backend bk, long vpc);
    }

    private UnHook addHook(long address, final LoadHook callback) {
        final UnHook[] ref = new UnHook[1];
        CodeHook hook = new CodeHook() {
            @Override public void onAttach(UnHook h) { ref[0] = h; }
            @Override public void detach() { }
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long vpc = reg(bk, 199 + 21);
                    callback.onHit(bk, vpc);
                } catch (Throwable ignored) { }
            }
        };
        backend.hook_add_new(hook, address, address, null);
        return ref[0];
    }

    private boolean wanted(int reg) {
        return reg >= 0 && reg < wantedReg.length && wantedReg[reg];
    }

    private boolean vpcOk(long vpc) {
        return wantedVpc.isEmpty() || wantedVpc.contains(vpc);
    }

    private boolean inPool(long p) {
        return p >= poolLo && p < poolHi;
    }

    private int nextField() {
        int i = lastField;
        lastField = (lastField + 1) % FIELDS.length;
        return i;
    }

    private static int byteAt(Backend bk, long addr) {
        try { return bk.mem_read(addr, 1)[0] & 0xff; } catch (Throwable t) { return -1; }
    }

    private static long reg(Backend bk, int idx) {
        try { return bk.reg_read(idx).longValue(); } catch (Throwable t) { return 0L; }
    }

    private static long align8(long v) {
        return (v + 7L) & ~7L;
    }

    private static byte[] leBytes(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) (v >>> (i * 8));
        return b;
    }

    private static int hash(String s) {
        int h = 0;
        for (int i = 0; i < s.length(); i++) h = h * 131 + s.charAt(i);
        return h & 0xffff;
    }
}

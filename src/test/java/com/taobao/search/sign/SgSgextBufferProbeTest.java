package com.taobao.search.sign;

import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * XOR 感知的只读探针：全量记录 70102 期间 native 写事件，签名后用最终 x-sgext
 * 反推 XOR key，离线匹配编码后的字段标记，定位真正构造 sgext 的 PC 与缓冲区。
 *
 * 关键事实：sgext body 从 byte31 起按 2 字节 key 交替 XOR，key=(raw[2]^0x23, raw[3]^0x31)。
 * 因此字段标记 "1e 6e" 在内存里是编码形态，直接搜明文永远零命中。
 *
 * 不发包、不发短信、不改签名输出；只记录与离线分析。
 */
class SgSgextBufferProbeTest {

    static final class Evt {
        long pc, addr, value;
        int size;
        Evt(long pc, long addr, int size, long value) {
            this.pc = pc; this.addr = addr; this.size = size; this.value = value;
        }
    }

    static final class CopyEvt {
        String sym;
        long entry, lr, dest, src;
        int len;
        byte[] data;
        CopyEvt(String sym, long entry, long lr, long dest, long src, int len, byte[] data) {
            this.sym = sym; this.entry = entry; this.lr = lr;
            this.dest = dest; this.src = src; this.len = len; this.data = data;
        }
    }

    static final class StringHit {
        long ptr, base;
        String value;
        byte[] around;
        StringHit(long ptr, long base, String value, byte[] around) {
            this.ptr = ptr; this.base = base; this.value = value; this.around = around;
        }
    }

    static final class BranchSpec {
        int lhsIdx;
        int rhsIdx;
        boolean rhsImm;
        int width;
        String cond;
        int offByte;
        boolean off32;
        BranchSpec(int lhsIdx, int rhsIdx, boolean rhsImm, int width, String cond,
                   int offByte, boolean off32) {
            this.lhsIdx = lhsIdx;
            this.rhsIdx = rhsIdx;
            this.rhsImm = rhsImm;
            this.width = width;
            this.cond = cond;
            this.offByte = offByte;
            this.off32 = off32;
        }
    }

    /**
     * 一次 UVM load handler 读取源池/字符串时的完整快照。
     * nativePc 是 load handler 内的读指令，vmPc 是 x21 指向的当前 UVM 指令，
     * ins 是该 UVM 指令原始字节，regs/fregs 是 UVM 整数与浮点寄存器文件。
     */
    static final class UvmReadEvt {
        int seq;
        long nativePc, rel, vmPc;
        long addr;
        int size;
        byte[] value;
        byte[] ins;
        long[] regs;
        long[] fregs;
        UvmReadEvt(int seq, long nativePc, long rel, long vmPc, long addr, int size,
                   byte[] value, byte[] ins, long[] regs, long[] fregs) {
            this.seq = seq;
            this.nativePc = nativePc;
            this.rel = rel;
            this.vmPc = vmPc;
            this.addr = addr;
            this.size = size;
            this.value = value;
            this.ins = ins;
            this.regs = regs;
            this.fregs = fregs;
        }
    }

    /**
     * 只读 memcpy/memmove 探针：在 70102 期间记录疑似 sgext 长度或 magic 头的拷贝，
     * 签名后用最终 sgext 反推 XOR key，再回看哪一次拷贝真正搬运了编码缓冲。
     */
    @Test
    void probeMemcpy() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) {
            System.out.println("[SG_CP] SKIP no native-form.json");
            return;
        }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext(nf.getString("utdid"), nf.getString("deviceId"),
                nf.getString("sid"), nf.getString("uid"), "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", nf.getString("lat"), nf.getString("lng"))
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela")
                .withRequestId("7gvVNT78")
                .withPageId(nf.getString("x-page-url"))
                .withPageName(nf.getString("x-page-name"))
                .withMiniWua(nf.getString("x-mini-wua"));
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                nf.getString("appKey"), nf.getString("x-app-ver"), false);
        try {
            engine.configure(ctx);
            java.lang.reflect.Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu = (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(12_000_000L);

            // 在 ensureInitialized 之前挂上源池写钩子，追查 descriptor 是何时、由谁写入的。
            final java.util.List<String> poolWrites = new ArrayList<String>(50000);
            WriteHook poolWh = new WriteHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, long value,
                                          Object userData) {
                    if (poolWrites.size() >= 50000) return;
                    long pc = 0L, lr = 0L, vm = 0L;
                    try { pc = backend.reg_read(260).longValue(); } catch (Throwable ignored) { }
                    try { lr = backend.reg_read(30).longValue(); } catch (Throwable ignored) { }
                    try { vm = backend.reg_read(21).longValue(); } catch (Throwable ignored) { }
                    poolWrites.add(String.format(
                            "seq=%d pc=0x%x lr=0x%x vm=0x%x addr=0x%x size=%d val=0x%x",
                            poolWrites.size() + 1, pc, lr, vm, address, size, value));
                }
            };
            emu.getBackend().hook_add_new(poolWh, 0x40862d00L, 0x40863300L, null);

            engine.ensureInitialized();
            Module sgModule = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
            if (sgModule == null) {
                for (Module m : emu.getMemory().getLoadedModules()) {
                    if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) {
                        sgModule = m;
                    }
                }
            }
            final long base = sgModule == null ? 0L : sgModule.base;

            java.util.Map<Long, String> hookTags = new LinkedHashMap<Long, String>();
            String[] names = {"memcpy", "memmove", "__memcpy_chk", "__memmove_chk", "bcopy"};
            for (Module m : emu.getMemory().getLoadedModules()) {
                if (m.name == null || (!m.name.contains("libc") && !m.name.contains("c++"))) continue;
                for (String name : names) {
                    Symbol sym = m.findSymbolByName(name, false);
                    if (sym != null) {
                        hookTags.put(Long.valueOf(sym.getAddress()), m.name + "!" + name);
                    }
                }
            }
            System.out.println("[SG_CP] copyHooks=" + hookTags.size() + " " + hookTags.values());

            final java.util.List<CopyEvt> copies = new ArrayList<CopyEvt>(4096);
            CodeHook ch = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    if (copies.size() >= 20000) return;
                    long dest = reg(backend, 0);
                    long src = reg(backend, 1);
                    long lenLong = reg(backend, 2) & 0xffffffffL;
                    if (lenLong < 16 || lenLong > 8192) return;
                    int len = (int) lenLong;
                    byte[] data;
                    try {
                        data = backend.mem_read(src, Math.min(len, 4096));
                    } catch (Throwable t) {
                        return;
                    }
                    if (!interesting(data, len)) return;
                    copies.add(new CopyEvt(hookTags.get(address), address, reg(backend, 30),
                            dest, src, len, data));
                }
            };
            for (Long addr : hookTags.keySet()) {
                emu.getBackend().hook_add_new(ch, addr.longValue(), addr.longValue(),
                        hookTags.get(addr));
            }

            // 直接 hook JNIEnv 函数表：SetByteArrayRegion 的 x4 就是 native 明文缓冲
            final java.util.List<CopyEvt> jniCopies = new ArrayList<CopyEvt>(4096);
            final java.util.List<StringHit> jniStrings = new ArrayList<StringHit>(64);
            java.util.Map<Long, String> jniTags = new LinkedHashMap<Long, String>();
            try {
                com.sun.jna.Pointer env = emu.getDalvikVM().getJNIEnv();
                long envAddr = pointerAddress(env);
                System.out.println("[SG_CP] JNIEnv=" + env + " addr=0x" + Long.toHexString(envAddr));
                long table = readLong(emu.getBackend(), envAddr);
                System.out.println("[SG_CP] JNIEnv table=0x" + Long.toHexString(table));
                long[] offsets = {1336L, 1408L, 1664L};
                String[] jniNames = {"JNIEnv!NewStringUTF", "JNIEnv!NewByteArray",
                        "JNIEnv!SetByteArrayRegion"};
                for (int i = 0; i < offsets.length; i++) {
                    long fn = readLong(emu.getBackend(), table + offsets[i]);
                    System.out.printf("[SG_CP] table+0x%x = 0x%x%n", offsets[i], fn);
                    jniTags.put(Long.valueOf(fn), jniNames[i]);
                }
                System.out.println("[SG_CP] jniHooks=" + jniTags);
            } catch (Throwable t) {
                System.out.println("[SG_CP] jni hook setup failed: " + t);
            }
            CodeHook jniCh = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    String sym = jniTags.get(address);
                    if (sym == null) return;
                    if (sym.endsWith("SetByteArrayRegion")) {
                        long array = reg(backend, 1);
                        long lenLong = reg(backend, 3) & 0xffffffffL;
                        long buf = reg(backend, 4);
                        if (lenLong < 16 || lenLong > 8192) return;
                        byte[] data;
                        try {
                            data = backend.mem_read(buf, Math.min((int) lenLong, 4096));
                        } catch (Throwable t) {
                            return;
                        }
                        if (!interesting(data, (int) lenLong)) return;
                        if (jniCopies.size() < 20000) {
                            jniCopies.add(new CopyEvt(sym, address, reg(backend, 30),
                                    array, buf, (int) lenLong, data));
                        }
                    } else if (sym.endsWith("NewByteArray")) {
                        long arrayLen = reg(backend, 1) & 0xffffffffL;
                        if (arrayLen == 299 || arrayLen == 297 || arrayLen == 300) {
                            System.out.println("[SG_CP] JNI NewByteArray len=" + arrayLen
                                    + " lr=0x" + Long.toHexString(reg(backend, 30)));
                        }
                    } else if (sym.endsWith("NewStringUTF")) {
                        long cstr = reg(backend, 1);
                        byte[] mem;
                        try {
                            mem = backend.mem_read(cstr, 1024);
                        } catch (Throwable t) {
                            return;
                        }
                        int n = 0;
                        while (n < mem.length && mem[n] != 0) n++;
                        if (n < 100 || n > 1024) return;
                        String value = new String(mem, 0, n, StandardCharsets.ISO_8859_1);
                        if (!looksBase64(value)) return;
                        long[] aroundInfo = new long[1];
                        byte[] around = readAround(backend, cstr, 4096, 4096, aroundInfo);
                        if (jniStrings.size() < 64) {
                            jniStrings.add(new StringHit(cstr, aroundInfo[0], value, around));
                            System.out.println("[SG_CP] JNI NewStringUTF len=" + n
                                    + " ptr=0x" + Long.toHexString(cstr)
                                    + " head=" + value.substring(0, Math.min(32, n)));
                        }
                        if (n >= 390 && n <= 404) {
                            try {
                                String b64 = value;
                                while (b64.length() % 4 != 0) b64 += "=";
                                byte[] decoded = Base64.getDecoder().decode(b64);
                                long hit = scanAllFor(backend, decoded);
                                System.out.printf("[SG_CP] RAW_AT_HOOK strPtr=0x%x rawLen=%d hit=0x%x%n",
                                        cstr, decoded.length, hit);
                            } catch (Throwable t) {
                                System.out.println("[SG_CP] RAW_AT_HOOK failed: " + t);
                            }
                        }
                    }
                }
            };
            for (Long addr : jniTags.keySet()) {
                emu.getBackend().hook_add_new(jniCh, addr.longValue(), addr.longValue(),
                        jniTags.get(addr));
            }

            // 捕获 base64 字符串写入页，反查生成它的 native PC
            final java.util.List<Evt> b64Writes = new ArrayList<Evt>(20000);
            WriteHook wh = new WriteHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, long value,
                                          Object userData) {
                    if (b64Writes.size() < 20000) {
                        long pc;
                        try { pc = backend.reg_read(260).longValue(); } catch (Throwable t) { pc = 0L; }
                        b64Writes.add(new Evt(pc, address, size, value));
                    }
                }
            };
            emu.getBackend().hook_add_new(wh, 0x40c78000L, 0x40c79000L, null);

            // 在写 base64 的两个 PC 上抓寄存器快照，反查 UVM 源寄存器/VM PC
            final java.util.List<String> uvmSnaps = new ArrayList<String>(256);
            final long storeB = base + 0x186208L;
            final long otherWriter = base + 0x18e05cL;
            CodeHook uvmCh = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    if (uvmSnaps.size() >= 256) return;
                    long[] r = new long[31];
                    for (int i = 0; i < 31; i++) r[i] = reg(backend, i);
                    boolean relevant = false;
                    for (int i = 0; i < 31; i++) {
                        if (r[i] >= 0x40c78000L && r[i] <= 0x40c79000L) { relevant = true; break; }
                    }
                    if (address == storeB) {
                        long dest = r[8] + r[14];
                        if (dest >= 0x40c78000L && dest <= 0x40c79000L) relevant = true;
                    }
                    if (!relevant) return;
                    StringBuilder sb = new StringBuilder();
                    sb.append(String.format("UVM_SNAP pc=0x%x rel=0x%x", address, address - base));
                    for (int i = 0; i < 31; i++) sb.append(String.format(" x%d=0x%x", i, r[i]));
                    if (r[21] > 0x10000L && r[21] < 0x100000000L) {
                        try {
                            sb.append(" vmCode=").append(hex(backend.mem_read(r[21], 64)));
                        } catch (Throwable ignored) { }
                    }
                    if (r[25] > 0x10000L && r[25] < 0x100000000L) {
                        try {
                            byte[] rf = backend.mem_read(r[25], 32 * 8);
                            StringBuilder rs = new StringBuilder();
                            for (int i = 0; i < 32; i++) {
                                long v = 0;
                                for (int j = 0; j < 8; j++) v |= (rf[i * 8 + j] & 0xffL) << (j * 8);
                                if (v != 0) rs.append(String.format(" r%d=0x%x", i, v));
                            }
                            sb.append(" uvmRegs=").append(rs);
                        } catch (Throwable ignored) { }
                    }
                    uvmSnaps.add(sb.toString());
                    if (uvmSnaps.size() == 1) {
                        try {
                            Files.write(Paths.get("target/sgext-uvm-source-pool.bin"),
                                    backend.mem_read(0x40862d00L, 0x600));
                        } catch (Throwable ignored) { }
                        for (long a = 0x40862d00L; a < 0x40863200L; a += 8L) {
                            try {
                                long p = readLong(backend, a);
                                if (p < 0x40000000L || p >= 0x43000000L) continue;
                                byte[] s = backend.mem_read(p, 128);
                                StringBuilder print = new StringBuilder();
                                int printable = 0;
                                for (byte bb : s) {
                                    int v = bb & 0xff;
                                    if (v >= 32 && v < 127) printable++;
                                    print.append(v >= 32 && v < 127 ? (char) v : '.');
                                }
                                System.out.printf("[SG_CP] POOLPTR slot=0x%x ptr=0x%x text=%s%n",
                                        a, p, print.toString());
                                if (printable >= 16) {
                                    Files.write(Paths.get("target/sgext-pool-"
                                            + Long.toHexString(a) + "-"
                                            + Long.toHexString(p) + ".bin"),
                                            backend.mem_read(p, Math.min(512,
                                                    (int) Math.max(0, 0x42100000L - p))));
                                }
                            } catch (Throwable ignored) { }
                        }
                    }
                }
            };
            emu.getBackend().hook_add_new(uvmCh, storeB, storeB, "storeB");
            emu.getBackend().hook_add_new(uvmCh, otherWriter, otherWriter, "otherWriter");

            // hook UVM 整数 load handler，抓读取源池/字符串/输出缓冲的指令
            final java.util.List<String> loadHits = new ArrayList<String>(512);
            final java.util.List<String> loadDebug = new ArrayList<String>(32);
            java.util.Map<Long, String> loadTags = new LinkedHashMap<Long, String>();
            loadTags.put(base + 0x1eaL, "LOAD64_IMM");
            loadTags.put(base + 0x1faL, "LOAD32_IMM");
            loadTags.put(base + 0x1f9L, "LOAD64_REG");
            loadTags.put(base + 0x1fcL, "LOAD32_REG");
            CodeHook loadCh = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    if (loadHits.size() >= 512) return;
                    String tag = loadTags.get(address);
                    if (tag == null) return;
                    long vmPc = reg(backend, 21);
                    byte[] ins;
                    try {
                        ins = backend.mem_read(vmPc, 24);
                    } catch (Throwable t) {
                        return;
                    }
                    long src;
                    int dstIdx;
                    if ("LOAD64_IMM".equals(tag)) {
                        dstIdx = ins[3] & 0xff;
                        src = uvmReg(backend, ins[7] & 0xff) + readLong(ins, 8);
                    } else if ("LOAD32_IMM".equals(tag)) {
                        dstIdx = ins[5] & 0xff;
                        src = uvmReg(backend, ins[4] & 0xff) + (int) readLong(ins, 8);
                    } else if ("LOAD64_REG".equals(tag)) {
                        dstIdx = ins[2] & 0xff;
                        src = uvmReg(backend, ins[3] & 0xff) + uvmReg(backend, ins[7] & 0xff);
                    } else {
                        dstIdx = ins[5] & 0xff;
                        src = uvmReg(backend, ins[7] & 0xff) + uvmReg(backend, ins[2] & 0xff);
                    }
                    if (loadDebug.size() < 32) {
                        loadDebug.add(String.format("LOADDBG %s pc=0x%x src=0x%x dst=r%d ins=%s",
                                tag, vmPc, src, dstIdx, hex(java.util.Arrays.copyOf(ins, 16))));
                    }
                    if (!interestingSource(src)) return;
                    loadHits.add(String.format("LOAD %s pc=0x%x src=0x%x dst=r%d ins=%s",
                            tag, vmPc, src, dstIdx, hex(java.util.Arrays.copyOf(ins, 16))));
                }
            };
            for (Long addr : loadTags.keySet()) {
                emu.getBackend().hook_add_new(loadCh, addr.longValue(), addr.longValue(),
                        loadTags.get(addr));
            }

            // 读事件与分支事件共用序号，便于在一条时间轴上对齐
            final int[] traceSeq = {0};
            final java.util.List<String> combinedTrace = new ArrayList<String>(1000000);
            java.util.Map<Long, String> branchTags = new LinkedHashMap<Long, String>();
            java.util.Map<Long, BranchSpec> branchSpecs = branchSpecs();
            for (java.util.Map.Entry<Long, BranchSpec> bs : branchSpecs.entrySet()) {
                branchTags.put(base + bs.getKey().longValue(), "br_rel_" + Long.toHexString(bs.getKey()));
            }
            CodeHook branchCh = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    String tag = branchTags.get(address);
                    if (tag == null) return;
                    int seq = ++traceSeq[0];
                    long rel = address - base;
                    String line = formatBranch(seq, tag, branchSpecs.get(rel), backend);
                    if (line == null) line = "BRMISS seq=" + seq + " tag=" + tag
                            + " pc=0x" + Long.toHexString(reg(backend, 21))
                            + " regs=0x" + Long.toHexString(reg(backend, 25));
                    if (combinedTrace.size() < 1000000) combinedTrace.add(line);
                }
            };
            for (Long addr : branchTags.keySet()) {
                emu.getBackend().hook_add_new(branchCh, addr.longValue(), addr.longValue(),
                        branchTags.get(addr));
            }

            // UVM STOREB：把字段字节落盘事件也放进同一时间轴，便于回溯其前置分支
            CodeHook storeCh = new CodeHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    int seq = ++traceSeq[0];
                    long vmPc = reg(backend, 21);
                    String line;
                    try {
                        byte[] ins = backend.mem_read(vmPc, 16);
                        int valIdx = ins[2] & 0xff;
                        int baseIdx = ins[5] & 0xff;
                        long dst = uvmReg(backend, baseIdx) + readLong(ins, 8);
                        long val = uvmReg(backend, valIdx) & 0xffL;
                        line = String.format("STORE seq=%d vm=0x%x dst=0x%x val=0x%x ins=%s",
                                seq, vmPc, dst, val, hex(ins));
                    } catch (Throwable t) {
                        line = "STOREMISS seq=" + seq + " vm=0x" + Long.toHexString(vmPc);
                    }
                    if (combinedTrace.size() < 1000000) combinedTrace.add(line);
                }
            };
            emu.getBackend().hook_add_new(storeCh, base + 0x186208L, base + 0x186208L, "storeB");

            // 直接 hook 源池/字符串/输出缓冲的读事件，避免只盯有限 opcode
            final java.util.List<Evt> readHits = new ArrayList<Evt>(20000);
            final java.util.List<UvmReadEvt> uvmReads = new ArrayList<UvmReadEvt>(512);
            ReadHook rh = new ReadHook() {
                private UnHook unhook;
                @Override public void onAttach(UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, Object userData) {
                    if (readHits.size() >= 20000) return;
                    long pc;
                    try { pc = backend.reg_read(260).longValue(); } catch (Throwable t) { pc = 0L; }
                    readHits.add(new Evt(pc, address, size, 0L));

                    long rel = pc - base;
                    if (rel != 0x17b6c0L && rel != 0x17f670L && rel != 0x17eac8L
                            && rel != 0x18d6a0L) return;
                    if (uvmReads.size() >= 512) return;
                    long vmPc = reg(backend, 21);
                    byte[] val = null;
                    byte[] ins = null;
                    long[] regs = new long[32];
                    long[] fregs = new long[32];
                    try { val = backend.mem_read(address, Math.min(size, 16)); } catch (Throwable ignored) { }
                    try { ins = backend.mem_read(vmPc, 32); } catch (Throwable ignored) { }
                    long regBase = reg(backend, 25);
                    long floatBase = reg(backend, 24);
                    if (regBase > 0x10000L && regBase < 0x100000000L) {
                        try {
                            byte[] rf = backend.mem_read(regBase, 32 * 8);
                            for (int i = 0; i < 32; i++) {
                                long v = 0;
                                for (int j = 0; j < 8; j++) v |= (rf[i * 8 + j] & 0xffL) << (j * 8);
                                regs[i] = v;
                            }
                        } catch (Throwable ignored) { }
                    }
                    if (floatBase > 0x10000L && floatBase < 0x100000000L) {
                        try {
                            byte[] ff = backend.mem_read(floatBase, 32 * 4);
                            for (int i = 0; i < 32; i++) {
                                long v = 0;
                                for (int j = 0; j < 4; j++) v |= (ff[i * 4 + j] & 0xffL) << (j * 8);
                                fregs[i] = v;
                            }
                        } catch (Throwable ignored) { }
                    }
                    int seq = ++traceSeq[0];
                    UvmReadEvt evt = new UvmReadEvt(seq, pc, rel, vmPc,
                            address, size, val, ins, regs, fregs);
                    uvmReads.add(evt);
                    if (combinedTrace.size() < 1000000) {
                        combinedTrace.add(String.format(
                                "READ seq=%d rel=0x%x vm=0x%x addr=0x%x size=%d val=%s ins=%s regs=%s",
                                seq, rel, vmPc, address, size,
                                val == null ? "-" : hex(val),
                                ins == null ? "-" : hex(java.util.Arrays.copyOf(ins, 16)),
                                fmtUvmRegs(regs)));
                    }
                }
            };
            long[][] readRanges = {
                    {0x40862c00L, 0x40863300L},
                    {0x4165c400L, 0x4165c800L},
                    {0x4165f700L, 0x4165fa00L},
                    {0x4084b600L, 0x4084b800L},
                    {0x4167d800L, 0x4167e400L}
            };
            for (long[] range : readRanges) {
                emu.getBackend().hook_add_new(rh, range[0], range[1], null);
            }

            Map<String, String> got;
            try {
                got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                        nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            } finally {
                ch.detach();
                jniCh.detach();
                wh.detach();
                uvmCh.detach();
                loadCh.detach();
                branchCh.detach();
                storeCh.detach();
                rh.detach();
            }
            System.out.println("[SG_CP] copies=" + copies.size()
                    + " sgextB64Len=" + len(got.get("x-sgext")));
            if (got.get("x-sgext") == null) return;

            byte[] raw = Base64.getDecoder().decode(got.get("x-sgext"));
            Files.write(Paths.get("target/sgext-memcpy-final.bin"), raw);
            for (CopyEvt e : copies) {
                System.out.printf("[SG_CP] ALL %s entry=0x%x lr=0x%x dest=0x%x src=0x%x len=%d head=%s%n",
                        e.sym, e.entry, e.lr, e.dest, e.src, e.len,
                        hex(java.util.Arrays.copyOf(e.data, Math.min(16, e.data.length))));
            }
            int k0 = (raw[2] ^ 0x23) & 0xff;
            int k1 = (raw[3] ^ 0x31) & 0xff;
            System.out.printf("[SG_CP] sgextLen=%d count=%02x key=%02x,%02x%n",
                    raw.length, raw[1] & 0xff, k0, k1);
            int hits = 0;
            for (CopyEvt e : copies) {
                boolean marker = containsMarker(e.data, k0, k1);
                boolean header = containsHeader(e.data);
                boolean exactLen = e.len == raw.length;
                if (!(marker || header || exactLen)) continue;
                hits++;
                if (hits <= 80) {
                    System.out.printf("[SG_CP] HIT %s entry=0x%x lr=0x%x dest=0x%x src=0x%x len=%d "
                                    + "header=%s marker=%s data=%s%n",
                            e.sym, e.entry, e.lr, e.dest, e.src, e.len, header, marker,
                            hex(java.util.Arrays.copyOf(e.data, Math.min(64, e.data.length))));
                }
                if (hits <= 20) {
                    Files.write(Paths.get("target/sgext-memcpy-src-" + hits + ".bin"), e.data);
                }
            }
            System.out.println("[SG_CP] analyzedHits=" + hits);
            System.out.println("[SG_CP] poolWrites=" + poolWrites.size());
            java.util.Map<Long, Integer> poolPcCounts = new java.util.HashMap<Long, Integer>();
            java.util.Map<Long, Integer> poolAddrCounts = new java.util.HashMap<Long, Integer>();
            for (String pw : poolWrites) {
                String[] parts = pw.split(" ");
                long p = 0L, a = 0L;
                for (String part : parts) {
                    if (part.startsWith("pc=")) {
                        String v = part.substring(3);
                        if (v.startsWith("0x")) v = v.substring(2);
                        p = Long.parseLong(v, 16);
                    } else if (part.startsWith("addr=")) {
                        String v = part.substring(5);
                        if (v.startsWith("0x")) v = v.substring(2);
                        a = Long.parseLong(v, 16);
                    }
                }
                Integer pcN = poolPcCounts.get(p);
                poolPcCounts.put(p, pcN == null ? 1 : pcN.intValue() + 1);
                Integer addrN = poolAddrCounts.get(a);
                poolAddrCounts.put(a, addrN == null ? 1 : addrN.intValue() + 1);
            }
            java.util.List<java.util.Map.Entry<Long, Integer>> poolPcTop =
                    new ArrayList<java.util.Map.Entry<Long, Integer>>(poolPcCounts.entrySet());
            poolPcTop.sort((x, y) -> y.getValue().compareTo(x.getValue()));
            for (int i = 0; i < Math.min(20, poolPcTop.size()); i++) {
                java.util.Map.Entry<Long, Integer> e = poolPcTop.get(i);
                System.out.printf("[SG_CP] POOLPC pc=0x%x rel=0x%x n=%d%n",
                        e.getKey().longValue(), e.getKey().longValue() - base, e.getValue().intValue());
            }
            try {
                Files.write(Paths.get("target/sgext-uvm-pool-write-trace.txt"),
                        poolWrites, StandardCharsets.UTF_8);
            } catch (Throwable t) {
                System.out.println("[SG_CP] write pool trace failed: " + t);
            }
            System.out.println("[SG_CP] jniCopies=" + jniCopies.size());
            int jniHits = 0;
            for (CopyEvt e : jniCopies) {
                boolean header = containsHeader(e.data);
                boolean marker = containsMarker(e.data, k0, k1);
                boolean exactLen = e.len == raw.length;
                if (!(header || marker || exactLen)) continue;
                jniHits++;
                if (jniHits <= 40) {
                    System.out.printf("[SG_CP] JNI_HIT %s array=0x%x buf=0x%x len=%d "
                                    + "header=%s marker=%s head=%s%n",
                            e.sym, e.dest, e.src, e.len, header, marker,
                            hex(java.util.Arrays.copyOf(e.data, Math.min(64, e.data.length))));
                }
                if (jniHits <= 10) {
                    Files.write(Paths.get("target/sgext-jni-src-" + jniHits + ".bin"), e.data);
                }
            }
            System.out.println("[SG_CP] jniAnalyzedHits=" + jniHits);
            System.out.println("[SG_CP] jniStrings=" + jniStrings.size());
            int stringHits = 0;
            for (StringHit hit : jniStrings) {
                byte[] needle = java.util.Arrays.copyOf(raw, Math.min(32, raw.length));
                int at = indexOf(hit.around, needle);
                if (at < 0) at = indexOf(hit.around, raw);
                if (at < 0) continue;
                stringHits++;
                long addr = hit.base + at;
                System.out.printf("[SG_CP] STRING_HIT ptr=0x%x rawAt=0x%x len=%d strLen=%d head=%s%n",
                        hit.ptr, addr, raw.length, hit.value.length(),
                        hex(java.util.Arrays.copyOf(hit.around, Math.min(16, at + 16))));
                if (stringHits <= 10) {
                    Files.write(Paths.get("target/sgext-jni-around-" + stringHits + ".bin"),
                            java.util.Arrays.copyOfRange(hit.around, Math.max(0, at - 64),
                                    Math.min(hit.around.length, at + raw.length + 64)));
                }
            }
            System.out.println("[SG_CP] stringAnalyzedHits=" + stringHits);
            System.out.println("[SG_CP] b64Writes=" + b64Writes.size());
            int shown = 0;
            for (Evt e : b64Writes) {
                if (e.addr < 0x40c78400L || e.addr > 0x40c78800L) continue;
                shown++;
                if (shown <= 120) {
                    System.out.printf("[SG_CP] B64W pc=0x%x rel=0x%x addr=0x%x size=%d val=%s%n",
                            e.pc, e.pc - base, e.addr, e.size, hex(bytes(e.value, e.size)));
                }
            }
            System.out.println("[SG_CP] b64WritesShown=" + shown);
            System.out.println("[SG_CP] loadHits=" + loadHits.size());
            for (int i = 0; i < Math.min(32, loadDebug.size()); i++) {
                System.out.println("[SG_CP] " + loadDebug.get(i));
            }
            for (int i = 0; i < Math.min(80, loadHits.size()); i++) {
                System.out.println("[SG_CP] " + loadHits.get(i));
            }
            System.out.println("[SG_CP] readHits=" + readHits.size());
            java.util.Map<Long, Integer> readPcs = new LinkedHashMap<Long, Integer>();
            for (Evt e : readHits) {
                Long rel = Long.valueOf(e.pc - base);
                Integer c = readPcs.get(rel);
                readPcs.put(rel, c == null ? 1 : c + 1);
            }
            java.util.List<java.util.Map.Entry<Long, Integer>> readPcList =
                    new ArrayList<java.util.Map.Entry<Long, Integer>>(readPcs.entrySet());
            readPcList.sort((a, b) -> b.getValue().intValue() - a.getValue().intValue());
            for (int i = 0; i < Math.min(30, readPcList.size()); i++) {
                java.util.Map.Entry<Long, Integer> e = readPcList.get(i);
                System.out.printf("[SG_CP] READPC rel=0x%x count=%d%n",
                        e.getKey().longValue(), e.getValue().intValue());
            }
            int targetReadShown = 0;
            for (Evt e : readHits) {
                long rel = e.pc - base;
                if (rel != 0x17b6c0L && rel != 0x17f670L && rel != 0x17eac8L
                        && rel != 0x18d6a0L) continue;
                targetReadShown++;
                if (targetReadShown <= 200) {
                    System.out.printf("[SG_CP] LOADREAD pc=0x%x rel=0x%x addr=0x%x size=%d%n",
                            e.pc, rel, e.addr, e.size);
                }
            }
            System.out.println("[SG_CP] loadReadTotal=" + targetReadShown);

            System.out.println("[SG_CP] uvmReadDetails=" + uvmReads.size());
            StringBuilder uvmTrace = new StringBuilder();
            for (UvmReadEvt e : uvmReads) {
                String line = String.format(
                        "seq=%d rel=0x%x vm=0x%x addr=0x%x size=%d val=%s ins=%s regs=%s fregs=%s",
                        e.seq, e.rel, e.vmPc, e.addr, e.size,
                        e.value == null ? "-" : hex(e.value),
                        e.ins == null ? "-" : hex(e.ins),
                        fmtUvmRegs(e.regs), fmtUvmRegs(e.fregs));
                uvmTrace.append("UVMREAD ").append(line).append('\n');
                if (e.seq <= 120) {
                    System.out.println("[SG_CP] UVMREAD " + line);
                }
            }
            try {
                Files.write(Paths.get("target/sgext-uvm-pool-read-trace.txt"),
                        uvmTrace.toString().getBytes(StandardCharsets.UTF_8));
            } catch (Throwable t) {
                System.out.println("[SG_CP] write uvm trace failed: " + t);
            }

            System.out.println("[SG_CP] combinedTrace=" + combinedTrace.size());
            try {
                Files.write(Paths.get("target/sgext-uvm-pool-branch-combined.txt"),
                        combinedTrace, StandardCharsets.UTF_8);
            } catch (Throwable t) {
                System.out.println("[SG_CP] write combined trace failed: " + t);
            }
            int ctxShown = 0;
            for (UvmReadEvt e : uvmReads) {
                if (ctxShown >= 80) break;
                int idx = e.seq - 1;
                if (idx < 0 || idx >= combinedTrace.size()) continue;
                System.out.printf("[SG_CP] CTX readSeq=%d addr=0x%x val=%s%n",
                        e.seq, e.addr, e.value == null ? "-" : hex(e.value));
                int end = Math.min(combinedTrace.size(), idx + 10);
                for (int j = idx + 1; j < end; j++) {
                    System.out.println("[SG_CP]   " + combinedTrace.get(j));
                }
                ctxShown++;
            }
            System.out.println("[SG_CP] uvmSnaps=" + uvmSnaps.size());
            for (int i = 0; i < Math.min(20, uvmSnaps.size()); i++) {
                System.out.println("[SG_CP] " + uvmSnaps.get(i));
            }
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    @Test
    void probeSgextBuffer() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) {
            System.out.println("[SG_BUF] SKIP no native-form.json");
            return;
        }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext(nf.getString("utdid"), nf.getString("deviceId"),
                nf.getString("sid"), nf.getString("uid"), "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", nf.getString("lat"), nf.getString("lng"))
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela")
                .withRequestId("7gvVNT78")
                .withPageId(nf.getString("x-page-url"))
                .withPageName(nf.getString("x-page-name"))
                .withMiniWua(nf.getString("x-mini-wua"));
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                nf.getString("appKey"), nf.getString("x-app-ver"), false);
        try {
            engine.configure(ctx);
            Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu = (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(12_000_000L);
            engine.ensureInitialized();
            com.github.unidbg.Module module = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
            if (module == null) {
                for (com.github.unidbg.Module m : emu.getMemory().getLoadedModules()) {
                    if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) module = m;
                }
            }
            if (module == null) {
                System.out.println("[SG_BUF] SKIP module not found");
                return;
            }
            final long base = module.base;
            final List<Evt> events = new ArrayList<Evt>(200000);
            final class Hook implements WriteHook {
                com.github.unidbg.arm.backend.UnHook unhook;
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, long value, Object userData) {
                    if (events.size() >= 180000) return;
                    long pc = backend.reg_read(260).longValue(); // UC_ARM64_REG_PC
                    events.add(new Evt(pc, address, size, value));
                }
            }
            Hook hook = new Hook();
            emu.getBackend().hook_add_new(hook, 0L, 0x100000000L, null);
            Map<String, String> got;
            try {
                got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                        nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            } finally {
                hook.detach();
            }
            System.out.println("[SG_BUF] totalWrites=" + events.size()
                    + " sgextB64Len=" + len(got.get("x-sgext")));

            // 用最终 sgext 反推 XOR key
            byte[] raw = Base64.getDecoder().decode(got.get("x-sgext"));
            int k0 = (raw[2] ^ 0x23) & 0xff;
            int k1 = (raw[3] ^ 0x31) & 0xff;
            System.out.printf("[SG_BUF] sgextLen=%d count=%02x key=%02x,%02x%n",
                    raw.length, raw[1] & 0xff, k0, k1);

            // 阶段1：定位 magic 头写入 (0x24 + fieldCount) 的 buffer 地址
            List<Long> headerAddrs = new ArrayList<Long>();
            int fc = raw[1] & 0xff;
            for (Evt e : events) {
                byte[] b = bytes(e.value, e.size);
                for (int i = 0; i + 1 < b.length; i++) {
                    if ((b[i] & 0xff) == 0x24 && (b[i + 1] & 0xff) == fc) {
                        long addr = e.addr + i;
                        if (!headerAddrs.contains(addr)) headerAddrs.add(addr);
                        System.out.printf("[SG_BUF] HEADER pc=0x%x rel=0x%x addr=0x%x val=%s%n",
                                e.pc, e.pc - base, addr, hex(b));
                    }
                }
            }
            System.out.println("[SG_BUF] headerCandidates=" + headerAddrs.size());

            // 阶段2：按地址聚类——找出连续密集写入的缓冲区 (相邻写入地址差 <=8)
            // 这类簇最可能是 sgext 输出 buffer。按 4KB 页聚合统计。
            Map<Long, Integer> pageCount = new HashMap<Long, Integer>();
            for (Evt e : events) {
                Long p = Long.valueOf(e.addr >>> 12);
                Integer c = pageCount.get(p);
                pageCount.put(p, c == null ? 1 : c + 1);
            }
            List<Map.Entry<Long, Integer>> pages = new ArrayList<Map.Entry<Long, Integer>>(pageCount.entrySet());
            pages.sort((a, b) -> b.getValue().intValue() - a.getValue().intValue());
            System.out.println("[SG_BUF] TOP pages (writes):");
            for (int i = 0; i < Math.min(12, pages.size()); i++) {
                Map.Entry<Long, Integer> p = pages.get(i);
                System.out.printf("   page=0x%x count=%d%n", p.getKey().longValue() << 12, p.getValue().intValue());
            }

            // 阶段3：用 XOR key 离线匹配编码后的字段标记 (1e^k0,6e^k1) / (1e^k1,6e^k0)
            int enc_a = 0x1e ^ k0, enc_b = 0x6e ^ k1;
            int enc_a2 = 0x1e ^ k1, enc_b2 = 0x6e ^ k0;
            System.out.printf("[SG_BUF] encoded markers: phase0=%02x %02x  phase1=%02x %02x%n",
                    enc_a, enc_b, enc_a2, enc_b2);
            int markerHits = 0;
            Map<Long, Integer> markerPc = new LinkedHashMap<Long, Integer>();
            for (Evt e : events) {
                byte[] b = bytes(e.value, e.size);
                boolean hit = false;
                for (int i = 0; i + 1 < b.length; i++) {
                    int x = b[i] & 0xff, y = b[i + 1] & 0xff;
                    if ((x == enc_a && y == enc_b) || (x == enc_a2 && y == enc_b2)) hit = true;
                }
                if (hit) {
                    markerHits++;
                    Long rel = Long.valueOf(e.pc - base);
                    Integer c = markerPc.get(rel);
                    markerPc.put(rel, c == null ? 1 : c + 1);
                    if (markerHits <= 40) {
                        System.out.printf("[SG_BUF] MARKER pc=0x%x rel=0x%x addr=0x%x size=%d val=%s%n",
                                e.pc, rel, e.addr, e.size, hex(b));
                    }
                }
            }
            System.out.println("[SG_BUF] markerHits=" + markerHits + " distinctRelPc=" + markerPc.size());
            System.out.print("[SG_BUF] markerPc histogram: ");
            for (Map.Entry<Long, Integer> e : markerPc.entrySet()) {
                System.out.printf("0x%x:%d ", e.getKey(), e.getValue());
            }
            System.out.println();
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static long reg(Backend backend, int arm64Index) {
        try { return backend.reg_read(199 + arm64Index).longValue(); } catch (Throwable t) { return 0L; }
    }

    private static long pointerAddress(com.sun.jna.Pointer p) {
        for (Class<?> c = p.getClass(); c != null; c = c.getSuperclass()) {
            try {
                java.lang.reflect.Field f = c.getDeclaredField("peer");
                f.setAccessible(true);
                long v = f.getLong(p);
                if (v != 0) return v;
            } catch (NoSuchFieldException ignored) {
                // try superclass
            } catch (Throwable ignored) {
                // fall through to toString parser
            }
        }
        String s = String.valueOf(p);
        int at = s.lastIndexOf('@');
        if (at >= 0 && at + 1 < s.length()) {
            try {
                return Long.parseLong(s.substring(at + 1).replace("0x", ""), 16);
            } catch (Throwable ignored) { }
        }
        throw new IllegalStateException("cannot resolve pointer address: " + s);
    }

    private static long readLong(Backend backend, long addr) {
        byte[] b = backend.mem_read(addr, 8);
        return readLong(b, 0);
    }

    private static long readLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (b[off + i] & 0xffL) << (i * 8);
        return v;
    }

    private static long uvmReg(Backend backend, int idx) {
        try {
            long base = reg(backend, 25);
            return readLong(backend, base + idx * 8L);
        } catch (Throwable t) {
            return 0L;
        }
    }

    private static boolean interestingSource(long addr) {
        return (addr >= 0x40862c00L && addr <= 0x40863300L)
                || (addr >= 0x4165c400L && addr <= 0x4165c800L)
                || (addr >= 0x4165f700L && addr <= 0x4165fa00L)
                || (addr >= 0x4084b600L && addr <= 0x4084b800L)
                || (addr >= 0x4167d800L && addr <= 0x4167e400L)
                || (addr >= 0x42000000L && addr <= 0x42100000L);
    }

    private static boolean looksBase64(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '+' || c == '/' || c == '=') n++;
        }
        return n * 100 / s.length() >= 95;
    }

    private static byte[] readAround(Backend backend, long ptr, int before, int after,
                                     long[] baseOut) {
        long start = Math.max(0, ptr - before);
        int len = (int) (ptr + after - start);
        try {
            baseOut[0] = start;
            return backend.mem_read(start, len);
        } catch (Throwable t) {
            baseOut[0] = ptr;
            try { return backend.mem_read(ptr, after); } catch (Throwable t2) { return new byte[0]; }
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) return -1;
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static Object findFieldValue(Object target, String name) {
        for (Class<?> c = target.getClass(); c != null; c = c.getSuperclass()) {
            try {
                java.lang.reflect.Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(target);
            } catch (NoSuchFieldException ignored) {
                // try superclass
            } catch (Throwable t) {
                throw new IllegalStateException("read field " + name + " from " + c.getName() + ": " + t, t);
            }
        }
        return null;
    }

    private static long scanAllFor(Backend backend, byte[] needle) {
        Object wrapper = findFieldValue(backend, "unicorn");
        if (wrapper == null) return -1;
        Object regions;
        try {
            java.lang.reflect.Method m = wrapper.getClass().getMethod("mem_regions");
            regions = m.invoke(wrapper);
        } catch (Throwable t) {
            return -1;
        }
        int count = java.lang.reflect.Array.getLength(regions);
        for (int i = 0; i < count; i++) {
            Object region = java.lang.reflect.Array.get(regions, i);
            Object b = findFieldValue(region, "begin");
            Object e = findFieldValue(region, "end");
            if (!(b instanceof Number) || !(e instanceof Number)) continue;
            long begin = ((Number) b).longValue();
            long end = ((Number) e).longValue();
            long size = end - begin + 1;
            if (size <= 0 || size > 0x8000000L) continue;
            for (long addr = begin; addr <= end; addr += 0x1000L) {
                int n = (int) Math.min(0x1000L, end - addr + 1);
                try {
                    byte[] page = backend.mem_read(addr, n);
                    int at = indexOf(page, needle);
                    if (at >= 0) return addr + at;
                } catch (Throwable ignored) { }
            }
        }
        return -1;
    }

    private static boolean interesting(byte[] data, int len) {
        if (len == 299 || len == 300 || len == 400) return true;
        return containsHeader(data);
    }

    private static boolean containsHeader(byte[] data) {
        for (int i = 0; i + 1 < data.length; i++) {
            int a = data[i] & 0xff, b = data[i + 1] & 0xff;
            if (a == 0x24 && (b == 0x13 || b == 0x14)) return true;
        }
        return false;
    }

    private static boolean containsMarker(byte[] data, int k0, int k1) {
        int a0 = 0x1e ^ k0, b0 = 0x6e ^ k1;
        int a1 = 0x1e ^ k1, b1 = 0x6e ^ k0;
        for (int i = 0; i + 1 < data.length; i++) {
            int a = data[i] & 0xff, b = data[i + 1] & 0xff;
            if ((a == a0 && b == b0) || (a == a1 && b == b1)) return true;
        }
        return false;
    }

    private static byte[] bytes(long value, int size) {
        int n = Math.min(Math.max(size, 1), 8);
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) (value >>> (i * 8));
        return b;
    }

    private static BranchSpec bspec(int l, int r, boolean ri, int w, String c, int o, boolean o32) {
        return new BranchSpec(l, r, ri, w, c, o, o32);
    }

    /**
     * 只登记真正带条件跳转的 UVM handler；索引/宽度/条件均按 handler 入口反汇编逐项校正。
     * 之前把 0x1706d8/0x1732a4/0x17b1b0 等 ALU handler 误当成分支，导致 BRMISS 与错解。
     */
    private static java.util.Map<Long, BranchSpec> branchSpecs() {
        java.util.Map<Long, BranchSpec> m = new LinkedHashMap<Long, BranchSpec>();
        m.put(0x16fcecL, bspec(14, 8, true, 64, "ls", 12, true));
        m.put(0x170068L, bspec(19, 6, false, 64, "ne", 8, false));
        m.put(0x176fe8L, bspec(3, 8, true, 32, "hs", 12, true));
        m.put(0x17913cL, bspec(2, 5, false, 64, "ls", 8, false));
        m.put(0x1791d8L, bspec(6, 5, false, 32, "hs", 8, false));
        m.put(0x17c8e0L, bspec(7, 8, true, 64, "hs", 12, true));
        m.put(0x17e224L, bspec(3, 8, true, 32, "ne", 12, true));
        m.put(0x17ebecL, bspec(7, 2, false, 64, "lo", 8, false));
        m.put(0x17f26cL, bspec(2, 7, false, 32, "lo", 8, false));
        m.put(0x180cacL, bspec(7, 6, false, 32, "ge", 8, false));
        m.put(0x181aa8L, bspec(6, 8, true, 64, "ne", 12, true));
        m.put(0x182308L, bspec(4, 8, true, 32, "eq", 12, true));
        m.put(0x183ee0L, bspec(4, 7, false, 64, "ge", 8, false));
        m.put(0x186b94L, bspec(7, 6, false, 32, "ne", 8, false));
        m.put(0x186f00L, bspec(2, 4, false, 64, "eq", 8, false));
        m.put(0x187bf8L, bspec(7, 2, false, 64, "hs", 8, false));
        m.put(0x18cd60L, bspec(4, 8, true, 32, "ge", 12, true));
        m.put(0x18cf34L, bspec(3, 8, true, 32, "le", 12, true));
        m.put(0x18d4a0L, bspec(2, 8, true, 64, "eq", 12, true));
        return m;
    }

    private static int branchCompare(String cond, long lhs, long rhs, int width) {
        int c;
        if (width == 32) {
            int a = (int) lhs, b = (int) rhs;
            if ("eq".equals(cond)) c = Integer.compare(a, b);
            else if ("ne".equals(cond)) c = a == b ? 0 : 1;
            else if ("hs".equals(cond)) c = Long.compareUnsigned(a & 0xffffffffL, b & 0xffffffffL);
            else if ("lo".equals(cond)) c = Long.compareUnsigned(b & 0xffffffffL, a & 0xffffffffL);
            else if ("hi".equals(cond)) c = Long.compareUnsigned(a & 0xffffffffL, b & 0xffffffffL);
            else if ("ls".equals(cond)) c = Long.compareUnsigned(b & 0xffffffffL, a & 0xffffffffL);
            else if ("ge".equals(cond)) c = Integer.compare(a, b);
            else if ("lt".equals(cond)) c = Integer.compare(b, a);
            else if ("gt".equals(cond)) c = Integer.compare(a, b);
            else c = Integer.compare(b, a);
        } else {
            if ("eq".equals(cond)) c = Long.compare(lhs, rhs);
            else if ("ne".equals(cond)) c = lhs == rhs ? 0 : 1;
            else if ("hs".equals(cond)) c = Long.compareUnsigned(lhs, rhs);
            else if ("lo".equals(cond)) c = Long.compareUnsigned(rhs, lhs);
            else if ("hi".equals(cond)) c = Long.compareUnsigned(lhs, rhs);
            else if ("ls".equals(cond)) c = Long.compareUnsigned(rhs, lhs);
            else if ("ge".equals(cond)) c = Long.compare(lhs, rhs);
            else if ("lt".equals(cond)) c = Long.compare(rhs, lhs);
            else if ("gt".equals(cond)) c = Long.compare(lhs, rhs);
            else c = Long.compare(rhs, lhs);
        }
        if ("eq".equals(cond)) return c == 0 ? 1 : 0;
        if ("ne".equals(cond)) return c != 0 ? 1 : 0;
        if ("hs".equals(cond) || "ge".equals(cond) || "ls".equals(cond)
                || "le".equals(cond)) return c >= 0 ? 1 : 0;
        return c > 0 ? 1 : 0;
    }

    private static String formatBranch(int seq, String tag, BranchSpec spec, Backend backend) {
        long pc = reg(backend, 21);
        long regs = reg(backend, 25);
        if (spec == null || pc <= 0x10000L || pc >= 0x100000000L
                || regs <= 0x10000L || regs >= 0x100000000L) return null;
        try {
            byte[] b = backend.mem_read(pc, 32);
            long mask = spec.width == 32 ? 0xffffffffL : -1L;
            long lhs = uvmReg(backend, spec.lhsIdx) & mask;
            // UVM 的立即数分支统一用 ldrsw 取 32 位有符号立即数，再按比较宽度截取。
            long rhs = spec.rhsImm
                    ? (spec.width == 32 ? readS32(b, spec.rhsIdx) & 0xffffffffL : (long) readS32(b, spec.rhsIdx))
                    : (uvmReg(backend, spec.rhsIdx) & mask);
            long off = spec.off32 ? readS32(b, spec.offByte) : readS64(b, spec.offByte);
            long target = pc + off * 16L;
            int cmp = branchCompare(spec.cond, lhs, rhs, spec.width);
            // branchCompare 返回 1 表示 b.cond 条件成立；分支在此刻即跳转。
            boolean taken = cmp != 0;
            return String.format("BR seq=%d tag=%s pc=0x%x lhs=r%d(0x%x) rhs=%s(0x%x) "
                            + "cond=%s taken=%s target=0x%x insn=%s",
                    seq, tag, pc, spec.lhsIdx, lhs,
                    spec.rhsImm ? "imm" : "r" + spec.rhsIdx, rhs,
                    spec.cond, taken, target, hex(b));
        } catch (Throwable t) {
            return "BRERR seq=" + seq + " tag=" + tag + " pc=0x" + Long.toHexString(pc)
                    + " err=" + t;
        }
    }

    private static int readS32(byte[] b, int off) {
        return (int) (readLong(b, off) & 0xffffffffL);
    }

    private static long readS64(byte[] b, int off) {
        return readLong(b, off);
    }

    private static String fmtUvmRegs(long[] vals) {
        if (vals == null) return "-";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < vals.length; i++) {
            if (vals[i] == 0L) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append('r').append(i).append("=0x").append(Long.toHexString(vals[i]));
        }
        return sb.length() == 0 ? "-" : sb.toString();
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte x : bytes) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    private static int len(String s) { return s == null ? -1 : s.length(); }
}

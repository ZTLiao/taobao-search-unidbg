package com.taobao.search.sign;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 只读探针：hook AVMP loader / invoke wrapper / invoke core，
 * dump 参数重排前后的 descriptor 与输出数组。
 *
 * 目的：定位 70102 内部 sgext 字段表的输入来源，尤其是真机独有的 id=00 网络/MAC 记录。
 * 不发包、不发短信、不改签名输出、不替换 x-sgext。
 */
class SgUvmScriptDumpTest {

    @Test
    void dump() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) {
            System.out.println("[SG_UVMDUMP] SKIP");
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

            com.github.unidbg.Module module = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
            if (module == null) {
                for (com.github.unidbg.Module m : emu.getMemory().getLoadedModules()) {
                    if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) {
                        module = m;
                    }
                }
            }
            if (module == null) {
                System.out.println("[SG_UVMDUMP] SKIP module");
                return;
            }

            final long base = module.base;
            final long loaderAddr = base + 0x15FED4L;
            final long wrap8Addr = base + 0x1A9878L;
            final long wrapAAddr = base + 0x1A98A4L;
            final long coreAddr = base + 0x1A9620L;
            final long strAddXorAddr = base + 0x15EE44L;
            final long strXorSubAddr = base + 0x15ED0CL;
            final long strXorSubRevAddr = base + 0x15EDA8L;
            final long fmtAddr = base + 0x5FBFCL;

            final VmHook[] vmHookRef = new VmHook[1];
            Hook hook = new Hook(loaderAddr, wrap8Addr, wrapAAddr, coreAddr,
                    strAddXorAddr, strXorSubAddr, strXorSubRevAddr, fmtAddr,
                    backend -> { if (vmHookRef[0] != null) {
                        vmHookRef[0].dumpRing("core88");
                        vmHookRef[0].scanPlaintext(backend);
                    } });
            emu.getBackend().hook_add_new(hook, loaderAddr, loaderAddr, "loader");
            emu.getBackend().hook_add_new(hook, wrap8Addr, wrap8Addr, "wrap8");
            emu.getBackend().hook_add_new(hook, wrapAAddr, wrapAAddr, "wrapA");
            emu.getBackend().hook_add_new(hook, coreAddr, coreAddr, "core");
            emu.getBackend().hook_add_new(hook, strAddXorAddr, strAddXorAddr, "strAddXor");
            emu.getBackend().hook_add_new(hook, strXorSubAddr, strXorSubAddr, "strXorSub");
            emu.getBackend().hook_add_new(hook, strXorSubRevAddr, strXorSubRevAddr, "strXorSubRev");
            emu.getBackend().hook_add_new(hook, fmtAddr, fmtAddr, "fmt");

            java.util.Map<Long, String> vmTags = new java.util.LinkedHashMap<Long, String>();
            vmTags.put(base + 0x1763D8L, "sub_1763D8");
            vmTags.put(base + 0x176010L, "sub_176010");
            vmTags.put(base + 0x176050L, "disp_176050");
            vmTags.put(base + 0x17D424L, "handler_17D424");
            vmTags.put(base + 0x180EC0L, "op206_imm64");
            vmTags.put(base + 0x189258L, "op20a_imm32");
            vmTags.put(base + 0x186208L, "op26e_storeb");
            vmTags.put(base + 0x17FF78L, "op27a_store64");
            vmTags.put(base + 0x17DE0CL, "op27e_store64");
            vmTags.put(base + 0x17C008L, "op27f_store32");
            vmTags.put(base + 0x17E224L, "br_173_eq_imm");
            vmTags.put(base + 0x186B94L, "br_174_eq_reg");
            vmTags.put(base + 0x182308L, "br_187_ne_imm");
            vmTags.put(base + 0x187BF8L, "br_291_lt_reg");
            vmTags.put(base + 0x181AA8L, "br_292_eq_imm");
            vmTags.put(base + 0x170068L, "br_293_eq_reg");
            vmTags.put(base + 0x16FCECL, "br_296_gt_imm");
            vmTags.put(base + 0x186F00L, "br_2a1_ne_reg");
            vmTags.put(base + 0x173BB4L, "sub_173BB4");
            vmTags.put(base + 0x15C170L, "sub_15C170");
            vmTags.put(base + 0x1AC6FCL, "sub_1AC6FC");
            vmTags.put(base + 0x1A9970L, "sub_1A9970");
            VmHook vmHook = new VmHook(vmTags, base);
            vmHookRef[0] = vmHook;
            for (Long vmAddr : vmTags.keySet()) {
                emu.getBackend().hook_add_new(vmHook, vmAddr.longValue(), vmAddr.longValue(), vmTags.get(vmAddr));
            }

            System.out.println("[SG_UVMDUMP] STAGE before-ensure");
            engine.ensureInitialized();
            System.out.println("[SG_UVMDUMP] STAGE before-sign");
            com.taobao.search.jni.TaobaoJni.PROBE_MAP_PUT = (key, val) -> {
                if ("x-sgext".equals(key)) {
                    try {
                        vmHook.setSgextRaw(java.util.Base64.getDecoder().decode(val));
                    } catch (Throwable ignored) { }
                    vmHook.dumpRing("sgext");
                }
            };
            Map<String, String> got;
            try {
                got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                        nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            } finally {
                com.taobao.search.jni.TaobaoJni.PROBE_MAP_PUT = null;
                hook.detach();
                vmHook.detach();
            }
            vmHook.report();

            if (got != null && got.get("x-sgext") != null) {
                Files.write(Paths.get("target/unidbg-sgext-current.bin"),
                        java.util.Base64.getDecoder().decode(got.get("x-sgext")));
            }
            hook.write("target/uvm-invoke-dump.txt");
            System.out.println("[SG_UVMDUMP] done loader=" + hook.loaderCalls
                    + " wrap8=" + hook.wrap8Calls + " wrapA=" + hook.wrapACalls
                    + " core=" + hook.coreCalls
                    + " sgextB64Len=" + len(got.get("x-sgext")));
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static int len(String s) {
        return s == null ? -1 : s.length();
    }

    private static final class VmHook implements CodeHook {
        /** 直接调用 unicorn C API 枚举 unidbg 的全部内存映射。 */
        public interface UcApi extends com.sun.jna.Library {
            int uc_mem_regions(long uc, com.sun.jna.ptr.PointerByReference regions,
                               com.sun.jna.ptr.IntByReference count);
            void uc_free(com.sun.jna.Pointer p);
        }

        private final java.util.Map<Long, String> tags;
        private final long base;
        private int handlerSamples;
        private boolean tableDumped;
        private final java.util.Map<Long, Integer> counts = new java.util.LinkedHashMap<Long, Integer>();
        private final java.util.Map<Long, String> bytecode = new java.util.LinkedHashMap<Long, String>();
        private final java.util.Map<Long, Integer> bytecodeCounts = new java.util.LinkedHashMap<Long, Integer>();
        private final java.util.Map<String, Integer> opcodeCounts = new java.util.LinkedHashMap<String, Integer>();
        private final java.util.List<String> fieldLines = new ArrayList<String>();
        private final java.util.List<String> branchLines = new ArrayList<String>();
        private final java.util.List<String> immWindowLines = new ArrayList<String>();
        private final java.util.Set<Long> immWindowPcs = new java.util.HashSet<Long>();
        private final java.util.Set<Long> branchWindowPcs = new java.util.HashSet<Long>();
        private final java.util.Deque<String> ring = new java.util.ArrayDeque<String>(200000);
        private Backend lastBackend;
        private byte[] sgextRaw;
        private int[] sgextKey;
        private int immSamples;
        private int storeSamples;
        private int markerHits;
        private final java.util.Map<String, Integer> scriptBuffers = new java.util.LinkedHashMap<String, Integer>();
        private final java.util.List<UnHook> unhooks = new ArrayList<UnHook>();

        VmHook(java.util.Map<Long, String> tags, long base) {
            this.tags = tags;
            this.base = base;
            for (Long addr : tags.keySet()) counts.put(addr, 0);
        }

        @Override public void onAttach(UnHook unHook) { unhooks.add(unHook); }
        @Override public void detach() {
            for (UnHook h : unhooks) h.unhook();
            unhooks.clear();
        }

        @Override public void hook(Backend backend, long address, int size, Object userData) {
            lastBackend = backend;
            Integer c = counts.get(address);
            c = c == null ? 1 : c + 1;
            counts.put(address, c);
            String tag = tags.get(address);
            if ("op206_imm64".equals(tag) || "handler_17D424".equals(tag)) dumpImm64(backend, tag);
            if ("op20a_imm32".equals(tag)) dumpImm32Pair(backend);
            if ("op26e_storeb".equals(tag)) dumpStoreByte(backend);
            if ("op27a_store64".equals(tag) || "op27e_store64".equals(tag)
                    || "op27f_store32".equals(tag)) dumpStoreWide(backend, tag);
            if (tag != null && tag.startsWith("br_")) dumpBranch(backend, tag);
            boolean vmExecute = "disp_176050".equals(tag) || "handler_17D424".equals(tag);
            if (vmExecute && handlerSamples < 24) {
                int opcodeOffset = "disp_176050".equals(tag) ? 0x20 : 0x10;
                dumpHandler(backend, tag, opcodeOffset);
                handlerSamples++;
            }
            if ("sub_1763D8".equals(tag)) dumpScriptBuffer(backend);
            long vmPc = reg(backend, 21);
            if (vmExecute && vmPc >= 0x10000L && vmPc < 0x100000000L) {
                try {
                    byte[] b = backend.mem_read(vmPc, 96);
                    String h = hex(b);
                    if (!bytecode.containsKey(vmPc)) bytecode.put(vmPc, h);
                    Integer bc = bytecodeCounts.get(vmPc);
                    bytecodeCounts.put(vmPc, bc == null ? 1 : bc + 1);
                    int opcodeOffset = "disp_176050".equals(tag) ? 0x20 : 0x10;
                    int opcode = (b[opcodeOffset] & 0xff) | ((b[opcodeOffset + 1] & 0xff) << 8);
                    String opKey = String.format("pc=0x%x op=0x%x", vmPc, opcode);
                    Integer oc = opcodeCounts.get(opKey);
                    opcodeCounts.put(opKey, oc == null ? 1 : oc + 1);
                } catch (Throwable ignored) { }
            }
            if (c <= 20) {
                System.out.printf("[SG_VMHOOK] %s hits=%d x0=0x%x x1=0x%x x2=0x%x x3=0x%x "
                                + "x21=0x%x x23=0x%x x25=0x%x x27=0x%x%n",
                        tags.get(address), c,
                        reg(backend, 0), reg(backend, 1), reg(backend, 2), reg(backend, 3),
                        vmPc, reg(backend, 23), reg(backend, 25), reg(backend, 27));
            }
        }

        private void dumpBranch(Backend backend, String tag) {
            long pc = reg(backend, 21);
            long regs = reg(backend, 25);
            if (!validPointer(pc) || !validPointer(regs)) return;
            try {
                byte[] b = backend.mem_read(pc, 16);
                int lhsIdx, rhsIdx = -1;
                long lhs, rhs;
                long target;
                boolean taken;
                if ("br_173_eq_imm".equals(tag)) {
                    lhsIdx = b[3] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readS32(b, 8);
                    target = pc + readS32(b, 12) * 16L;
                    taken = (int) lhs == (int) rhs;
                } else if ("br_174_eq_reg".equals(tag)) {
                    lhsIdx = b[7] & 0xff;
                    rhsIdx = b[6] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readU64(backend, regs + 8L * rhsIdx);
                    target = pc + readS64(b, 8) * 16L;
                    taken = (int) lhs == (int) rhs;
                } else if ("br_187_ne_imm".equals(tag)) {
                    lhsIdx = b[4] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readS32(b, 8);
                    target = pc + readS32(b, 12) * 16L;
                    taken = (int) lhs != (int) rhs;
                } else if ("br_291_lt_reg".equals(tag)) {
                    lhsIdx = b[7] & 0xff;
                    rhsIdx = b[2] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readU64(backend, regs + 8L * rhsIdx);
                    target = pc + readS64(b, 8) * 16L;
                    taken = Long.compareUnsigned(lhs, rhs) < 0;
                } else if ("br_292_eq_imm".equals(tag)) {
                    lhsIdx = b[6] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readS32(b, 8);
                    target = pc + readS32(b, 12) * 16L;
                    taken = (int) lhs == (int) rhs;
                } else if ("br_293_eq_reg".equals(tag)) {
                    lhsIdx = b[6] & 0xff;
                    rhsIdx = b[7] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readU64(backend, regs + 8L * rhsIdx);
                    target = pc + readS64(b, 8) * 16L;
                    taken = lhs == rhs;
                } else if ("br_296_gt_imm".equals(tag)) {
                    lhsIdx = b[7] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readS32(b, 8);
                    target = pc + readS32(b, 12) * 16L;
                    taken = (int) lhs > (int) rhs;
                } else {
                    lhsIdx = b[2] & 0xff;
                    rhsIdx = b[4] & 0xff;
                    lhs = readU64(backend, regs + 8L * lhsIdx);
                    rhs = readU64(backend, regs + 8L * rhsIdx);
                    target = pc + readS64(b, 8) * 16L;
                    taken = lhs != rhs;
                }
                String s = String.format("BR %s pc=0x%x lhs=r%d(0x%x) rhs=%s(0x%x) taken=%s target=0x%x insn=%s",
                        tag, pc, lhsIdx, lhs, rhsIdx < 0 ? "imm" : "r" + rhsIdx, rhs, taken, target, hex(b));
                if (branchLines.size() < 200000) branchLines.add(s);
                ringAdd(s);
                if (branchLines.size() <= 20) System.out.println("[SG_BRANCH] " + s);
            } catch (Throwable ignored) { }
        }

        private static int readS32(byte[] b, int off) {
            return (int) readU64(b, off);
        }

        private static long readS64(byte[] b, int off) {
            return readU64(b, off);
        }

        private void dumpHandler(Backend backend, String tag, int opcodeOffset) {
            long vmPc = reg(backend, 21);
            long table = reg(backend, 23);
            System.out.printf("[SG_VMHANDLER] %s pc=0x%x table=0x%x regs=0x%x/0x%x%n",
                    tag, vmPc, table, reg(backend, 25), reg(backend, 27));
            try {
                byte[] insn = backend.mem_read(vmPc, opcodeOffset + 16);
                System.out.println("  insn " + hex(insn));
            } catch (Throwable ignored) { }
            if (!validPointer(table)) return;
            try {
                if (!tableDumped) {
                    byte[] full = backend.mem_read(table, 0x1000 * 8);
                    Files.write(Paths.get("target/uvm-handler-table.bin"), full);
                    System.out.println("[SG_VMHANDLER] wrote table opcodeCount=0x1000");
                    tableDumped = true;
                }
            } catch (Throwable ignored) { }
            try {
                byte[] tab = backend.mem_read(table, 128);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < tab.length; i += 8) {
                    long p = readU64(tab, i);
                    if (i > 0) sb.append(' ');
                    sb.append(String.format("%d:0x%x(%s)", i / 8, p, rel(p)));
                }
                System.out.println("  table " + sb);
            } catch (Throwable ignored) { }
            try {
                byte[] ob = backend.mem_read(vmPc + opcodeOffset, 2);
                int opcode = (ob[0] & 0xff) | ((ob[1] & 0xff) << 8);
                long hp = readU64(backend, table + 8L * opcode);
                System.out.printf("  opcode=0x%x handler=0x%x rel=%s%n", opcode, hp, rel(hp));
            } catch (Throwable ignored) { }
        }

        private static boolean validPointer(long p) {
            return p >= 0x10000L && p < 0x100000000L;
        }

        private String rel(long p) {
            if (p >= base && p < base + 0x300000L) return "0x" + Long.toHexString(p - base);
            return "-";
        }

        private long readU64(Backend backend, long addr) {
            byte[] b = backend.mem_read(addr, 8);
            return readU64(b, 0);
        }

        private static long readU64(byte[] b, int off) {
            long v = 0;
            for (int i = 7; i >= 0; i--) v = (v << 8) | (b[off + i] & 0xffL);
            return v;
        }

        private void dumpScriptBuffer(Backend backend) {
            long buf = reg(backend, 0);
            long len = reg(backend, 1);
            long off = reg(backend, 21);
            if (buf < 0x10000L || buf >= 0x100000000L || len <= 0 || len > 4L * 1024 * 1024) return;
            String key = Long.toHexString(buf) + "_" + Long.toHexString(len);
            Integer seen = scriptBuffers.get(key);
            scriptBuffers.put(key, seen == null ? 1 : seen + 1);
            if (seen != null) return;
            try {
                byte[] b = backend.mem_read(buf, (int) len);
                java.nio.file.Path dir = Paths.get("target/uvm-script-dumps");
                Files.createDirectories(dir);
                Files.write(dir.resolve("script-" + key + ".bin"), b);
                byte[][] pats = {
                        new byte[]{0x1e, 0x6e},
                        new byte[]{0x1e, 0x6e, 0x0a, 0x00, 0x7c},
                        new byte[]{0x1e, 0x6e, 0x00, 0x00, 0x7c},
                        new byte[]{0x1e,0,0,0, 0x6e,0,0,0, 0x0a,0,0,0, 0x7c,0,0,0},
                };
                String[] names = {"1e6e", "id0a", "id00", "dword"};
                for (int p = 0; p < pats.length; p++) {
                    int at = indexOf(b, pats[p]);
                    if (at >= 0) {
                        System.out.printf("[SG_VMHOOK] SCRIPT %s buf=0x%x len=0x%x off=0x%x firstHit=0x%x%n",
                                names[p], buf, len, off, at);
                    }
                }
            } catch (Throwable ignored) { }
        }

        private static int indexOf(byte[] hay, byte[] needle) {
            return indexOf(hay, needle, 0);
        }

        private static int indexOf(byte[] hay, byte[] needle, int start) {
            outer:
            for (int i = start; i + needle.length <= hay.length; i++) {
                for (int j = 0; j < needle.length; j++) {
                    if (hay[i + j] != needle[j]) continue outer;
                }
                return i;
            }
            return -1;
        }

        private void dumpImm64(Backend backend, String tag) {
            long pc = reg(backend, 21);
            if (!validPointer(pc)) return;
            try {
                byte[] b = backend.mem_read(pc, 16);
                long imm = readU64(b, 8);
                int dst = b[6] & 0xff;
                boolean marker = hasMarkerByte(imm);
                if ((imm == 0x0a || imm == 0x0c || imm == 0x00 || imm == 0x07)
                        && immWindowPcs.add(pc)) dumpScriptWindow(backend, pc, tag, imm);
                if (immSamples < 160 || marker) {
                    String s = String.format("IMM64 %s pc=0x%x dst=r%d imm=0x%x bytes=%s marker=%s",
                            tag, pc, dst, imm, hex(b), marker);
                    fieldLines.add(s);
                    if (immSamples < 20 || marker) System.out.println("[SG_FIELD] " + s);
                }
                ringAdd(String.format("IMM64 %s pc=0x%x r%d imm=0x%x", tag, pc, dst, imm));
                immSamples++;
            } catch (Throwable ignored) { }
        }

        private void dumpScriptWindow(Backend backend, long pc, String tag, long imm) {
            try {
                byte[] w = backend.mem_read(pc, 0x200);
                String s = String.format("WINDOW %s pc=0x%x imm=0x%x bytes=%s", tag, pc, imm, hex(w));
                immWindowLines.add(s);
                System.out.println("[SG_FIELD] " + s.substring(0, Math.min(260, s.length())));
            } catch (Throwable ignored) { }
        }

        private void dumpImm32Pair(Backend backend) {
            long pc = reg(backend, 21);
            if (!validPointer(pc)) return;
            try {
                byte[] b = backend.mem_read(pc, 16);
                int a = (int) (readU64(b, 8) & 0xffffffffL);
                int c = (int) (readU64(b, 12) & 0xffffffffL);
                if (immSamples < 160 || hasMarkerByte(a) || hasMarkerByte(c)) {
                    String s = String.format("IMM32PAIR pc=0x%x a=0x%x c=0x%x bytes=%s",
                            pc, a, c, hex(b));
                    fieldLines.add(s);
                    if (immSamples < 20) System.out.println("[SG_FIELD] " + s);
                }
                ringAdd(String.format("IMM32PAIR pc=0x%x a=0x%x c=0x%x", pc, a, c));
                immSamples++;
            } catch (Throwable ignored) { }
        }

        private void dumpStoreByte(Backend backend) {
            long pc = reg(backend, 21);
            long regs = reg(backend, 25);
            if (!validPointer(pc) || !validPointer(regs)) return;
            try {
                byte[] b = backend.mem_read(pc, 16);
                int baseIdx = b[5] & 0xff;
                int valIdx = b[2] & 0xff;
                long base = readU64(backend, regs + 8L * baseIdx);
                long off = readU64(b, 8);
                long val = readU64(backend, regs + 8L * valIdx);
                boolean marker = hasMarkerByte(val);
                if (marker) markerHits++;
                if (storeSamples < 160 || marker) {
                    String s = String.format("STOREB pc=0x%x baseIdx=r%d valIdx=r%d base=0x%x off=0x%x dst=0x%x val=0x%x low=%02x marker=%s",
                            pc, baseIdx, valIdx, base, off, base + off, val, val & 0xff, marker);
                    fieldLines.add(s);
                    if (storeSamples < 20 || marker) System.out.println("[SG_FIELD] " + s);
                }
                ringAdd(String.format("STOREB pc=0x%x r%d->r%d base=0x%x off=0x%x val=0x%x",
                        pc, valIdx, baseIdx, base, off, val));
                storeSamples++;
            } catch (Throwable ignored) { }
        }

        private void dumpStoreWide(Backend backend, String tag) {
            long pc = reg(backend, 21);
            long regs = reg(backend, 25);
            if (!validPointer(pc) || !validPointer(regs)) return;
            try {
                byte[] b = backend.mem_read(pc, 16);
                int baseIdx, offIdx, valIdx;
                long off;
                if ("op27a_store64".equals(tag)) {
                    baseIdx = b[3] & 0xff;
                    valIdx = b[5] & 0xff;
                    offIdx = -1;
                    off = readU64(b, 8);
                } else if ("op27e_store64".equals(tag)) {
                    baseIdx = b[4] & 0xff;
                    offIdx = b[5] & 0xff;
                    valIdx = b[7] & 0xff;
                    off = readU64(backend, regs + 8L * offIdx);
                } else {
                    baseIdx = b[2] & 0xff;
                    valIdx = b[5] & 0xff;
                    offIdx = -1;
                    off = readU64(b, 8);
                }
                long base = readU64(backend, regs + 8L * baseIdx);
                long val = readU64(backend, regs + 8L * valIdx);
                boolean marker = hasEncodedMarker(val);
                String s = String.format("STOREW %s pc=0x%x base=r%d offIdx=%d valIdx=r%d baseAddr=0x%x off=0x%x dst=0x%x val=0x%x marker=%s",
                        tag, pc, baseIdx, offIdx, valIdx, base, off, base + off, val, marker);
                ringAdd(s);
                if (marker) {
                    fieldLines.add(s);
                    System.out.println("[SG_FIELD] " + s);
                }
            } catch (Throwable ignored) { }
        }

        private static boolean hasEncodedMarker(long v) {
            for (int i = 0; i < 8; i++) {
                int b = (int) ((v >>> (8 * i)) & 0xff);
                if (b == 0xb0 || b == 0x28 || b == 0xd2 || b == 0xbe || b == 0xbf
                        || b == 0x4e || b == 0x43 || b == 0x45) return true;
            }
            return false;
        }

        void setSgextRaw(byte[] raw) {
            this.sgextRaw = raw;
            if (raw == null || raw.length < 32 || raw[0] != 0x24) return;
            int bestScore = -1, bestK0 = 0, bestK1 = 0;
            for (int k0 = 0; k0 < 256; k0++) {
                for (int k1 = 0; k1 < 256; k1++) {
                    int score = 0;
                    for (int i = 0; i + 4 < raw.length - 31; i++) {
                        if (((raw[31 + i] & 0xff) ^ (i % 2 == 0 ? k0 : k1)) == 0x1e
                                && ((raw[32 + i] & 0xff) ^ (i % 2 == 0 ? k1 : k0)) == 0x6e
                                && ((raw[35 + i] & 0xff) ^ (i % 2 == 0 ? k0 : k1)) == 0x7c) score++;
                    }
                    if (score > bestScore) {
                        bestScore = score; bestK0 = k0; bestK1 = k1;
                    }
                }
            }
            sgextKey = new int[]{bestK0, bestK1};
            System.out.println("[SG_FIELD] sgextRaw len=" + raw.length + " head="
                    + hex(java.util.Arrays.copyOf(raw, 8)) + " bestScore=" + bestScore
                    + " key=" + Integer.toHexString(bestK0) + "," + Integer.toHexString(bestK1));
        }

        void scanPlaintext(Backend backend) {
            byte[][] needles = new byte[][]{
                    new byte[]{0x1e, 0x6e, 0x11, 0x08, 0x7c}
            };
            if (sgextKey != null) {
                int k0 = sgextKey[0];
                int k1 = sgextKey[1];
                byte[] plain = new byte[]{0x1e, 0x6e, 0x11, 0x08, 0x7c};
                byte[] encEven = new byte[5];
                byte[] encOdd = new byte[5];
                for (int i = 0; i < 5; i++) {
                    encEven[i] = (byte) (plain[i] ^ (i % 2 == 0 ? k0 : k1));
                    encOdd[i] = (byte) (plain[i] ^ (i % 2 == 0 ? k1 : k0));
                }
                needles = new byte[][]{encEven, encOdd, plain};
                System.out.println("[SG_FIELD] scan key=" + Integer.toHexString(k0)
                        + "," + Integer.toHexString(k1)
                        + " even=" + hex(encEven) + " odd=" + hex(encOdd));
            }
            java.util.List<String> hits = new ArrayList<String>();
            if (sgextRaw != null && sgextRaw.length >= 16) {
                byte[][] withHead = new byte[needles.length + 1][];
                withHead[0] = java.util.Arrays.copyOf(sgextRaw, 16);
                System.arraycopy(needles, 0, withHead, 1, needles.length);
                needles = withHead;
                System.out.println("[SG_FIELD] search sgextHead=" + hex(withHead[0]));
            }
            scanAllMapped(backend, needles, hits);
            try {
                Files.write(Paths.get("target/uvm-plaintext-hits.txt"), hits, StandardCharsets.UTF_8);
                System.out.println("[SG_FIELD] wrote plaintext hits=" + hits.size());
            } catch (Throwable t) {
                System.out.println("[SG_FIELD] plaintext write failed " + t);
            }
        }

        /** 枚举 unicorn 的全部映射区域并在每个区域内扫描 needle；失败时回退到旧范围。 */
        private void scanAllMapped(Backend backend, byte[][] needles, java.util.List<String> hits) {
            try {
                System.out.println("[SG_FIELD] backend.class=" + backend.getClass().getName());
                Object wrapper = findFieldValue(backend, "unicorn");
                if (wrapper == null) {
                    throw new IllegalStateException("no unicorn field on backend hierarchy");
                }
                System.out.println("[SG_FIELD] unicorn.class=" + wrapper.getClass().getName());

                java.lang.reflect.Method mr = wrapper.getClass().getMethod("mem_regions");
                Object regions = mr.invoke(wrapper);
                int count = java.lang.reflect.Array.getLength(regions);
                System.out.println("[SG_FIELD] mapped regions=" + count);
                for (int i = 0; i < count; i++) {
                    Object region = java.lang.reflect.Array.get(regions, i);
                    long begin = ((Number) findFieldValue(region, "begin")).longValue();
                    long end = ((Number) findFieldValue(region, "end")).longValue();
                    int perms = ((Number) findFieldValue(region, "perms")).intValue();
                    scanRange(backend, begin, end, perms, needles, hits);
                }
            } catch (Throwable t) {
                System.out.println("[SG_FIELD] mem_regions failed: " + t + ", fallback");
                for (long addr = 0x40000000L; addr < 0x43000000L; addr += 0x1000L) {
                    scanPage(backend, addr, 0x1000, needles, hits);
                }
            }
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

        private void scanRange(Backend backend, long begin, long end, int perms,
                               byte[][] needles, java.util.List<String> hits) {
            long size = end - begin + 1;
            if (size <= 0 || size > 0x8000000L) return;
            System.out.printf("[SG_FIELD] region 0x%x-0x%x perms=%d size=0x%x%n",
                    begin, end, perms, size);
            for (long addr = begin; addr <= end; addr += 0x1000L) {
                int n = (int) Math.min(0x1000L, end - addr + 1);
                scanPage(backend, addr, n, needles, hits);
            }
        }

        private void scanPage(Backend backend, long addr, int size,
                              byte[][] needles, java.util.List<String> hits) {
            try {
                byte[] page = backend.mem_read(addr, size);
                for (byte[] needle : needles) {
                    int at = indexOf(page, needle);
                    while (at >= 0 && hits.size() < 64) {
                        long hit = addr + at;
                        String s = String.format("PLAINTEXT pat=%s hit=0x%x bytes=%s",
                                hex(needle), hit, hex(backend.mem_read(hit, 32)));
                        hits.add(s);
                        System.out.println("[SG_FIELD] " + s);
                        at = indexOf(page, needle, at + 1);
                    }
                }
            } catch (Throwable ignored) { }
        }

        private void ringAdd(String s) {
            if (ring.size() >= 200000) ring.pollFirst();
            ring.addLast(s);
        }

        void dumpRing(String tag) {
            if ("sgext".equals(tag) && lastBackend != null) scanPlaintext(lastBackend);
            try {
                Files.write(Paths.get("target/uvm-ring-" + tag + ".txt"), ring, StandardCharsets.UTF_8);
                System.out.println("[SG_FIELD] wrote ring " + tag + " lines=" + ring.size());
            } catch (Throwable t) {
                System.out.println("[SG_FIELD] ring write failed " + t);
            }
        }

        private static boolean hasMarkerByte(long v) {
            for (int i = 0; i < 8; i++) {
                int b = (int) ((v >>> (8 * i)) & 0xff);
                if (b == 0x1e || b == 0x6e || b == 0x7c) return true;
            }
            return false;
        }

        void report() {
            for (java.util.Map.Entry<Long, Integer> e : counts.entrySet()) {
                System.out.println("[SG_VMHOOK] TOTAL " + tags.get(e.getKey()) + "=" + e.getValue());
            }
            try {
                java.util.List<String> lines = new ArrayList<String>();
                for (java.util.Map.Entry<Long, String> e : bytecode.entrySet()) {
                    lines.add(String.format("addr=0x%x hits=%d bytes=%s",
                            e.getKey().longValue(), bytecodeCounts.get(e.getKey()), e.getValue()));
                }
                Files.write(Paths.get("target/uvm-bytecode-dump.txt"), lines, StandardCharsets.UTF_8);
                System.out.println("[SG_VMHOOK] wrote bytecode sites=" + bytecode.size());
            } catch (Throwable t) {
                System.out.println("[SG_VMHOOK] bytecode write failed " + t);
            }
            try {
                java.util.List<String> lines = new ArrayList<String>();
                for (java.util.Map.Entry<String, Integer> e : opcodeCounts.entrySet()) {
                    lines.add(e.getKey() + " hits=" + e.getValue());
                }
                Files.write(Paths.get("target/uvm-opcode-trace.txt"), lines, StandardCharsets.UTF_8);
                System.out.println("[SG_VMHOOK] wrote opcode sites=" + opcodeCounts.size());
            } catch (Throwable t) {
                System.out.println("[SG_VMHOOK] opcode write failed " + t);
            }
            try {
                Files.write(Paths.get("target/uvm-field-construct.txt"), fieldLines, StandardCharsets.UTF_8);
                System.out.println("[SG_FIELD] wrote lines=" + fieldLines.size()
                        + " immSamples=" + immSamples + " storeSamples=" + storeSamples
                        + " markerHits=" + markerHits);
            } catch (Throwable t) {
                System.out.println("[SG_FIELD] write failed " + t);
            }
            try {
                Files.write(Paths.get("target/uvm-branch-trace.txt"), branchLines, StandardCharsets.UTF_8);
                System.out.println("[SG_BRANCH] wrote lines=" + branchLines.size());
            } catch (Throwable t) {
                System.out.println("[SG_BRANCH] write failed " + t);
            }
            try {
                Files.write(Paths.get("target/uvm-imm-windows.txt"), immWindowLines, StandardCharsets.UTF_8);
                System.out.println("[SG_FIELD] wrote imm windows=" + immWindowLines.size());
            } catch (Throwable t) {
                System.out.println("[SG_FIELD] imm window write failed " + t);
            }
        }

        private static long reg(Backend backend, int i) {
            try { return backend.reg_read(199 + i).longValue(); } catch (Throwable t) { return 0L; }
        }

        private static String hex(byte[] b) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < b.length; i++) sb.append(String.format("%02x ", b[i] & 0xff));
            return sb.toString().trim();
        }
    }

    private static final class Hook implements CodeHook {
        private final long loaderAddr;
        private final long wrap8Addr;
        private final long wrapAAddr;
        private final long coreAddr;
        private final long strAddXorAddr;
        private final long strXorSubAddr;
        private final long strXorSubRevAddr;
        private final long fmtAddr;
        private final java.util.function.Consumer<Backend> onCore88;
        private final List<UnHook> unhooks = new ArrayList<UnHook>();
        private final List<String> lines = new ArrayList<String>();

        int loaderCalls;
        int wrap8Calls;
        int wrapACalls;
        int coreCalls;
        int stringCalls;
        int fmtCalls;

        Hook(long loaderAddr, long wrap8Addr, long wrapAAddr, long coreAddr,
             long strAddXorAddr, long strXorSubAddr, long strXorSubRevAddr,
             long fmtAddr, java.util.function.Consumer<Backend> onCore88) {
            this.loaderAddr = loaderAddr;
            this.wrap8Addr = wrap8Addr;
            this.wrapAAddr = wrapAAddr;
            this.coreAddr = coreAddr;
            this.strAddXorAddr = strAddXorAddr;
            this.strXorSubAddr = strXorSubAddr;
            this.strXorSubRevAddr = strXorSubRevAddr;
            this.fmtAddr = fmtAddr;
            this.onCore88 = onCore88;
        }

        @Override
        public void onAttach(UnHook unHook) {
            unhooks.add(unHook);
        }

        @Override
        public void detach() {
            for (UnHook h : unhooks) {
                h.unhook();
            }
            unhooks.clear();
        }

        @Override
        public void hook(Backend backend, long address, int size, Object userData) {
            if (address == strAddXorAddr || address == strXorSubAddr || address == strXorSubRevAddr) {
                if (stringCalls < 300) {
                    int mode = address == strAddXorAddr ? 1 : (address == strXorSubAddr ? 2 : 3);
                    dumpDecodedString(backend, mode, stringCalls);
                }
                stringCalls++;
                return;
            }
            if (address == fmtAddr) {
                if (fmtCalls < 120) {
                    line("[SG_UVMDUMP] FMT#" + fmtCalls + " " + regs(backend, 7));
                    String fmt = readCString(backend, reg(backend, 3), 160);
                    String a5 = readCString(backend, reg(backend, 4), 160);
                    String a6 = readCString(backend, reg(backend, 5), 160);
                    line("  fmt=" + quote(fmt) + " a5=" + quote(a5) + " a6=" + quote(a6));
                }
                fmtCalls++;
                return;
            }
            if (address == loaderAddr) {
                if (loaderCalls < 24) {
                    line("[SG_UVMDUMP] LOADER#" + loaderCalls + " " + regs(backend, 6));
                    dumpLoaderArgs(backend);
                }
                loaderCalls++;
                return;
            }
            if (address == wrap8Addr) {
                if (wrap8Calls < 48) {
                    line("[SG_UVMDUMP] WRAP8#" + wrap8Calls + " " + regs(backend, 5));
                    dumpWrapper(backend, false);
                }
                wrap8Calls++;
                return;
            }
            if (address == wrapAAddr) {
                if (wrapACalls < 48) {
                    line("[SG_UVMDUMP] WRAPA#" + wrapACalls + " " + regs(backend, 6));
                    dumpWrapper(backend, true);
                }
                wrapACalls++;
                return;
            }
            if (address == coreAddr) {
                if (coreCalls == 88 && onCore88 != null) onCore88.accept(backend);
                if (coreCalls < 96) {
                    line("[SG_UVMDUMP] CORE#" + coreCalls + " " + regs(backend, 7));
                    dumpCore(backend);
                }
                coreCalls++;
            }
        }

        private void dumpDecodedString(Backend backend, int mode, int index) {
            long dst = reg(backend, 0);
            long len = reg(backend, 1);
            long src1 = reg(backend, 2);
            long src2 = reg(backend, 3);
            long keyLen = reg(backend, 4);
            int key = (int) (reg(backend, 5) & 0xff);
            if (len <= 0 || len > 256 || keyLen <= 0 || keyLen > 64) return;
            byte[] a = read(backend, src1, (int) len);
            byte[] b = read(backend, src2, (int) keyLen);
            if (a == null || b == null) return;
            byte[] out = new byte[(int) len];
            for (int i = 0; i < out.length; i++) {
                int av = a[i] & 0xff;
                int bv = b[i % b.length] & 0xff;
                if (mode == 1) out[i] = (byte) ((bv ^ av) + key);
                else if (mode == 2) out[i] = (byte) ((av ^ key) - bv);
                else out[i] = (byte) (bv ^ (av - key));
            }
            String text = printable(out);
            if (text != null) {
                line("[SG_UVMDUMP] STR#" + index + " mode=" + mode
                        + " dst=0x" + Long.toHexString(dst)
                        + " len=" + len + " text=" + quote(text));
            }
        }

        private String printable(byte[] b) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < b.length; i++) {
                int c = b[i] & 0xff;
                if (c == 0) break;
                if (c < 0x20 || c > 0x7e) return null;
                sb.append((char) c);
            }
            return sb.length() == 0 ? null : sb.toString();
        }

        private void dumpLoaderArgs(Backend backend) {
            long a2 = reg(backend, 1);
            long a3 = reg(backend, 2);
            String s = readCString(backend, a2, 96);
            if (s != null) {
                line("  loader.name=" + quote(s));
            }
            if (valid(a3)) {
                byte[] b = read(backend, a3, 96);
                if (b != null) {
                    line("  loader.arg2=" + hex(b, 0, Math.min(48, b.length)));
                }
            }
        }

        private void dumpWrapper(Backend backend, boolean wide) {
            long countOrOut;
            long descriptor;
            long outputArray;
            if (wide) {
                // sub_1A98A4(a1,a2,a3=retCount,a4=inCount,a5=descriptor,a6=outArray)
                line("  wrap.wide retCount=" + u(reg(backend, 2))
                        + " inCount=" + u(reg(backend, 3)));
                countOrOut = reg(backend, 3);
                descriptor = reg(backend, 4);
                outputArray = reg(backend, 5);
            } else {
                // sub_1A9878(a1,a2,a3=count,a4=descriptor,a5=outArray)
                line("  wrap.narrow count=" + u(reg(backend, 2)));
                countOrOut = reg(backend, 2);
                descriptor = reg(backend, 3);
                outputArray = reg(backend, 4);
            }
            dumpDescriptor(backend, "wrap.descriptor", descriptor);
            dumpDescriptorArray(backend, "wrap.outArray", outputArray, countOrOut);
            if (countOrOut >= 7) {
                dumpContext(backend, reg(backend, 0), "wrap.ctx");
            }
        }

        private void dumpCore(Backend backend) {
            // sub_1A9620(a1,a2,a3=mode,a4=retCount,a5=inCount,a6=descriptor,a7=outArray)
            long retCount = reg(backend, 3);
            long inCount = reg(backend, 4);
            long descriptor = reg(backend, 5);
            long outputArray = reg(backend, 6);
            line("  core.mode=" + u(reg(backend, 2))
                    + " retCount=" + u(retCount)
                    + " inCount=" + u(inCount));
            dumpDescriptor(backend, "core.descriptor", descriptor);
            dumpDescriptorArray(backend, "core.outArray", outputArray, inCount);
            if (inCount >= 7 || coreCalls >= 84) {
                dumpContext(backend, reg(backend, 0), "core.ctx");
            }
        }

        private void dumpContext(Backend backend, long ctxAddr, String tag) {
            if (!valid(ctxAddr)) return;
            byte[] head = read(backend, ctxAddr, 64);
            if (head == null) return;
            line("  " + tag + "@0x" + Long.toHexString(ctxAddr)
                    + " head=" + hex(head, 0, 64));
            long p8 = readPtr(backend, ctxAddr + 8);
            long p16 = readPtr(backend, ctxAddr + 16);
            line("  " + tag + ".buf=0x" + Long.toHexString(p8)
                    + " .desc=0x" + Long.toHexString(p16));
            byte[] buf = read(backend, p8, Math.min(512, (int) Math.max(64, u(readPtr(backend, ctxAddr + 4)) + 16)));
            if (buf != null) {
                line("  " + tag + ".bufBytes=" + hex(buf, 0, buf.length));
            }
            for (int i = 0; i < 12; i++) {
                long p = readPtr(backend, p8 + 8L * i);
                if (!valid(p)) continue;
                byte[] b = read(backend, p, 48);
                if (b != null) {
                    line("  " + tag + ".bufPtr[" + i + "]@0x" + Long.toHexString(p)
                            + " tag16=" + u16(b, 10) + " bytes=" + hex(b, 0, 40));
                }
            }
            byte[] d = read(backend, p16, 64);
            if (d != null) {
                line("  " + tag + ".descBytes=" + hex(d, 0, 64));
            }
        }

        private void dumpDescriptorArray(Backend backend, String tag, long arrayAddr, long count) {
            if (!valid(arrayAddr) || count <= 0) return;
            int n = (int) Math.min(count, 12);
            for (int i = 0; i < n; i++) {
                long p = readPtr(backend, arrayAddr + 8L * i);
                dumpDescriptor(backend, tag + "[" + i + "]", p);
            }
        }

        private void dumpDescriptor(Backend backend, String tag, long addr) {
            if (!valid(addr)) return;
            byte[] b = read(backend, addr, 40);
            if (b == null) return;
            long v0 = readPtr(backend, addr);
            int tag16 = u16(b, 10);
            int align16 = u16(b, 12);
            line("  " + tag + "@0x" + Long.toHexString(addr)
                    + " v0=0x" + Long.toHexString(v0)
                    + " tag16=" + tag16
                    + " align16=" + align16
                    + " bytes=" + hex(b, 0, 32));
        }

        private String regs(Backend backend, int n) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n; i++) {
                if (i > 0) sb.append(' ');
                sb.append('x').append(i).append("=0x")
                        .append(Long.toHexString(reg(backend, i)));
            }
            return sb.toString();
        }

        private long reg(Backend backend, int arm64Index) {
            try {
                return backend.reg_read(199 + arm64Index).longValue();
            } catch (Throwable t) {
                return 0L;
            }
        }

        private long u(long v) {
            return v & 0xffffffffL;
        }

        private boolean valid(long addr) {
            return addr >= 0x10000L && addr <= 0x100000000L;
        }

        private byte[] read(Backend backend, long addr, int len) {
            if (!valid(addr)) return null;
            try {
                return backend.mem_read(addr, len);
            } catch (Throwable t) {
                return null;
            }
        }

        private long readPtr(Backend backend, long addr) {
            byte[] b = read(backend, addr, 8);
            if (b == null || b.length < 8) return 0L;
            long v = 0;
            for (int i = 7; i >= 0; i--) {
                v = (v << 8) | (b[i] & 0xffL);
            }
            return v;
        }

        private int u16(byte[] b, int off) {
            return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
        }

        private String readCString(Backend backend, long addr, int max) {
            byte[] b = read(backend, addr, max);
            if (b == null) return null;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < b.length; i++) {
                int c = b[i] & 0xff;
                if (c == 0) return sb.toString();
                if (c < 0x20 || c > 0x7e) return null;
                sb.append((char) c);
            }
            return null;
        }

        private String quote(String s) {
            if (s == null) return "null";
            return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'";
        }

        private String hex(byte[] b, int from, int to) {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < to && i < b.length; i++) {
                sb.append(String.format("%02x ", b[i] & 0xff));
            }
            return sb.toString().trim();
        }

        private void line(String s) {
            lines.add(s);
            System.out.println(s);
        }

        void write(String file) {
            try {
                Files.write(Paths.get(file), lines, StandardCharsets.UTF_8);
                System.out.println("[SG_UVMDUMP] wrote " + file + " lines=" + lines.size());
            } catch (Throwable t) {
                System.out.println("[SG_UVMDUMP] write failed " + t);
            }
        }
    }
}

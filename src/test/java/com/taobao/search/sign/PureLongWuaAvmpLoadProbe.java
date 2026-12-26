package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 定位 0x41b40000 AVMP 数据段的基址指针、字符串偏移 immediate 表与读取 PC，
 * 追踪含 us-ummt/repEd 偏移的字节码段为何未被加载。
 */
public class PureLongWuaAvmpLoadProbe {
    static final String APP_KEY = "21646297";
    static final long SEG = 0x41b40000L;

    static byte[] le(long v, int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) ((v >>> (8 * i)) & 0xff);
        return b;
    }

    static List<Long> scan(Backend bk, byte[] nb, int max) {
        List<Long> out = new ArrayList<Long>();
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) {
                    if (mem[off + i] != nb[i]) { ok = false; break; }
                }
                if (ok) {
                    out.add(addr + off);
                    if (out.size() >= max) return out;
                }
            }
        }
        return out;
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        long base = engine.module().base;
        Backend bk = engine.emulator().getBackend();
        // 安装 AVMP 字节码区写监控（冷启动解密加载窗口，opt-in）
        final java.util.Set<String> wseen = new java.util.HashSet<String>();
        if (Boolean.getBoolean("avmp.trace.write")) {
        final int[] wcnt = {0};
        for (long[] r : new long[][]{{0x40c21000L, 0x40c23000L}, {0x4101f000L, 0x41021000L}, {0x41b40000L, 0x41b44000L}}) {
            final long lo = r[0], hi = r[1];
            bk.hook_add_new(new com.github.unidbg.arm.backend.WriteHook() {
                @Override public void hook(Backend b, long address, int size, long value, Object user) {
                    if (address < lo || address >= hi) return;
                    long pc = b.reg_read(260).longValue();
                    long lr = b.reg_read(2).longValue();
                    String key = "0x" + Long.toHexString(pc) + " lr=0x" + Long.toHexString(lr) + " @0x" + Long.toHexString(lo);
                    if (wseen.add(key) && wcnt[0]++ < 80) {
                        System.out.println("[AVMPLD] BCODE_WRITE pc=" + key + " addr=0x" + Long.toHexString(address)
                                + " size=" + size + " val=" + Long.toHexString(value));
                    }
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            }, lo, hi, "avmp_bcode");
        }
        }
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[AVMPLD] BASE miniLen=" + h.get("x-mini-wua").length());

        // 1. 段内字符串实际偏移（本轮）
        byte[] seg = bk.mem_read(SEG, 0x4000L);
        for (String s : new String[]{"cs", "us-ummt.alibaba.com", "repEd", "rmdata", "e1011", "gs_uri"}) {
            int p = 0;
            for (int k = 0; k < 3; k++) {
                int idx = new String(seg, StandardCharsets.ISO_8859_1).indexOf(s, p);
                if (idx < 0) break;
                System.out.println("[AVMPLD] SEGSTR " + s + " @seg+0x" + Integer.toHexString(idx));
                p = idx + 1;
            }
        }

        // 2. 指向段基址 0x41b40000 的 8 字节指针
        List<Long> ptrs = scan(bk, le(SEG, 8), 40);
        System.out.println("[AVMPLD] SEG_BASE_PTR count=" + ptrs.size());
        for (long a : ptrs) {
            byte[] ctxb = bk.mem_read(Math.max(0x40000000L, a - 16), 48);
            System.out.println("[AVMPLD] PTR @0x" + Long.toHexString(a) + " ctx=" + hex(ctxb));
        }

        // 3. 已加载字符串偏移 immediate（选择段内常见字符串偏移 cs=%d 等）
        int csOff = new String(seg, StandardCharsets.ISO_8859_1).indexOf("cs\0");
        System.out.println("[AVMPLD] csOff=0x" + Integer.toHexString(csOff));
        if (csOff > 0) {
            List<Long> offs = scan(bk, le(csOff, 4), 30);
            System.out.println("[AVMPLD] CS_OFF_IMM count=" + offs.size());
            for (long a : offs) {
                byte[] ctxb = bk.mem_read(Math.max(0x40000000L, a - 16), 64);
                System.out.println("[AVMPLD] IMM @0x" + Long.toHexString(a) + " ctx=" + hex(ctxb));
            }
        }

        // 3b. 扫描 AVMP 字节码中引用的段内字符串偏移分布（0x0b00..0x4000）
        int[] offHist = new int[0x4000];
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int p = 0; p + 4 <= mem.length; p++) {
                int v = (mem[p] & 0xff) | ((mem[p + 1] & 0xff) << 8)
                        | ((mem[p + 2] & 0xff) << 16) | ((mem[p + 3] & 0xff) << 24);
                // 只统计字符串起始偏移（前一个字节为 NUL，当前字节非 NUL）
                if (v >= 0x0b00 && v < 0x4000 && seg[v - 1] == 0 && seg[v] != 0) offHist[v]++;
            }
        }
        int clusters = 0;
        StringBuilder sb = new StringBuilder();
        for (int v = 0x0b00; v < 0x4000; v++) {
            if (offHist[v] > 0) {
                clusters++;
                sb.append("0x").append(Integer.toHexString(v)).append("(").append(offHist[v]).append(") ");
            }
        }
        System.out.println("[AVMPLD] REF_OFFSETS distinct=" + clusters + " " + sb);

        // 3c. 在已识别 AVMP 字节码区精确定位关键字符串偏移
        for (long[] r : new long[][]{{0x40c21000L, 0x40c23000L}, {0x4101f000L, 0x41021000L}}) {
            byte[] bc = bk.mem_read(r[0], (int) (r[1] - r[0]));
            for (int off : new int[]{0xb3c, 0x2f85, 0x1c17, 0x2f67, 0x2f7f, 0x3311, 0x3320}) {
                byte[] nb = le(off, 4);
                int c = 0;
                for (int p = 0; p + 4 <= bc.length; p++) {
                    if (bc[p] == nb[0] && bc[p + 1] == nb[1] && bc[p + 2] == nb[2] && bc[p + 3] == nb[3]) c++;
                }
                System.out.println("[AVMPLD] BCREG @0x" + Long.toHexString(r[0]) + " off=0x"
                        + Integer.toHexString(off) + " hits=" + c);
            }
        }

        // 4. 挂读监控到段基址指针槽，重跑 70102
        for (final long a : ptrs) {
            bk.hook_add_new(new ReadHook() {
                @Override public void hook(Backend b, long address, int size, Object user) {
                    if (address > a || address + size <= a) return;
                    long pc = b.reg_read(260).longValue();
                    long lr = b.reg_read(2).longValue();
                    System.out.println("[AVMPLD] PTRREAD slot=0x" + Long.toHexString(a)
                            + " size=" + size + " pc=0x" + Long.toHexString(pc)
                            + " lr=0x" + Long.toHexString(lr));
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            }, a, a + 8, "segptr");
        }
        Map<String, String> h2 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[AVMPLD] 70102#2 miniLen=" + h2.get("x-mini-wua").length());
        System.out.println("[AVMPLD] DONE");
    }
}

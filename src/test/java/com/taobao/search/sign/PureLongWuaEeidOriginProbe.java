package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 定位 SG_INNER_DATA_AVMP / SGSAFETOKEN_IN JSON 的构造 PC 与完整字段，
 * 检查 M1g eeid 在纯服务端冷启动窗口是否产生、由哪段 native 代码负责写入。
 */
public class PureLongWuaEeidOriginProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static final Set<String> seen = new HashSet<String>();
    static final int[] printed = {0};

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }

    static String readable(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static void dumpString(Backend bk, long addr, String tag) {
        byte[] buf = bk.mem_read(addr, Math.min(8192, 0x42400000L - addr > 8192 ? 8192 : (int) (0x42400000L - addr)));
        int end = 0;
        while (end < buf.length && buf[end] != 0) end++;
        String s = new String(buf, 0, end, StandardCharsets.ISO_8859_1);
        System.out.println("[EEID_ORIGIN] FULL " + tag + " @0x" + Long.toHexString(addr) + " len=" + end);
        System.out.println("[EEID_ORIGIN] " + s);
    }

    static void install(Backend bk, long lo, long hi, String tag) {
        bk.hook_add_new(new WriteHook() {
            @Override
            public void hook(Backend b, long address, int size, long value, Object user) {
                if (address < lo || address >= hi) return;
                long pc = b.reg_read(260).longValue();
                long lr = b.reg_read(2).longValue();
                String key = tag + " pc=" + Long.toHexString(pc - base) + " lr=" + Long.toHexString(lr - base);
                if (!seen.add(key)) return;
                if (printed[0]++ >= 60) return;
                System.out.println("[EEID_ORIGIN] WRITE " + key + " addr=0x" + Long.toHexString(address)
                        + " size=" + size + " val=" + Long.toHexString(value));
            }
            @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
            @Override public void detach() { }
        }, lo, hi, tag);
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
        base = engine.module().base;
        Backend bk = engine.emulator().getBackend();
        if (Boolean.getBoolean("eeid.trace.write")) {
            install(bk, 0x40c6f000L, 0x40c71000L, "inner_rck");
            install(bk, 0x4171b000L, 0x4171c800L, "sgtoken");
        }
        if (Boolean.getBoolean("eeid.pool.trace")) {
            final int[] pn = {0};
            bk.hook_add_new(new WriteHook() {
                @Override public void hook(Backend b, long address, int size, long value, Object user) {
                    if (address < 0x41b40000L || address >= 0x41b44000L) return;
                    if (pn[0]++ >= 40) return;
                    long pc = b.reg_read(260).longValue();
                    long lr = b.reg_read(2).longValue();
                    System.out.println("[EEID_POOLW] #" + pn[0] + " addr=0x" + Long.toHexString(address)
                            + " size=" + size + " val=" + Long.toHexString(value)
                            + " pc=so+0x" + Long.toHexString(pc - base)
                            + " lr=so+0x" + Long.toHexString(lr - base));
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            }, 0x41b40000L, 0x41b44000L, "eeid_pool");
        }
        String watchProp = System.getProperty("eeid.watch");
        if (watchProp != null) {
            final long w = Long.parseLong(watchProp.replaceFirst("(?i)^0x", ""), 16);
            bk.hook_add_new(new com.github.unidbg.arm.backend.ReadHook() {
                @Override public void hook(Backend b, long address, int size, Object user) {
                    if (address > w || address + size <= w) return;
                    long pc = b.reg_read(260).longValue();
                    long lr = b.reg_read(2).longValue();
                    System.out.println("[EEID_WATCH] read@0x" + Long.toHexString(address)
                            + " size=" + size + " pc=so+0x" + Long.toHexString(pc - base)
                            + " lr=so+0x" + Long.toHexString(lr - base));
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            }, w, w + 64, "eeid_watch");
        }
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[EEID_ORIGIN] miniLen=" + h.get("x-mini-wua").length());

        for (String needle : new String[]{"{\"rck\":", "{\"SGTMAGIC\":", "M1g", "a_11_201_", "eeid_"}) {
            byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
            int hits = 0;
            for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
                byte[] mem;
                try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                for (int off = 0; off + nb.length <= mem.length; off++) {
                    boolean ok = true;
                    for (int i = 0; i < nb.length; i++) {
                        if (mem[off + i] != nb[i]) { ok = false; break; }
                    }
                    if (!ok) continue;
                    hits++;
                    if (hits <= 3) {
                        long a = addr + off;
                        if (needle.startsWith("{")) {
                            dumpString(bk, a, needle);
                        } else if ("eeid_".equals(needle) && hits == 2) {
                            byte[] pool = bk.mem_read(a - 1536, 3072);
                            try {
                                Files.write(Paths.get("target/eeid-stringpool.bin"), pool);
                            } catch (Throwable ignored) { }
                            System.out.println("[EEID_ORIGIN] POOL @0x" + Long.toHexString(a - 1536) + " len=3072");
                            System.out.println("[EEID_ORIGIN] POOL=" + readable(pool));
                        } else {
                            int s = Math.max(0, off - 64);
                            System.out.println("[EEID_ORIGIN] HIT " + needle + " #" + hits + " @0x"
                                    + Long.toHexString(a) + " ctx=" + readable(new String(mem, s,
                                    Math.min(256, mem.length - s), StandardCharsets.ISO_8859_1).getBytes(StandardCharsets.ISO_8859_1)));
                        }
                    }
                }
            }
            System.out.println("[EEID_ORIGIN] COUNT " + needle + "=" + hits);
        }
        String ptrProp = System.getProperty("eeid.ptr.scan");
        if (ptrProp != null) {
            byte[] target = new byte[8];
            long tv = Long.parseLong(ptrProp.replaceFirst("(?i)^0x", ""), 16);
            for (int i = 0; i < 8; i++) target[i] = (byte) ((tv >>> (8 * i)) & 0xff);
            int hits = 0;
            for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
                byte[] mem;
                try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                for (int off = 0; off + 8 <= mem.length; off++) {
                    boolean ok = true;
                    for (int i = 0; i < 8; i++) if (mem[off + i] != target[i]) { ok = false; break; }
                    if (!ok) continue;
                    hits++;
                    if (hits <= 12) {
                        long a = addr + off;
                        byte[] pctx = bk.mem_read(Math.max(0x40000000L, a - 16), 48);
                        System.out.println("[EEID_PTR] #" + hits + " @0x" + Long.toHexString(a)
                                + " ctx=" + toHex(pctx));
                    }
                }
            }
            System.out.println("[EEID_PTR] total=" + hits + " target=0x" + Long.toHexString(tv));
        }
        String poolProp = System.getProperty("eeid.pool.addr");
        if (poolProp != null) {
            long poolAddr = Long.parseLong(poolProp.replaceFirst("(?i)^0x", ""), 16);
            byte[] pool = bk.mem_read(poolAddr - 4096, 8192);
            Files.write(Paths.get("target/eeid-stringpool-custom.txt"), pool);
            System.out.println("[EEID_ORIGIN] CUSTOM POOL @0x" + Long.toHexString(poolAddr - 4096) + " len=8192");
            System.out.println("[EEID_ORIGIN] CUSTOM=" + readable(pool));
        }
    }
}

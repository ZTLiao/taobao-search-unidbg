package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 精确定位 AVMP 字符串偏移在 guest 内存中的引用位置，
 * 验证 0x2f85(us-ummt) / 0x2f7f,0x1c17(repEd) / 0x2f67(gs_uri) / 0x2f77(eeid_%d)
 * 与 0x3311(rmdata) / 0x3318(e1011) 是否真被已加载字节码引用。
 */
public class PureLongWuaAvmpRefProbe {
    static final String APP_KEY = "21646297";
    static final long SEG = 0x41b40000L;

    static byte[] le(int v) {
        return new byte[]{(byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24)};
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
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[AVMPREF] miniLen=" + h.get("x-mini-wua").length());

        byte[] seg = bk.mem_read(SEG, 0x4000L);
        String segStr = new String(seg, StandardCharsets.ISO_8859_1);
        int[] keys = {0x1c17, 0x2f67, 0x2f77, 0x2f7f, 0x2f85, 0x3311, 0x3318, 0x331a, 0x331c, 0x3320, 0xb3c};
        for (int off : keys) {
            int e = off;
            while (e < seg.length && seg[e] != 0) e++;
            String s = new String(seg, off, e - off, StandardCharsets.ISO_8859_1);
            System.out.println("[AVMPREF] STR @seg+0x" + Integer.toHexString(off) + " = " + s);
        }
        // 字符串表 0x2f00..0x3400 全量转储
        StringBuilder all = new StringBuilder();
        int p = 0x2f00;
        while (p < 0x3400) {
            int st = p;
            while (p < 0x3400 && seg[p] != 0) p++;
            if (p > st) all.append("0x").append(Integer.toHexString(st)).append('=')
                    .append(new String(seg, st, p - st, StandardCharsets.ISO_8859_1)).append(" | ");
            p++;
        }
        System.out.println("[AVMPREF] TABLE " + all);

        for (int off : keys) {
            List<Long> hits = scan(bk, le(off), 24);
            System.out.println("[AVMPREF] IMM off=0x" + Integer.toHexString(off) + " hits=" + hits.size());
            for (long a : hits) {
                byte[] c = bk.mem_read(Math.max(0x40000000L, a - 8), 24);
                System.out.println("[AVMPREF]   @0x" + Long.toHexString(a) + " ctx=" + hex(c));
            }
        }
        System.out.println("[AVMPREF] DONE");
    }
}

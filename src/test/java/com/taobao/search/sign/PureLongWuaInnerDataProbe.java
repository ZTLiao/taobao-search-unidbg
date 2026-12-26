package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 对比不同 rootfs 下冷启动 init 解出的内层数据明文（SG_INNER_DATA_AVMP / SGSAFETOKEN_IN）。
 * 只做观测，不修改 guest。
 */
public class PureLongWuaInnerDataProbe {
    static final String APP_KEY = "21646297";
    static final String[] NEEDLES = {
            "009&2d09", "{\"rck\"", "sdfsd-0", "stid45-0", "SGTMAGIC", "M1g", "a_11_201_", "eeid"
    };

    static String readable(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[INNER_SIGN] miniLen=" + h.get("x-mini-wua").length());
        Backend b = engine.emulator().getBackend();

        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String n : NEEDLES) counts.put(n, 0);
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (String needle : NEEDLES) {
                byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
                for (int off = 0; off + nb.length <= mem.length; off++) {
                    boolean ok = true;
                    for (int i = 0; i < nb.length; i++) {
                        if (mem[off + i] != nb[i]) { ok = false; break; }
                    }
                    if (!ok) continue;
                    int c = counts.get(needle) + 1;
                    counts.put(needle, c);
                    if (c <= 3) {
                        int s = Math.max(0, off - 48);
                        int len = Math.min(320, mem.length - s);
                        System.out.println("[INNER_" + needle + "] #" + c + " @0x"
                                + Long.toHexString(addr + off) + " ctx=" + readable(
                                new String(mem, s, len, StandardCharsets.ISO_8859_1).getBytes(StandardCharsets.ISO_8859_1)));
                    }
                }
            }
        }
        System.out.println("[INNER_COUNT] " + counts);
    }
}

package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 核对纯服务端 0x14dca0 字符串追加流程中是否出现 M1g 明文（与真机 frida_m1g_stack.js 对照）。
 */
public class PureLongWuaM1gProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0, m1gHits = 0;
    static final Map<Integer, Integer> lenHist = new LinkedHashMap<Integer, Integer>();

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }
    static String ascii(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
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
        System.setProperty("unidbg.so-path", "samples/libsgmainso-6.8.260901.so");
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
        Backend b = engine.emulator().getBackend();
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 < 0 || w2 > 4096 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] buf = bk.mem_read(x1, Math.min(w2, 256));
                    seq++;
                    lenHist.put(w2, lenHist.getOrDefault(w2, 0) + 1);
                    String s = new String(buf, StandardCharsets.US_ASCII);
                    if (s.startsWith("M1g") || s.startsWith("a_11_201_M1g") || w2 == 112) {
                        m1gHits++;
                        if (m1gHits <= 20) {
                            System.out.println("[PM1G] #" + m1gHits + " len=" + w2 + " seq=" + seq
                                    + " HEX=" + hex(buf) + " ASC=" + ascii(buf));
                        }
                    }
                    if (w2 == 101 || w2 == 209 || w2 == 241 || w2 == 293) {
                        if (s.startsWith("a")) System.out.println("[PM1G] WUA len=" + w2 + " head=" + s.substring(0, Math.min(40, s.length())));
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dca0L, base + 0x14dca4L, "pm1g");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[PM1G] miniLen=" + r.get("x-mini-wua").length() + " seq=" + seq + " m1gHits=" + m1gHits);
        System.out.println("[PM1G] lenHist=" + lenHist);
    }
}

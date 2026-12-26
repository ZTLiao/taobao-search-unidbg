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
 * 纯服务端 0x161bdc blr x19 分发点参数对照（与真机 frida_br_x19.js 同格式）。
 */
public class PureLongWuaBrX19Probe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0;
    static final Map<String, Integer> hist = new LinkedHashMap<String, Integer>();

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
                    long x19 = bk.reg_read(Arm64Const.UC_ARM64_REG_X19).longValue();
                    String key = x19 >= base && x19 < base + 0x400000L
                            ? ("so+0x" + Long.toHexString(x19 - base)) : ("ext:" + Long.toHexString(x19));
                    hist.put(key, hist.getOrDefault(key, 0) + 1);
                    seq++;
                    if (seq > 40) return;
                    StringBuilder line = new StringBuilder();
                    for (int k = 0; k <= 5; k++) {
                        long a = bk.reg_read(Arm64Const.UC_ARM64_REG_X0 + k).longValue();
                        if (k > 0) line.append(' ');
                        if (a > 0x10000L && a < 0xc0000000L) {
                            try {
                                byte[] buf = bk.mem_read(a, 48);
                                line.append("x").append(k).append('=').append(hex(buf))
                                        .append('|').append(ascii(buf));
                            } catch (Throwable e) { line.append("x").append(k).append("=UNREADABLE"); }
                        } else line.append("x").append(k).append('=').append(Long.toHexString(a));
                    }
                    System.out.println("[BX19] #" + seq + " x19=" + key);
                    System.out.println("[BX19]   " + line);
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x161bdcL, base + 0x161be0L, "bx19");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[BX19] miniLen=" + r.get("x-mini-wua").length());
        System.out.println("[BX19] STATS seq=" + seq + " hist=" + hist);
    }
}

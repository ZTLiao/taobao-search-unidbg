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
import java.util.Map;

/**
 * 纯服务端 0x118ef0 AES-CBC 解密入口对照：真机在此用 key=cd09135f... 解密 128B 密文
 * a51a9bb4... 得到 112B M1g base64。检查纯服务端是否收到/解密同一条加密 eeid 记录。
 */
public class PureLongWua118Ef0Probe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0, m1gHits = 0;
    static long outPtr = 0;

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
                    seq++;
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    int x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    long x4 = bk.reg_read(Arm64Const.UC_ARM64_REG_X4).longValue();
                    int x5 = bk.reg_read(Arm64Const.UC_ARM64_REG_W5).intValue();
                    long x6 = bk.reg_read(Arm64Const.UC_ARM64_REG_X6).longValue();
                    outPtr = x6;
                    if (x5 == 128 || x5 == 0x80 || x1 == 20 || x5 == 96 || x5 == 144) {
                        byte[] key = bk.mem_read(x0, 20);
                        byte[] cipher = (x4 > 0x10000L && x4 < 0xc0000000L && x5 > 0 && x5 < 4096)
                                ? bk.mem_read(x4, Math.min(x5, 48)) : new byte[0];
                        System.out.println("[EP] #" + seq + " x1=" + x1 + " x5=" + x5
                                + " KEY=" + hex(key) + " CIPHER=" + hex(cipher));
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118ef0L, base + 0x118ef4L, "ep-in");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[EP] RESULT miniLen=" + r.get("x-mini-wua").length() + " seq=" + seq + " m1gHits=" + m1gHits);
    }
}

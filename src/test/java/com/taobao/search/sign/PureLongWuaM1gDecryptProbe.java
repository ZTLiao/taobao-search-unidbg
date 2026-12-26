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
import java.util.Arrays;
import java.util.Map;

/**
 * 纯服务端 0x118d18 -> 0x1175fc（PKCS#7 去填充解密输出）探针：
 * 真机此点首次解出 112B M1g base64。对照纯服务端同点输入/输出密文与长度。
 */
public class PureLongWuaM1gDecryptProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int decSeq = 0, m1gHits = 0;
    static long lastCipher = 0;
    static int lastLen = 0;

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
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    int w1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    if (w1 < 16 || w1 > 512 || x0 < 0x10000L || x0 > 0xc0000000L) return;
                    decSeq++;
                    lastCipher = x0; lastLen = w1;
                    byte[] c = bk.mem_read(x0, Math.min(w1, 48));
                    if (decSeq <= 20 || w1 == 112 || w1 == 128 || w1 == 96) {
                        System.out.println("[MD] DEC #" + decSeq + " len=" + w1 + " CIPHER=" + hex(c));
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118d18L, base + 0x118d1cL, "md-dec");

        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    int w0 = bk.reg_read(Arm64Const.UC_ARM64_REG_W0).intValue();
                    long x2 = bk.reg_read(Arm64Const.UC_ARM64_REG_X2).longValue();
                    if (w0 <= 0 || w0 > 512 || x2 < 0x10000L || x2 > 0xc0000000L) return;
                    byte[] out = bk.mem_read(x2, Math.min(w0, 128));
                    String a = ascii(out);
                    if (a.startsWith("M1g") || w0 == 112 || w0 == 82) {
                        m1gHits++;
                        System.out.println("[MD] OUT #" + m1gHits + " len=" + w0 + " ASC=" + a.substring(0, Math.min(64, a.length()))
                                + " HEX=" + hex(Arrays.copyOf(out, Math.min(24, out.length))));
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118d1cL, base + 0x118d20L, "md-out");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[MD] RESULT miniLen=" + r.get("x-mini-wua").length() + " decSeq=" + decSeq + " m1gHits=" + m1gHits);
    }
}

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
 * 纯服务端 0x14f118 base64 编码器入口：捕获 wua 明/密文原始输入长度与内容，
 * 用于定位 64B 短 wua 密文 -> 144B 长 wua 密文的加密点。
 */
public class PureLongWuaB64InputProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0;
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
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    int w1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    if (w1 < 16 || w1 > 4096 || x0 < 0x10000L || x0 > 0xc0000000L) return;
                    byte[] buf = bk.mem_read(x0, Math.min(w1, 256));
                    seq++;
                    lenHist.put(w1, lenHist.getOrDefault(w1, 0) + 1);
                    if (w1 == 74 || w1 == 64 || w1 == 80 || w1 == 82 || w1 == 144 || w1 == 154 || w1 == 168 || w1 == 208 || w1 == 218) {
                        System.out.println("[BIN] #" + seq + " len=" + w1 + " ptr=0x" + Long.toHexString(x0)
                                + " HEX=" + hex(buf) + " ASC=" + ascii(buf));
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14f118L, base + 0x14f11cL, "bin");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[BIN] miniLen=" + r.get("x-mini-wua").length() + " seq=" + seq);
        System.out.println("[BIN] lenHist=" + lenHist);
    }
}

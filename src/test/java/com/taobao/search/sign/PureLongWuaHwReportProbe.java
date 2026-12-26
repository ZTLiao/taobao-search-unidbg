package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 纯服务端定位 3116B 硬件信息上报的明文构造点。
 * 挂钩 SG_buffer_append (so+0x14dc40) 与 memcpy 叶子 (so+0x1ba910)，
 * 抓取 x2 >= 900 且含硬件 JSON 特征的缓冲，用于与服务端签发 eeid 的条件对照。
 */
public class PureLongWuaHwReportProbe {
    static final String APP_KEY = "21646297";
    static int hits = 0;

    static String readable(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static void installHook(Backend b, long base, long off, String tag) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (hits >= 30) return;
                try {
                    long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                    long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                    if (x2 < 900 || x2 > 8000 || x1 <= 0x10000L) return;
                    byte[] src = bk.mem_read(x1, (int) Math.min(x2, 4096));
                    String s = readable(src);
                    boolean interesting = s.contains("\"k\":") || s.contains("\"s\":")
                            || s.contains("ut-uf-factors") || s.contains("build")
                            || s.contains("ro.") || s.contains("model") || s.contains("\"dt\"");
                    if (!interesting) return;
                    hits++;
                    System.out.println("[HWPLAIN] #" + hits + " " + tag + " lr=so+0x"
                            + Long.toHexString(lr - base) + " dst=0x" + Long.toHexString(x0)
                            + " src=0x" + Long.toHexString(x1) + " len=" + x2);
                    System.out.println("[HWPLAIN_DATA] " + s.substring(0, Math.min(1400, s.length())));
                    if (hits <= 4) {
                        StringBuilder hex = new StringBuilder();
                        for (int i = 0; i < Math.min(160, src.length); i++) {
                            hex.append(String.format("%02x", src[i] & 0xff));
                        }
                        System.out.println("[HWPLAIN_HEX] " + hex);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, tag);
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
        com.taobao.search.jni.TaobaoJni.SG_NET_REQ_PROBE = (url, body) -> {
            if (body != null) {
                System.out.println("[HWREQ] url=" + url + " len=" + body.length);
                StringBuilder hx = new StringBuilder();
                for (int i = 0; i < Math.min(64, body.length); i++) hx.append(String.format("%02x", body[i] & 0xff));
                System.out.println("[HWREQ_HEX] " + hx);
                try { Files.write(Paths.get("target/pure-hw-report-body.bin"), body); } catch (Throwable ignore) { }
            }
        };
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        long base = engine.module().base;
        System.out.println("[HWPLAIN] base=0x" + Long.toHexString(base));
        Backend b = engine.emulator().getBackend();
        installHook(b, base, 0x14dc40L, "buf_append");
        installHook(b, base, 0x1ba910L, "memcpy_leaf");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[HWPLAIN] miniLen=" + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length())
                + " hits=" + hits);
    }
}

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

/** 检查纯服务端 guest 内 sub_E4C48(SHA-1) 的 177B 输入与 key20 输出是否与真机一致。 */
public class PureLongWuaGuestSha1Probe {
    static final String APP_KEY = "21646297";
    static long base;
    static int seq = 0;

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

        final UnHook[] uh = new UnHook[1];
        b.hook_add_new(new CodeHook() {
            @Override public void onAttach(UnHook h) { uh[0] = h; }
            @Override public void hook(Backend bk, long addr, int size, Object user) {
                long x0 = bk.reg_read(0).longValue();
                long x1 = bk.reg_read(1).longValue();
                long x2 = bk.reg_read(2).longValue();
                long x3 = bk.reg_read(3).longValue();
                if (x0 < 0x10000L || x1 < 0 || x1 > 4096) return;
                byte[] in = bk.mem_read(x0, (int) x1);
                String inHex = hex(in);
                if (!inHex.startsWith("00308189028181008406125f")) return;
                seq++;
                if (seq <= 12) {
                    String tail = inHex.length() > 282 ? inHex.substring(282) : "";
                    System.out.println("[GSH] #" + seq + " pc=so+0x" + Long.toHexString(addr - base)
                            + " x1=" + x1 + " x3=" + x3 + " tail=" + tail);
                }
                if (x2 > 0x10000L) {
                    try {
                        byte[] out = bk.mem_read(x2, 20);
                        System.out.println("[GSH]   OUT@" + Long.toHexString(x2) + "=" + hex(out));
                    } catch (Throwable ignore) {}
                }
            }
            @Override public void detach() { }
        }, base + 0xe4c48, base + 0xe4c48, "guest_sha1");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[GSH] RESULT miniLen=" + h.get("x-mini-wua").length() + " seq=" + seq);
    }
}

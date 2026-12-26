package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** 枚举冷启动全周期 SG native AES 密钥调度入口 so+0x118ef0 的全部 16B 密钥。 */
public class PureLongWuaHwAesKeyProbe {
    static final String APP_KEY = "21646297";
    static final Set<String> KEYS = new LinkedHashSet<String>();
    static int hits = 0;

    static void install(Backend b, long base) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (hits >= 600) return;
                try {
                    long x0 = bk.reg_read(199).longValue();
                    long x1 = bk.reg_read(200).longValue();
                    if (x1 != 16L || x0 <= 0x10000L) return;
                    byte[] k = bk.mem_read(x0, 16);
                    StringBuilder sb = new StringBuilder();
                    for (byte c : k) sb.append(String.format("%02x", c & 0xff));
                    hits++;
                    if (KEYS.add(sb.toString())) {
                        System.out.println("[AESKEY] #" + KEYS.size() + " so+0x118ef0 x0=0x"
                                + Long.toHexString(x0) + " key=" + sb + " hits=" + hits);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118ef0L, base + 0x118ef0L + 4L, "aeskey");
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
        long base = engine.module().base;
        install(engine.emulator().getBackend(), base);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[AESKEY] totalHits=" + hits + " uniq=" + KEYS.size()
                + " miniLen=" + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length()));
        StringBuilder out = new StringBuilder();
        for (String k : KEYS) out.append(k).append('\n');
        Files.write(Paths.get("target/sg-aes-keys.txt"), out.toString().getBytes(StandardCharsets.US_ASCII));
    }
}

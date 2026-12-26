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
 * 核对真机 70102 wua 回溯栈地址在纯服务端 70102 期间是否执行，定位长短 wua 分支。
 */
public class PureLongWuaStackDiffProbe {
    static final String APP_KEY = "21646297";
    static final long[] REAL_STACK = {
        0x14dca0L, 0x161be0L, 0x162e24L, 0x160c64L, 0x1626d4L, 0x161ad8L,
        0x16fa94L, 0x18f778L, 0x17282cL, 0x1708f4L, 0x15b778L, 0x15ba34L,
        0x160560L, 0x1b0968L, 0x1b0c84L
    };
    static final int[] HITS = new int[REAL_STACK.length];
    static long base;
    static boolean armed = false;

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
        CodeHook h = new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                int idx = ((Integer) user).intValue();
                HITS[idx]++;
                if (idx == 0) {
                    try {
                        long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                        int w2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_W2).intValue();
                        if (w2 >= 100 && w2 <= 300 && x1 > 0x10000L && x1 < 0xc0000000L) {
                            byte[] buf = bk.mem_read(x1, Math.min(w2, 12));
                            String s = new String(buf, StandardCharsets.US_ASCII);
                            if (s.startsWith("a")) System.out.println("[SDIFF] B64_HIT len=" + w2 + " head=" + s);
                        }
                    } catch (Throwable ignore) { }
                }
            }
            @Override public void onAttach(UnHook uh) { }
            @Override public void detach() { }
        };
        for (int i = 0; i < REAL_STACK.length; i++) {
            long off = REAL_STACK[i];
            b.hook_add_new(h, base + off, base + off + 4L, Integer.valueOf(i));
        }
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[SDIFF] miniLen=" + r.get("x-mini-wua").length());
        for (int i = 0; i < REAL_STACK.length; i++) {
            System.out.println("[SDIFF] so+0x" + Long.toHexString(REAL_STACK[i]) + " hits=" + HITS[i]);
        }
    }
}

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
 * 70102 阶段 x-mini-wua 正文生成点探针：挂钩文章标记的 x1 消费区与缓冲追加点，
 * 定位 64B 短正文 / 208B 长正文的分支与长度来源。
 */
public class PureLongWuaWuaBodyProbe {
    static final String APP_KEY = "21646297";
    static final long[] HOOKS = {0x11b7c8L, 0x11b888L, 0x11ba74L, 0x14dc40L, 0x1ba910L};
    static int total = 0;
    static final int[] perHook = new int[HOOKS.length];

    static String hex(byte[] b, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, b.length); i++) sb.append(String.format("%02x", b[i] & 0xff));
        return sb.toString();
    }

    static void install(Backend b, long base, final long off, final int idx) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (perHook[idx] >= 24) return;
                try {
                    long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                    long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                    if (off == 0x14dc40L || off == 0x1ba910L) {
                        if (x2 != 64 && x2 != 74 && x2 != 208 && x2 != 218 && x2 != 133 && x2 != 144 && x2 != 128) return;
                    }
                    total++;
                    perHook[idx]++;
                    String h0 = "", h1 = "";
                    if (x0 > 0x10000L) { try { h0 = hex(bk.mem_read(x0, 24), 24); } catch (Throwable ignore) {} }
                    if (x1 > 0x10000L) { try { h1 = hex(bk.mem_read(x1, 24), 24); } catch (Throwable ignore) {} }
                    System.out.println("[WUABODY] #" + total + " so+0x" + Long.toHexString(off)
                            + " lr=so+0x" + Long.toHexString(lr - base)
                            + " x0=0x" + Long.toHexString(x0) + "(" + h0 + ")"
                            + " x1=0x" + Long.toHexString(x1) + "(" + h1 + ")"
                            + " x2=" + x2);
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, "wuabody-" + Long.toHexString(off));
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
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        long base = engine.module().base;
        Backend b = engine.emulator().getBackend();
        for (int i = 0; i < HOOKS.length; i++) install(b, base, HOOKS[i], i);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        System.out.println("[WUABODY] ---- 70102 start ----");
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[WUABODY] miniLen=" + h.get("x-mini-wua").length() + " hits=" + total);
    }
}

package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 从 10101 初始化之前挂钩 so+0x1193b8 白盒分组派生封装，
 * 记录每次 16/24/32B 输入与返回输出，供真机同源集合差分。
 */
public class PureLongWuaKeyDerivProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static long lastOut, lastIn;
    static int lastLen;
    static long lastLr;
    static int seq = 0;
    static final Map<String, Integer> IN_HIST = new LinkedHashMap<String, Integer>();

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

    static void hook(Backend b, long off, boolean entry) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    if (entry) {
                        lastOut = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                        lastIn = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                        lastLen = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_W2).intValue();
                        lastLr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                    } else {
                        if (lastLen != 16 && lastLen != 24 && lastLen != 32) return;
                        if (lastIn < 0x10000L || lastIn > 0xc0000000L) return;
                        byte[] in = bk.mem_read(lastIn, lastLen);
                        String ih = hex(in);
                        Integer n = IN_HIST.get(ih);
                        IN_HIST.put(ih, n == null ? 1 : n + 1);
                        String oh = "";
                        if (lastOut > 0x10000L && lastOut < 0xc0000000L) {
                            try { oh = hex(bk.mem_read(lastOut, lastLen)); } catch (Throwable ignore) { }
                        }
                        seq++;
                        System.out.println("[KDERIV] #" + seq + " len=" + lastLen
                                + " lr=so+0x" + Long.toHexString(lastLr - base)
                                + " IN=" + ih + " | " + ascii(in) + " OUT=" + oh);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, entry ? "kd-in" : "kd-out");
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
        base = engine.module().base;
        Backend b = engine.emulator().getBackend();
        hook(b, 0x1193b8L, true);
        hook(b, 0x119cb4L, false);
        System.out.println("[KDERIV] ---- hooks installed ----");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[KDERIV] miniLen=" + h.get("x-mini-wua").length()
                + " calls=" + seq + " distinctIn=" + IN_HIST.size());
        for (Map.Entry<String, Integer> e : IN_HIST.entrySet())
            System.out.println("[KDERIV] HIST " + e.getValue() + " " + e.getKey());
    }
}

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
 * 挂钩 so+0x1193b8 白盒分组加密封装入口，dump 每次加密的明文输入(x1)、
 * 输出缓冲(x0)、长度(w2)与调用者 LR，从而还原 x-mini-wua 的加密前明文结构。
 */
public class PureLongWuaCipherInProbe {
    static final String APP_KEY = "21646297";
    static int hits = 0;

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

    static void install(Backend b, final long base) {
        long off = 0x1193b8L;
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_W2).intValue();
                    long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                    int len = w2 > 0 && w2 <= 512 ? w2 : 64;
                    String in = "", out = "", inA = "", outA = "";
                    if (x1 > 0x10000L && x1 < 0xc0000000L) {
                        byte[] ib = bk.mem_read(x1, len);
                        in = hex(ib);
                        inA = ascii(ib);
                    }
                    if (x0 > 0x10000L && x0 < 0xc0000000L) {
                        byte[] ob = bk.mem_read(x0, len);
                        out = hex(ob);
                        outA = ascii(ob);
                    }
                    System.out.println("[CIPIN] #" + (++hits) + " lr=so+0x" + Long.toHexString(lr - base)
                            + " w2=" + w2 + " x0=0x" + Long.toHexString(x0)
                            + " x1=0x" + Long.toHexString(x1));
                    System.out.println("[CIPIN]   IN  " + in + " | " + inA);
                    System.out.println("[CIPIN]   OUT " + out + " | " + outA);
                } catch (Throwable t) {
                    System.out.println("[CIPIN] ERR " + t);
                }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, "cipin");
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
        Backend b = engine.emulator().getBackend();
        install(b, base);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        System.out.println("[CIPIN] ---- 70102 start ----");
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[CIPIN] miniLen=" + h.get("x-mini-wua").length() + " hits=" + hits);
    }
}

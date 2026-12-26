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
 * 定位纯服务端 74B wua raw(10B 信封 + 64B AES 密文) 的 memcpy 产出点，
 * 为注入 80B M1g payload(5 AES 块) 生成 154B/209 字符长 wua 定位加密输入。
 */
public class PureLongWuaCipherProducerProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int pass = 1, seq = 0, hits = 0;
    static byte[] ct64;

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
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (address - base == 0x14dc40L) {
                        if (w2 != 74 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                        byte[] raw = bk.mem_read(x1, 74);
                        if (pass == 1) {
                            ct64 = Arrays.copyOfRange(raw, 10, 74);
                            System.out.println("[CPP] RAW74 env=" + hex(Arrays.copyOfRange(raw, 0, 10))
                                    + " ct64=" + hex(ct64));
                        } else {
                            System.out.println("[CPP] PASS2 RAW74 env=" + hex(Arrays.copyOfRange(raw, 0, 10))
                                    + " ct64=" + hex(Arrays.copyOfRange(raw, 10, 74)));
                        }
                        return;
                    }
                    // guest memcpy(x0=dst, x1=src, x2=len)
                    if (pass != 2 || ct64 == null || w2 < 64 || w2 > 4096) return;
                    if (x1 < 0x10000L || x1 > 0xc0000000L || x0 < 0x10000L || x0 > 0xc0000000L) return;
                    byte[] d = bk.mem_read(x0, w2);
                    byte[] s = bk.mem_read(x1, w2);
                    for (int off = 0; off + 64 <= w2; off += 16) {
                        if (Arrays.equals(ct64, Arrays.copyOfRange(d, off, off + 64))) {
                            hits++;
                            if (hits <= 10) System.out.println("[CPP] MEMCPY DST_HIT #" + hits
                                    + " len=" + w2 + " off=" + off + " dst=0x" + Long.toHexString(x0)
                                    + " src=0x" + Long.toHexString(x1)
                                    + " lr=so+0x" + Long.toHexString(bk.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue() - base));
                        }
                        if (Arrays.equals(ct64, Arrays.copyOfRange(s, off, off + 64))) {
                            hits++;
                            if (hits <= 10) System.out.println("[CPP] MEMCPY SRC_HIT #" + hits
                                    + " len=" + w2 + " off=" + off + " dst=0x" + Long.toHexString(x0)
                                    + " src=0x" + Long.toHexString(x1)
                                    + " lr=so+0x" + Long.toHexString(bk.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue() - base));
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "cpp-app");
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed || pass != 2 || ct64 == null) return;
                try {
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 < 64 || w2 > 4096 || x1 < 0x10000L || x1 > 0xc0000000L || x0 < 0x10000L || x0 > 0xc0000000L) return;
                    byte[] d = bk.mem_read(x0, w2);
                    byte[] s = bk.mem_read(x1, w2);
                    for (int off = 0; off + 64 <= w2; off += 16) {
                        if (Arrays.equals(ct64, Arrays.copyOfRange(d, off, off + 64)) ||
                            Arrays.equals(ct64, Arrays.copyOfRange(s, off, off + 64))) {
                            hits++;
                            if (hits <= 20) System.out.println("[CPP] MEMCPY" +
                                    (Arrays.equals(ct64, Arrays.copyOfRange(d, off, off + 64)) ? " DST" : " SRC") +
                                    " #" + hits + " len=" + w2 + " off=" + off + " dst=0x" + Long.toHexString(x0)
                                    + " src=0x" + Long.toHexString(x1)
                                    + " lr=so+0x" + Long.toHexString(bk.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue() - base));
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x1ba910L, base + 0x1ba914L, "cpp-memcpy");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[CPP] PASS1 miniLen=" + r.get("x-mini-wua").length());
        pass = 2;
        r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t + 1, ctx);
        System.out.println("[CPP] PASS2 miniLen=" + r.get("x-mini-wua").length() + " hits=" + hits);
        armed = false;
    }
}

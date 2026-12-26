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
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Map;

/**
 * 同一次 sign 内回溯 74B wua raw 的 64B 密文块来源（memcpy ring 匹配）。
 */
public class PureLongWuaCipherProducer2Probe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0, hits = 0;
    static final ArrayDeque<MemEvent> ring = new ArrayDeque<MemEvent>();

    static class MemEvent {
        long dst, src, lr; int len; byte[] data;
        MemEvent(long dst, long src, long lr, int len, byte[] data) {
            this.dst = dst; this.src = src; this.lr = lr; this.len = len; this.data = data;
        }
    }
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
                    if (w2 < 64 || w2 > 4096 || x1 < 0x10000L || x1 > 0xc0000000L || x0 < 0x10000L || x0 > 0xc0000000L) return;
                    byte[] d = bk.mem_read(x0, w2);
                    long lr = bk.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue() - base;
                    ring.addLast(new MemEvent(x0, x1, lr, w2, d));
                    if (ring.size() > 4000) ring.removeFirst();
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x1ba910L, base + 0x1ba914L, "cpp2-memcpy");
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 != 74 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] raw = bk.mem_read(x1, 74);
                    byte[] ct = Arrays.copyOfRange(raw, 10, 74);
                    seq++;
                    System.out.println("[CPP2] RAW74 #" + seq + " env=" + hex(Arrays.copyOfRange(raw, 0, 10))
                            + " ct64=" + hex(ct));
                    int matched = 0;
                    for (MemEvent e : ring) {
                        for (int off = 0; off + 64 <= e.len; off += 16) {
                            if (Arrays.equals(ct, Arrays.copyOfRange(e.data, off, off + 64))) {
                                hits++;
                                matched++;
                                if (hits <= 12) System.out.println("[CPP2] MATCH #" + hits
                                        + " memcpy len=" + e.len + " off=" + off
                                        + " dst=0x" + Long.toHexString(e.dst)
                                        + " src=0x" + Long.toHexString(e.src)
                                        + " lr=so+0x" + Long.toHexString(e.lr)
                                        + " tail=" + hex(Arrays.copyOfRange(e.data, off + 64, Math.min(e.len, off + 80))));
                            }
                        }
                    }
                    System.out.println("[CPP2] RAW74 #" + seq + " matched=" + matched);
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "cpp2-app");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[CPP2] miniLen=" + r.get("x-mini-wua").length() + " raw74=" + seq + " hits=" + hits);
    }
}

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
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * 受控注入：在纯服务端 0x14dc40 的 wua 暂存 strobj 上，按真机同位置注入 82B M1g raw(3358...)，
 * 观察 SG AVMP 是否据此把 101B 短 wua 推进到 209/241B 长 wua。
 */
public class PureLongWuaM1gInjectProbe {
    static final String APP_KEY = "21646297";
    static long base, guestM1g;
    static boolean armed = false;
    static int pass = 1, seq = 0, wuaStrobjCount = 0, injected = 0;
    static long wuaSt = 0;
    static final List<Long> strobjSeq = new ArrayList<Long>();
    static byte[] m1gRaw;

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
        String m1gB64 = new String(Files.readAllBytes(Paths.get("target/real-m1g-b64.txt")), StandardCharsets.US_ASCII).trim();
        m1gRaw = Base64.getDecoder().decode(m1gB64);
        System.out.println("[INJ] m1gRaw len=" + m1gRaw.length + " head=" + hex(m1gRaw));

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
        com.github.unidbg.memory.MemoryBlock blk = engine.emulator().getMemory().malloc(m1gRaw.length + 16, true);
        guestM1g = blk.getPointer().peer;
        engine.emulator().getBackend().mem_write(guestM1g, m1gRaw);

        Backend b = engine.emulator().getBackend();
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 < 0 || w2 > 4096 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] buf = bk.mem_read(x1, Math.min(w2, 256));
                    String s = new String(buf, StandardCharsets.US_ASCII);
                    seq++;
                    if (w2 == 101 && s.startsWith("a")) {
                        if (pass == 1) {
                            wuaSt = x0;
                            wuaStrobjCount = 0;
                            for (Long v : strobjSeq) if (v == wuaSt) wuaStrobjCount++;
                            System.out.println("[INJ] PASS1 wuaSt=0x" + Long.toHexString(wuaSt)
                                    + " priorAppendsToSt=" + wuaStrobjCount + " seq=" + seq);
                        } else {
                            System.out.println("[INJ] PASS2 WUA len=101 head=" + s.substring(0, 32)
                                    + " injected=" + injected + " seq=" + seq);
                        }
                    }
                    if (pass == 3 && wuaSt != 0 && injected == 0) {
                        int prior = 0;
                        for (Long v : strobjSeq) if (v == wuaSt) prior++;
                        if (prior == Math.max(0, wuaStrobjCount - 1)) {
                            bk.reg_write(Arm64Const.UC_ARM64_REG_X1, guestM1g);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_W2, m1gRaw.length);
                            injected++;
                            System.out.println("[INJ] INJECT at prior=" + prior + " target=" + wuaStrobjCount
                                    + " oldLen=" + w2 + " oldHead=" + s.substring(0, Math.min(24, s.length())));
                        }
                    }
                    strobjSeq.add(x0);
                    if (strobjSeq.size() > 200) strobjSeq.clear();
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "inj");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r1 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[INJ] PASS1 miniLen=" + r1.get("x-mini-wua").length());
        pass = 2; strobjSeq.clear(); injected = 0;
        Map<String, String> r2 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t + 1, ctx);
        System.out.println("[INJ] PASS2 miniLen=" + r2.get("x-mini-wua").length() + " injected=" + injected);
        pass = 3; strobjSeq.clear(); injected = 0;
        Map<String, String> r3 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t + 2, ctx);
        System.out.println("[INJ] PASS3 miniLen=" + r3.get("x-mini-wua").length() + " injected=" + injected);
        armed = false;
    }
}

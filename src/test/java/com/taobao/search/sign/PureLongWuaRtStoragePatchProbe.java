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
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 受控 A/B：把真机 1580B rt_storage base64 状态注入纯服务端 0x14e2ec 拷贝点，
 * 观察是否解锁 M1g 明文注入与长 x-mini-wua 分支。
 */
public class PureLongWuaRtStoragePatchProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int seq = 0, patched = 0, m1gHits = 0, raw82 = 0;
    static byte[] realBlob;
    static long guestBlob;
    static final Map<Integer, Integer> lenHist = new LinkedHashMap<Integer, Integer>();

    static String ascii(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String blobPath = System.getProperty("rt.blob", "target/real-b1580.b64");
        realBlob = new String(Files.readAllBytes(Paths.get(blobPath)), StandardCharsets.US_ASCII).trim().getBytes(StandardCharsets.US_ASCII);
        System.out.println("[RTP] blobLen=" + realBlob.length + " head=" + new String(realBlob, 0, 32, StandardCharsets.US_ASCII));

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
        com.github.unidbg.memory.MemoryBlock blk = engine.emulator().getMemory().malloc(realBlob.length + 16, true);
        guestBlob = blk.getPointer().peer;
        engine.emulator().getBackend().mem_write(guestBlob, realBlob);

        Backend b = engine.emulator().getBackend();
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    int w1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    if (w1 == 1516 || w1 == 1580) {
                        bk.reg_write(Arm64Const.UC_ARM64_REG_X0, guestBlob);
                        bk.reg_write(Arm64Const.UC_ARM64_REG_W1, realBlob.length);
                        patched++;
                        if (patched <= 5) System.out.println("[RTP] PATCH #" + patched + " oldLen=" + w1 + " newLen=" + realBlob.length);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14e2ecL, base + 0x14e2f0L, "rtp-src");

        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 < 0 || w2 > 8192 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] buf = bk.mem_read(x1, Math.min(w2, 256));
                    seq++;
                    lenHist.put(w2, lenHist.getOrDefault(w2, 0) + 1);
                    String s = new String(buf, StandardCharsets.US_ASCII);
                    if (w2 == 82 && buf.length >= 4 && buf[0] == 0x33 && buf[1] == 0x58) raw82++;
                    if (s.startsWith("M1g") || w2 == 112) {
                        m1gHits++;
                        if (m1gHits <= 10) System.out.println("[RTP] M1G #" + m1gHits + " len=" + w2 + " ASC=" + ascii(buf));
                    }
                    if ((w2 == 101 || w2 == 209 || w2 == 241 || w2 == 293) && s.startsWith("a"))
                        System.out.println("[RTP] WUA len=" + w2 + " head=" + s.substring(0, Math.min(40, s.length())));
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "rtp-app");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[RTP] miniLen=" + r.get("x-mini-wua").length() + " seq=" + seq
                + " patched=" + patched + " raw82=" + raw82 + " m1gHits=" + m1gHits);
        System.out.println("[RTP] lenHist=" + lenHist);
    }
}

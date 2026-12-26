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
 * 纯服务端 0x14dc40 入口与真机存储读取路径对照：
 * 检查是否出现 82B M1g raw(3358)、1580B base64 存储态，以及真机 1580B 回溯栈偏移是否执行。
 */
public class PureLongWuaM1gRawProbe {
    static final String APP_KEY = "21646297";
    static final long[] STORAGE_PATH = {
            0x14e338L, 0x145798L, 0x145484L, 0x64018L, 0x63fb0L,
            0x64f40L, 0x64f30L, 0x76628L, 0x10bf70L
    };
    static long base;
    static boolean armed = false;
    static int seq = 0, raw82 = 0, big = 0;
    static final Map<Long, Integer> pathHits = new LinkedHashMap<Long, Integer>();
    static final Map<Integer, Integer> lenHist = new LinkedHashMap<Integer, Integer>();
    static final Map<Long, Integer> x19Hist = new LinkedHashMap<Long, Integer>();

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
        for (long off : STORAGE_PATH) pathHits.put(off, 0);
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
                    if (w2 == 82 && buf.length >= 4 && buf[0] == 0x33 && buf[1] == 0x58) {
                        raw82++;
                        if (raw82 <= 20) System.out.println("[PMR] RAW82 #" + raw82 + " seq=" + seq + " HEX=" + hex(buf));
                    }
                    if (w2 == 1580 || w2 == 1516 || w2 == 1184 || w2 == 172) {
                        byte[] full = bk.mem_read(x1, w2);
                        big++;
                        if (big <= 12) System.out.println("[PMR] BIG #" + big + " len=" + w2 + " seq=" + seq
                                + " ASC=" + ascii(full) + " HEX=" + hex(full));
                    }
                    if (w2 == 112 && s.startsWith("M1g")) {
                        System.out.println("[PMR] M1G112 #" + seq + " ASC=" + s);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "pmr");
        for (long off : STORAGE_PATH) {
            b.hook_add_new(new CodeHook() {
                @Override public void hook(Backend bk, long address, int size, Object user) {
                    if (!armed) return;
                    long off = address - base;
                    if (pathHits.containsKey(off)) pathHits.put(off, pathHits.get(off) + 1);
                }
                @Override public void onAttach(UnHook h) { }
                @Override public void detach() { }
            }, base + off, base + off + 4L, "pmr-path");
        }
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                long fn = bk.reg_read(Arm64Const.UC_ARM64_REG_X19).longValue() - base;
                x19Hist.put(fn, x19Hist.getOrDefault(fn, 0) + 1);
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x161bdcL, base + 0x161be0L, "pmr-x19");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[PMR] miniLen=" + r.get("x-mini-wua").length() + " seq=" + seq
                + " raw82=" + raw82 + " big=" + big);
        System.out.println("[PMR] pathHits=" + pathHits);
        System.out.println("[PMR] lenHist=" + lenHist);
        System.out.println("[PMR] x19Hist=" + x19Hist);
    }
}

package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 用 Unicorn WriteHook 定位直接写入 74B wua raw 中 64B 密文的指令地址。
 */
public class PureLongWuaCipherWriterProbe {
    static final String APP_KEY = "21646297";
    static long base, rawPtr = 0;
    static boolean armed = false;
    static int pass = 1, seq = 0;
    static byte[] ct64;
    static final Map<Long, Integer> writers = new LinkedHashMap<Long, Integer>();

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
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 != 74 || x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] raw = bk.mem_read(x1, 74);
                    seq++;
                    if (pass == 1 && rawPtr == 0) {
                        rawPtr = x1;
                        ct64 = Arrays.copyOfRange(raw, 10, 74);
                        System.out.println("[CWP] PASS1 rawPtr=0x" + Long.toHexString(rawPtr)
                                + " env=" + hex(Arrays.copyOfRange(raw, 0, 10)) + " ct64=" + hex(ct64));
                    } else if (pass == 2) {
                        System.out.println("[CWP] PASS2 RAW74 #" + seq + " ptr=0x" + Long.toHexString(x1)
                                + " ct64=" + hex(Arrays.copyOfRange(raw, 10, 74))
                                + " matchPass1=" + Arrays.equals(ct64, Arrays.copyOfRange(raw, 10, 74)));
                        System.out.println("[CWP] WRITERS=" + writers);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "cwp-app");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[CWP] PASS1 miniLen=" + r.get("x-mini-wua").length());
        pass = 2;
        b.hook_add_new(new WriteHook() {
            @Override public void hook(Backend bk, long address, int size, long value, Object user) {
                if (address >= rawPtr + 10 && address < rawPtr + 74) {
                    long pc = bk.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue() - base;
                    writers.put(pc, writers.getOrDefault(pc, 0) + 1);
                }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, rawPtr + 10, rawPtr + 74, "cwp-write");
        r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t + 1, ctx);
        System.out.println("[CWP] PASS2 miniLen=" + r.get("x-mini-wua").length());
        System.out.println("[CWP] WRITERS_FINAL=" + writers);
        armed = false;
    }
}

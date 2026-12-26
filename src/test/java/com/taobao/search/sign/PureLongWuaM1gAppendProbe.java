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
import java.util.Base64;
import java.util.Map;

/**
 * 纯服务端受控 A/B：在 0x14dc40 的 wua raw(74B) 与 wua b64(101B) 追加点，
 * 把 82B M1g(3358+80B payload) 的 80B 拼到 74B raw 尾部 -> 154B raw / 209B wua，
 * 让 SecurityGuardEngine 正常计算 x-sign(c434)/x-sgext/x-gst，验证网关是否接受。
 */
public class PureLongWuaM1gAppendProbe {
    static final String APP_KEY = "21646297";
    static long base, guestRaw154, guestWua209;
    static boolean armed = false;
    static int rawPatched = 0, b64Patched = 0;
    static byte[] raw154, wua209;

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String m1gB64 = new String(Files.readAllBytes(Paths.get("target/real-m1g-b64.txt")), StandardCharsets.US_ASCII).trim();
        byte[] m1gRaw = Base64.getDecoder().decode(m1gB64);
        byte[] p80 = Arrays.copyOfRange(m1gRaw, 2, 82);
        System.out.println("[APP] m1gRaw=" + m1gRaw.length + " p80=" + p80.length + " head=" + hex(Arrays.copyOfRange(p80, 0, 16)));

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
        com.github.unidbg.memory.MemoryBlock b1 = engine.emulator().getMemory().malloc(512, true);
        com.github.unidbg.memory.MemoryBlock b2 = engine.emulator().getMemory().malloc(512, true);
        guestRaw154 = b1.getPointer().peer;
        guestWua209 = b2.getPointer().peer;

        Backend b = engine.emulator().getBackend();
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (x1 < 0x10000L || x1 > 0xc0000000L) return;
                    if (w2 == 74) {
                        byte[] raw = bk.mem_read(x1, 74);
                        if (raw.length == 74 && raw[1] == 0x04) {
                            raw154 = new byte[154];
                            System.arraycopy(raw, 0, raw154, 0, 74);
                            System.arraycopy(p80, 0, raw154, 74, 80);
                            bk.mem_write(guestRaw154, raw154);
                            wua209 = ("a" + Base64.getEncoder().encodeToString(raw154)).getBytes(StandardCharsets.US_ASCII);
                            bk.mem_write(guestWua209, wua209);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_X1, guestRaw154);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_W2, 154);
                            rawPatched++;
                            if (rawPatched <= 2) System.out.println("[APP] PATCH RAW74 env=" + hex(Arrays.copyOfRange(raw, 0, 10))
                                    + " -> 154B wuaLen=" + wua209.length);
                        }
                    } else if (w2 == 101 && wua209 != null) {
                        byte[] head = bk.mem_read(x1, 4);
                        if (head[0] == 'a') {
                            bk.reg_write(Arm64Const.UC_ARM64_REG_X1, guestWua209);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_W2, wua209.length);
                            b64Patched++;
                            if (b64Patched <= 2) System.out.println("[APP] PATCH B64 101 -> " + wua209.length);
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "app");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        String wua = r.get("x-mini-wua");
        System.out.println("[APP] RESULT miniLen=" + (wua == null ? -1 : wua.length())
                + " rawPatched=" + rawPatched + " b64Patched=" + b64Patched
                + " xSignLen=" + (r.get("x-sign") == null ? -1 : r.get("x-sign").length()));
        if (wua != null) {
            Files.write(Paths.get("target/pure-injected-long-wua.txt"), wua.getBytes(StandardCharsets.US_ASCII));
            System.out.println("[APP] WUA=" + wua);
            String trace = String.format("%08x", (int) (System.nanoTime() & 0xffffffffL));
            JSONObject out = new JSONObject(true);
            out.put("api", "mtop.alibaba.havana.login.smssend");
            out.put("v", "1.0");
            out.put("t", String.valueOf(t));
            out.put("data", data);
            out.put("utdid", profile.getString("utdid"));
            out.put("deviceId", profile.getString("deviceId"));
            out.put("umt", profile.getString("umt"));
            out.put("ttid", profile.getString("ttid"));
            out.put("x-c-traceid", trace);
            out.put("x-falco-id", trace);
            out.put("x-sign", r.get("x-sign"));
            out.put("x-sgext", r.get("x-sgext"));
            out.put("x-mini-wua", wua);
            out.put("x-gst", r.get("x-gst"));
            out.put("x-umt", r.get("x-umt"));
            out.put("sgextCount", "0x14");
            Files.write(Paths.get("target/pure-server-sign-injected.json"),
                    out.toJSONString().getBytes(StandardCharsets.UTF_8));
            System.out.println("[APP] SIGN_JSON written");
        }
    }
}

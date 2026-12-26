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
 * 受控 A/B：真机 0x14dee0 在 w3=29 的同一 AVMP opcode 上 clone 112B/82B M1g 字符串；
 * 纯服务端相同 opcode 位置 clone 的是 141B RSA 公钥。把 141B 源字符串对象原地替换为
 * 112B M1g base64 / 82B M1g raw，观察 AVMP 是否自行产出 209/241/293B 长 wua。
 */
public class PureLongWuaM1gSlotProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int slot141 = 0, patched = 0;
    static byte[] b112, b82;
    static String mode = "alt";
    static final int[] REAL_PATTERN = {112, 112, 82, 145, 145, 141, 141, 141, 141, 141, 141, 141, 141, 141, 141};

    static String ascii(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static int read32(Backend bk, long addr) throws Exception {
        byte[] x = bk.mem_read(addr, 4);
        return (x[0] & 0xff) | ((x[1] & 0xff) << 8) | ((x[2] & 0xff) << 16) | ((x[3] & 0xff) << 24);
    }
    static long read64(Backend bk, long addr) throws Exception {
        byte[] x = bk.mem_read(addr, 8);
        long v = 0;
        for (int i = 0; i < 8; i++) v |= ((long) x[i] & 0xffL) << (8 * i);
        return v;
    }
    static void write32(Backend bk, long addr, int v) throws Exception {
        bk.mem_write(addr, new byte[]{(byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24)});
    }

    public static void main(String[] args) throws Exception {
        String m1gB64 = new String(Files.readAllBytes(Paths.get("target/real-m1g-b64.txt")), StandardCharsets.US_ASCII).trim();
        b112 = m1gB64.getBytes(StandardCharsets.US_ASCII);
        b82 = Base64.getDecoder().decode(m1gB64);
        mode = System.getProperty("slot.mode", "alt");
        System.out.println("[SP] mode=" + mode + " b112=" + b112.length + " b82=" + b82.length);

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
                    if (x0 < 0x10000L || x0 > 0xc0000000L) return;
                    int len = read32(bk, x0 + 8);
                    if (len != 141) return;
                    long ptr = read64(bk, x0);
                    if (ptr < 0x10000L || ptr > 0xc0000000L) return;
                    byte[] head = bk.mem_read(ptr, 4);
                    if (head[0] != 0x00 || head[1] != 0x30) return; // 仅命中 DER RSA key 槽
                    int idx = slot141++;
                    int want;
                    if ("112".equals(mode)) want = 112;
                    else if ("82".equals(mode)) want = 82;
                    else if ("real".equals(mode)) want = idx < REAL_PATTERN.length ? REAL_PATTERN[idx] : 141;
                    else want = (idx % 2 == 0) ? 112 : 82;
                    if (want == 141) return;
                    byte[] payload = (want == 112) ? b112 : b82;
                    bk.mem_write(ptr, Arrays.copyOf(payload, 141));
                    write32(bk, x0 + 8, want);
                    patched++;
                    if (patched <= 12) System.out.println("[SP] PATCH #" + idx + " 141->" + want);
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dee0L, base + 0x14dee4L, "sp");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        String wua = r.get("x-mini-wua");
        System.out.println("[SP] RESULT mode=" + mode + " slot141=" + slot141 + " patched=" + patched
                + " miniLen=" + (wua == null ? -1 : wua.length()) + " xSignLen=" + (r.get("x-sign") == null ? -1 : r.get("x-sign").length()));
        if (wua != null) {
            Files.write(Paths.get("target/sp-" + mode + "-wua.txt"), wua.getBytes(StandardCharsets.US_ASCII));
            System.out.println("[SP] WUA=" + wua);
        }
    }
}

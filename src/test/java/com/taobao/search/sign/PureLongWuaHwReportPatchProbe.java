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
 * 在 5064B 硬件上报明文进入压缩/加密前做等长补丁，A/B 服务端硬件评分与 eeid 签发条件。
 * 仅用于纯服务端冷启动输入态实验，不依赖真机运行态。
 */
public class PureLongWuaHwReportPatchProbe {
    static final String APP_KEY = "21646297";
    static boolean patched = false;
    static String patchModel = System.getProperty("hw.patch.model", "");
    static String patchBrand = System.getProperty("hw.patch.brand", "");
    static String patchCsKey = System.getProperty("hw.patch.cs.key", "");
    static String patchCsVal = System.getProperty("hw.patch.cs.val", "");

    static void install(Backend b, long base, long off, String tag) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (patched) return;
                try {
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                    if (x2 != 5064 || x1 <= 0x10000L) return;
                    byte[] buf = bk.mem_read(x1, (int) x2);
                    String s = new String(buf, StandardCharsets.UTF_8);
                    if (!s.startsWith("{\"bi\":{\"nv\":\"3.0\"")) return;
                    String orig = s;
                    if (!patchModel.isEmpty()) {
                        String needle = "\"model\":\"Pixel 4 XL\"";
                        String repl = "\"model\":\"" + patchModel + "\"";
                        if (repl.length() != needle.length()) throw new IllegalStateException("model length mismatch");
                        s = s.replace(needle, repl);
                    }
                    if (!patchBrand.isEmpty()) {
                        String needle = "\"brand\":\"google\"";
                        String repl = "\"brand\":\"" + patchBrand + "\"";
                        if (repl.length() != needle.length()) throw new IllegalStateException("brand length mismatch");
                        s = s.replace(needle, repl);
                    }
                    if (!patchCsKey.isEmpty() && !patchCsVal.isEmpty()) {
                        String needle = "\"" + patchCsKey + "\":";
                        int idx = s.indexOf(needle);
                        if (idx >= 0) {
                            int st = idx + needle.length();
                            int en = st;
                            while (en < s.length() && Character.isDigit(s.charAt(en))) en++;
                            String oldVal = s.substring(st, en);
                            if (patchCsVal.length() != oldVal.length()) throw new IllegalStateException("cs length mismatch");
                            s = s.substring(0, st) + patchCsVal + s.substring(en);
                            System.out.println("[HWPATCH] cs." + patchCsKey + ": " + oldVal + " -> " + patchCsVal);
                        }
                    }
                    if (s.length() != orig.length()) throw new IllegalStateException("plain length mismatch");
                    if (!s.equals(orig)) {
                        bk.mem_write(x1, s.getBytes(StandardCharsets.UTF_8));
                        System.out.println("[HWPATCH] applied at " + tag + " src=0x" + Long.toHexString(x1)
                                + " model=" + patchModel + " brand=" + patchBrand);
                    }
                    patched = true;
                } catch (Throwable t) {
                    System.out.println("[HWPATCH] ERR " + t);
                    patched = true;
                }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, tag);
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
        install(b, base, 0x14dc40L, "buf_append");
        install(b, base, 0x1ba910L, "memcpy_leaf");
        com.taobao.search.jni.TaobaoJni.SG_NET_REQ_PROBE = (url, body) -> {
            if (body != null) System.out.println("[HWPATCH] SEND url=" + url + " len=" + body.length
                    + " head=" + new String(body, 0, Math.min(40, body.length), StandardCharsets.US_ASCII));
        };
        com.taobao.search.jni.TaobaoJni.SG_NET_RESP_PROBE = (url, resp) -> {
            System.out.println("[HWPATCH] RESP url=" + url + " len=" + resp.length()
                    + " body=" + resp.substring(0, Math.min(200, resp.length())));
        };
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[HWPATCH] patched=" + patched
                + " miniLen=" + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length()));
    }
}

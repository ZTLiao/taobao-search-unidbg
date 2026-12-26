package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 受控 A/B：在 guest 内存中定位 {"api_max":33,"switch":{...}} 本地开关表，
 * 逐项翻转开关后重跑 70102，观察 miniLen 与网络请求是否变化。
 */
public class PureLongWuaSwitchPatchProbe {
    static final String APP_KEY = "21646297";

    static long findSwitch(Backend bk, String needle) {
        byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) {
                    if (mem[off + i] != nb[i]) { ok = false; break; }
                }
                if (ok) return addr + off;
            }
        }
        return -1;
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
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> base = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[SWPATCH] BASE miniLen=" + base.get("x-mini-wua").length());

        long sw = findSwitch(bk, "{\"api_max\":33,\"switch\":");
        System.out.println("[SWPATCH] SWITCH @0x" + Long.toHexString(sw));
        if (sw < 0) return;
        byte[] raw = bk.mem_read(sw, 1024);
        int end = 0;
        while (end < raw.length && raw[end] != '}') end++;
        String origJson = new String(raw, 0, end + 1, StandardCharsets.US_ASCII);
        System.out.println("[SWPATCH] JSON=" + origJson);

        String[] keys = System.getProperty("swpatch.keys",
                "reidm,r_1_1,r_10_5,r_1_16,gtdaop,gpsd,fdaop,pni,ctv,ush,uti,rc,r_8_7,r_66_2,r_66_3,sg029_1,sg029_0,ur,sgkveeid,ubw_on,wuamod")
                .split(",");
        for (String key : keys) {
            String pat = "\"" + key + "\":";
            int p = origJson.indexOf(pat);
            if (p < 0) continue;
            int vp = p + pat.length();
            if (vp >= origJson.length()) continue;
            char old = origJson.charAt(vp);
            char now = (old == '0') ? '1' : '0';
            bk.mem_write(sw + vp, new byte[]{(byte) now});
            Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
            System.out.println("[SWPATCH] " + key + " " + old + "->" + now
                    + " miniLen=" + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length())
                    + " gstLen=" + (h.get("x-gst") == null ? -1 : h.get("x-gst").length()));
            bk.mem_write(sw + vp, new byte[]{(byte) old});
        }
        System.out.println("[SWPATCH] DONE");
    }
}

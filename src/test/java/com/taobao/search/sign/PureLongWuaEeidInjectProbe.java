package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 受控 A/B：通过 SG dynamic data store (10502/5/LString) 注入 eeid/sdfsd 键，
 * 检查 70102 是否从 101B 短 wua 切到 293B 长 wua。
 *
 * 仅用于判定「缺的是 SG_INNER_DATA 中的 eeid 键」还是「还缺其它 native 态」。
 */
public class PureLongWuaEeidInjectProbe {
    static final String APP_KEY = "21646297";

    static String eeidValue() throws Exception {
        String custom = System.getProperty("eeid.inject.value", "");
        if (!custom.isEmpty()) return custom;
        JSONObject j = JSON.parseObject(new String(
                Files.readAllBytes(Paths.get("config/pure-long-wua-state.json")), StandardCharsets.UTF_8));
        return j.getString("eeid");
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));
        String eeid = eeidValue();
        String inner = eeid.replace("a_11_201_", "").replace("_0_uc1-0-0-0", "");
        System.out.println("[INJECT] eeidLen=" + eeid.length() + " innerLen=" + inner.length()
                + " head=" + eeid.substring(0, Math.min(24, eeid.length())));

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

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);

        String[] keys = System.getProperty("eeid.inject.keys",
                "sdfsd,sdfsd-0,eeid_0,eeid_1,eeid,rt_undef_key0,stid45-0").split(",");
        String[] vals = System.getProperty("eeid.inject.values", "eeid,inner").split(",");

        // 先跑一次基线
        Map<String, String> base = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[INJECT] BASE miniLen="
                + (base.get("x-mini-wua") == null ? -1 : base.get("x-mini-wua").length())
                + " gstLen=" + (base.get("x-gst") == null ? -1 : base.get("x-gst").length()));

        for (String key : keys) {
            for (String vkind : vals) {
                String val = "inner".equals(vkind) ? inner : eeid;
                Object r = engine.putDynamicString(key, val);
                Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
                int mini = h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length();
                int m1g = 0;
                if (Boolean.getBoolean("eeid.inject.scan")) {
                    byte[] nb = "M1g".getBytes(StandardCharsets.US_ASCII);
                    com.github.unidbg.arm.backend.Backend bk = engine.emulator().getBackend();
                    for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
                        byte[] mem;
                        try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                        for (int off = 0; off + nb.length <= mem.length; off++) {
                            if (mem[off] == nb[0] && mem[off + 1] == nb[1] && mem[off + 2] == nb[2]) m1g++;
                        }
                    }
                }
                System.out.println("[INJECT] key=" + key + " val=" + vkind + " ret=" + r
                        + " miniLen=" + mini + " M1g=" + m1g
                        + " gstLen=" + (h.get("x-gst") == null ? -1 : h.get("x-gst").length()));
                if (mini > 101) {
                    System.out.println("[INJECT] *** SWITCHED TO LONG WUA *** key=" + key + " val=" + vkind);
                    System.out.println("[INJECT] x-mini-wua=" + h.get("x-mini-wua"));
                    System.out.println("[INJECT] x-gst=" + h.get("x-gst"));
                    Files.write(Paths.get("target/inject-long-wua.txt"), h.get("x-mini-wua").getBytes(StandardCharsets.US_ASCII));
                    return;
                }
            }
        }
        System.out.println("[INJECT] DONE: no switch to long wua");
    }
}

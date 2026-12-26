package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 纯服务端受控 A/B：在 SG native 生成 3116B 硬件上报体之后、真实 POST 之前，
 * 用离线重加密的等长 body 替换发出，观察 ynuf ck / mum dt 与 70102 x-mini-wua 长度。
 * 与 PureLongWuaHwReportPatchProbe 的区别：本探针不改动 guest 内存，
 * 只替换网络层出包，排除 native 内部缓存对明文补丁的幂等覆盖。
 */
public class PureLongWuaHwBodyOverrideProbe {
    static final String APP_KEY = "21646297";

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        String overrideFile = System.getProperty("hw.override.file", "");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        byte[] overrideBody = overrideFile.isEmpty() ? null : Files.readAllBytes(Paths.get(overrideFile));
        System.out.println("[WHOVER] overrideFile=" + overrideFile
                + " len=" + (overrideBody == null ? -1 : overrideBody.length));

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

        final int[] reqSeq = {0};
        com.taobao.search.jni.TaobaoJni.SG_NET_REQ_PROBE = (url, body) -> {
            if (body == null) return;
            int idx = reqSeq[0]++;
            if (Boolean.getBoolean("hw.dump.net")) {
                try {
                    Files.createDirectories(Paths.get("target/sg-net-dump"));
                    Files.write(Paths.get("target/sg-net-dump/req-" + idx + ".bin"), body);
                    Files.write(Paths.get("target/sg-net-dump/req-" + idx + ".url"), url.getBytes(StandardCharsets.UTF_8));
                } catch (Throwable ignored) { }
            }
            System.out.println("[WHOVER] SEND #" + idx + " url=" + url + " len=" + body.length
                    + " head=" + new String(body, 0, Math.min(40, body.length), StandardCharsets.US_ASCII));
        };
        com.taobao.search.jni.TaobaoJni.SG_NET_RESP_PROBE = (url, resp) -> {
            System.out.println("[WHOVER] RESP url=" + url + " len=" + resp.length()
                    + " body=" + resp);
        };
        if (overrideBody != null) {
            com.taobao.search.jni.TaobaoJni.SG_NET_REQ_OVERRIDE = body -> overrideBody;
        } else {
            com.taobao.search.jni.TaobaoJni.SG_NET_REQ_OVERRIDE = null;
        }

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[WHOVER] RESULT miniLen="
                + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length())
                + " gstLen=" + (h.get("x-gst") == null ? -1 : h.get("x-gst").length())
                + " umtLen=" + (h.get("x-umt") == null ? -1 : h.get("x-umt").length()));
    }
}

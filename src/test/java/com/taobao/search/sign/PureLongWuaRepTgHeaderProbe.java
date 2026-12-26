package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * 对照真机 repTg.json 请求头/请求体，定位完整 19KB dt 的触发条件。
 * -Drt.override=none|headers|body|both
 */
public class PureLongWuaRepTgHeaderProbe {
    static final String APP_KEY = "21646297";

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));
        String mode = System.getProperty("rt.override", "none");

        JSONObject realHdr = JSON.parseObject(new String(Files.readAllBytes(Paths.get("target/real-reptg-headers.json")), StandardCharsets.UTF_8));
        final byte[] realBody = Files.readAllBytes(Paths.get("target/real-reptg-body.txt"));

        TaobaoJni.SG_NET_HEADER_PROBE = (url, hdr) -> {
            if (url.contains("repTg") || url.contains("repTd") || url.contains("ynuf")) {
                System.out.println("[RTH] URL=" + url);
                System.out.println("[RTH] HDR=" + (hdr == null ? "null" : hdr.toString()));
            }
        };
        if (mode.contains("headers") || mode.contains("both")) {
            TaobaoJni.SG_NET_HEADER_OVERRIDE = url -> {
                if (!url.contains("repTg.json")) return null;
                Map<String, String> m = new HashMap<String, String>();
                for (String k : realHdr.keySet()) {
                    if (k.equalsIgnoreCase("Host") || k.equalsIgnoreCase("Content-Length")
                            || k.equalsIgnoreCase("Connection")) continue;
                    m.put(k, realHdr.getString(k));
                }
                return m;
            };
        }
        if (mode.contains("body") || mode.contains("both")) {
            TaobaoJni.SG_NET_REQ_OVERRIDE = body -> realBody;
        }
        TaobaoJni.SG_NET_RESP_PROBE = (url, resp) -> {
            System.out.println("[RTH] RESP url=" + url + " len=" + (resp == null ? -1 : resp.length())
                    + " head=" + (resp == null ? "" : resp.substring(0, Math.min(120, resp.length()))));
        };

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
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[RTH] MODE=" + mode + " miniLen=" + h.get("x-mini-wua").length());
    }
}

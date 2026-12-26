package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 受控 A/B：把真机 mum-init 返回的完整 19KB dt 配置包（服务端配置，非设备回放）
 * 经 SG_NET_RESP_OVERRIDE 喂给纯服务端 SG native，验证 cfg 中哪一分支决定 eeid/长 wua。
 */
public class PureLongWuaDtFullProbe {
    static final String APP_KEY = "21646297";

    static int count(Backend bk, byte[] needle) {
        int c = 0;
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) if (mem[off + i] != needle[i]) { ok = false; break; }
                if (ok) c++;
            }
        }
        return c;
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        String respPath = System.getProperty("sg.reptg.resp", "target/cold-muminit-plain.bin");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));
        byte[] full = Files.readAllBytes(Paths.get(respPath));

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

        TaobaoJni.SG_NET_RESP_OVERRIDE = url -> url.contains("repTg.json") ? full : null;
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        String w4 = engine.securityBodyData(null, null, "", 4, 0);
        String w8 = engine.securityBodyData(null, null, null, 8, 4);
        System.out.println("[DTFULL] miniLen=" + h.get("x-mini-wua").length()
                + " wua4=" + (w4 == null ? -1 : w4.length())
                + " wua8=" + (w8 == null ? -1 : w8.length())
                + " M1g=" + count(bk, "M1g".getBytes(StandardCharsets.US_ASCII))
                + " DONE");
    }
}

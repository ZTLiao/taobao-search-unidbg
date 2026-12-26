package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 扫描纯服务端 unidbg guest 内存中的硬件因子明文表（{"k":"...","s":"..."}），
 * 定位 009&2d09cfcf 密钥组评分来源，并与服务端签发 eeid 的条件对照。
 */
public class PureLongWuaHwFactorsProbe {
    static final String APP_KEY = "21646297";

    static String readable(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static void scanFactors(Backend b) {
        byte[] needle = "{\"k\":\"".getBytes(StandardCharsets.US_ASCII);
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        Set<String> uniq = new LinkedHashSet<String>();
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                long hit = addr + off;
                hits++;
                if (hits > 40) continue;
                int pre = 4096, post = 2048;
                byte[] ctx = b.mem_read(hit - pre, pre + post);
                String s = readable(ctx);
                if (s.contains("\"e1011\"") || s.contains("\"api_max\"")) {
                    System.out.println("[FACTOR_FULL] @0x" + Long.toHexString(hit) + " " + s);
                }
                int a = s.indexOf("{\"k\":\"");
                int z = s.lastIndexOf("}");
                if (a >= 0 && z > a) {
                    String frag = s.substring(a, Math.min(z + 1, a + 1400));
                    if (uniq.add(frag)) {
                        System.out.println("[FACTOR] @0x" + Long.toHexString(hit) + " " + frag);
                    }
                }
            }
        }
        System.out.println("[FACTOR_SCAN] hits=" + hits + " uniq=" + uniq.size());
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        com.taobao.search.jni.TaobaoJni.SG_NET_REQ_PROBE = (url, body) -> {
            if (body != null) System.out.println("[HWREQ] url=" + url + " len=" + body.length);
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
        System.out.println("[FACTOR] miniLen=" + (h.get("x-mini-wua") == null ? -1 : h.get("x-mini-wua").length()));
        scanFactors(engine.emulator().getBackend());
    }
}

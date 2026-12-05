package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;

/**
 * 受控只读探针：还原 70102 第 6 参 authCode（原版 C0062.m207 的 str4），
 * 对若干候选值回放，观察 x-sgext 的字段数/count 是否从本地 19 变成真机 20。
 * 默认行为（authCode=null）不变；不发包、不发短信、不改签名输出。
 */
class SgAuthCodeMatrixTest {

    @Test
    void matrix() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) { System.out.println("[SG_AUTH] SKIP"); return; }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        String[] candidates = new String[]{
                null,
                "21646297",
                "DEFAULT_AUTH",
                "openappkey=DEFAULT_AUTH",
                nf.getString("appKey"),
                "231200@taobao_android_10.69.10",
        };
        for (String auth : candidates) {
            run(nf, auth);
        }
    }

    private static void run(com.alibaba.fastjson.JSONObject nf, String auth) throws Exception {
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext(nf.getString("utdid"), nf.getString("deviceId"),
                nf.getString("sid"), nf.getString("uid"), "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", nf.getString("lat"), nf.getString("lng"))
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela")
                .withRequestId("7gvVNT78")
                .withPageId(nf.getString("x-page-url"))
                .withPageName(nf.getString("x-page-name"))
                .withMiniWua(nf.getString("x-mini-wua"))
                .withAuthCode(auth);
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                nf.getString("appKey"), nf.getString("x-app-ver"), false);
        try {
            engine.configure(ctx);
            Map<String, String> got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                    nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            String b64 = got.get("x-sgext");
            int count = -1, rawLen = -1;
            if (b64 != null) {
                byte[] raw = Base64.getDecoder().decode(b64);
                if (raw.length > 1) { count = raw[1] & 0xff; rawLen = raw.length; }
            }
            System.out.printf("[SG_AUTH] auth=%-40s sgextRawLen=%d count=%02x xSignSha=%s%n",
                    auth == null ? "<null>" : auth, rawLen, count,
                    sha(got.get("x-sign")));
        } finally { SecurityGuardEngine.resetForProbe(); }
    }

    private static String sha(String s) {
        if (s == null) return "-";
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 6; i++) sb.append(String.format("%02x", d[i]));
            return sb.toString();
        } catch (Exception e) { return "?"; }
    }
}

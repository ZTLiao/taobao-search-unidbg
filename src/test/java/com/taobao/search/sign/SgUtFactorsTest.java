package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/** 验证 ut-uf-factors（10503）能否把 sgext 拉到真机长度。 */
class SgUtFactorsTest {

    @Test
    void factorInjection() throws Exception {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "awT8u+pBXpwDAP6DXvILEyAU", "com.taobao.taobao", "10.69.10", "");
        SignContext ctx = new SignContext("awT8u+pBXpwDAP6DXvILEyAU",
                "As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "");
        engine.configure(ctx);
        String payload = "awT8u+pBXpwDAP6DXvILEyAU&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv"
                + "&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        engine.feedSensorData(100);
        String mini = engine.rawCommand(20102, String.valueOf(System.currentTimeMillis()),
                "21646297", 8, "", "", 0).get("_value");

        Map<String, String> first = sign(engine, payload, mini, "first");
        report("first", first);
        String blob = enc(first.get("x-sign")) + "&" + enc(first.get("x-mini-wua")) + "&"
                + enc(first.get("x-sgext")) + "&" + enc(first.get("x-umt")) + "&null";
        engine.putUtFactors(blob);
        System.out.println("injected synthesized factors len=" + blob.length());

        Map<String, String> second = sign(engine, payload, mini, "second");
        report("second", second);
        String blob2 = enc(second.get("x-sign")) + "&" + enc(second.get("x-mini-wua")) + "&"
                + enc(second.get("x-sgext")) + "&" + enc(second.get("x-umt")) + "&null";
        engine.putUtFactors(blob2);
        Map<String, String> third = sign(engine, payload, mini, "third");
        report("third", third);

        // 真机 blob 对照
        String real = Files.readString(Paths.get("target/ut-uf-factors.txt"), StandardCharsets.UTF_8);
        engine.putUtFactors(real);
        Map<String, String> realOut = sign(engine, payload, mini, "real-blob");
        report("real-blob", realOut);

        for (Map.Entry<String, String> e : realOut.entrySet()) {
            Files.write(Paths.get("target/unidbg-sgext-" + e.getKey() + ".txt"),
                    e.getValue().getBytes(StandardCharsets.US_ASCII));
        }
    }

    private Map<String, String> sign(SecurityGuardEngine engine, String payload, String mini, String label) {
        Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                false, 0, "mtop.alibaba.havana.login.prelogininfo",
                "pageId=&pageName=x", "", null, mini, "req-" + label, 0, 0);
        return r;
    }

    private void report(String label, Map<String, String> r) {
        String sg = r.get("x-sgext");
        String mw = r.get("x-mini-wua");
        System.out.println("UTF " + label + " sgext=" + (sg == null ? -1 : sg.length())
                + " miniwua=" + (mw == null ? -1 : mw.length())
                + " head=" + (sg == null ? "" : sg.substring(0, Math.min(16, sg.length()))));
    }

    private static String enc(String s) {
        return s == null ? "null" : URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}

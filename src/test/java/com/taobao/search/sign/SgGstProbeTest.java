package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** 诊断：哪些 SG 命令会产出 x-gst。 */
class SgGstProbeTest {

    @Test
    void probeCommands() {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.pad.deviceinfo", "true");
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
        int[][] variants = {{0, 0}};
        Object[][] minis = {{null}};
        for (int k = 1; k <= 10; k++) {
            try {
                engine.feedSensorData(100);
                String mini = engine.rawCommand(20102, String.valueOf(System.currentTimeMillis()),
                        "21646297", 8, "", "", 0).get("_value");
                engine.rawCommand(10107);
                Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                        false, 0, "mtop.alibaba.havana.login.prelogininfo",
                        "pageId=&pageName=x", "", null, null, "req-x", 0, 0);
                System.out.println("CMD miniWua keys=" + r.keySet());
                if (r.get("x-sgext") != null) {
                    java.nio.file.Files.write(java.nio.file.Paths.get("target/unidbg-sgext.b64"),
                            r.get("x-sgext").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                }
                break;
            } catch (Throwable t) {
                System.out.println("CMD miniWua ERR " + t);
            }
        }
        for (int k = 1; k <= 10; k++) {
            try {
                Map<String, String> r = engine.rawCommand(20102,
                        String.valueOf(System.currentTimeMillis()), "21646297",
                        k, "", "", 0);
                String v = r.get("_value");
                System.out.println("CMD20102 type=" + k + " len=" + (v == null ? -1 : v.length())
                        + " prefix=" + (v == null ? "" : v.substring(0, Math.min(20, v.length()))));
            } catch (Throwable t) {
                System.out.println("CMD20102 type=" + k + " ERR " + t);
            }
        }
        for (int[] v : variants) {
            for (Object[] mini : minis) {
                try {
                    Map<String, String> r = new java.util.LinkedHashMap<>();
                    for (int k = 0; k < 3; k++) {
                        r = engine.rawCommand(70102, "21646297", payload,
                                true, v[0], "mtop.alibaba.havana.login.prelogininfo",
                                "pageId=&pageName=x", "", null, null, "req-" + k, 0, 0);
                        if (r.containsKey("x-gst")) break;
                    }
                    System.out.println("CMD env=" + v[0] + " keys=" + r.keySet());
                    for (Map.Entry<String, String> e : r.entrySet()) {
                        System.out.println("  " + e.getKey() + " len=" + e.getValue().length()
                                + " " + (e.getValue().length() > 40 ? e.getValue().substring(0, 40) : e.getValue()));
                    }
                } catch (Throwable t) {
                    System.out.println("UNIFIED ERR " + t);
                }
            }
        }
    }
}

package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** 诊断 70101 / 22301 返回值，判断是否承载 sgext 分段。 */
class SgCmdValueProbeTest {

    @Test
    void probe() {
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
        dump("20102-8", engine.rawCommand(20102, String.valueOf(System.currentTimeMillis()),
                "21646297", 8, "", "", 0));
        Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                false, 0, "mtop.alibaba.havana.login.prelogininfo",
                "pageId=&pageName=x", "", null, null, "req-x", 0, 0);
        for (Map.Entry<String, String> e : r.entrySet()) {
            System.out.println("70102 " + e.getKey() + " len=" + e.getValue().length());
        }
    }

    private void dump(String label, Map<String, String> m) {
        System.out.println(label + " keys=" + m.keySet());
        for (Map.Entry<String, String> e : m.entrySet()) {
            String v = e.getValue();
            System.out.println("  " + e.getKey() + " len=" + v.length()
                    + " head=" + (v.length() > 60 ? v.substring(0, 60) : v));
        }
    }
}

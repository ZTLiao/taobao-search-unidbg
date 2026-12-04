package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** 控制变量：单独观察 22301/70101/70103/10107 对 sgext 长度的影响。 */
class SgSgextMatrixTest {

    private static final String UTDID = "awT8u+pBXpwDAP6DXvILEyAU";
    private static final String DEV = "As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv";

    @Test
    void matrix() {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                UTDID, "com.taobao.taobao", "10.69.10", "");
        SignContext ctx = new SignContext(UTDID, DEV, "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "");
        engine.configure(ctx);
        String payload = UTDID + "&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&" + DEV
                + "&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        engine.feedSensorData(100);

        run(engine, payload, "baseline");
        run(engine, payload, "22301", "22301");
        run(engine, payload, "10107", "10107");
    }

    private void run(SecurityGuardEngine engine, String payload, String label, String... pre) {
        try {
            for (String p : pre) {
                if (p.equals("22301")) engine.rawCommand(22301, 0);
                else if (p.equals("70101")) engine.rawCommand(70101, "", 0);
                else if (p.equals("70101-0")) engine.rawCommand(70101, null, 0);
                else if (p.equals("70103")) engine.rawCommand(70103, 0);
                else if (p.equals("10107")) engine.rawCommand(10107);
            }
            String mini = engine.rawCommand(20102, String.valueOf(System.currentTimeMillis()),
                    "21646297", 8, "", "", 0).get("_value");
            Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                    false, 0, "mtop.alibaba.havana.login.prelogininfo",
                    "pageId=&pageName=x", "", null, null, "req-" + label, 0, 0);
            String sg = r.get("x-sgext");
            String mw = r.get("x-mini-wua");
            System.out.println("MAT " + label + " sgext=" + (sg == null ? -1 : sg.length())
                    + " miniwua=" + (mw == null ? -1 : mw.length())
                    + " head=" + (sg == null ? "" : sg.substring(0, Math.min(12, sg.length()))));
        } catch (Throwable t) {
            System.out.println("MAT " + label + " ERR " + t);
        }
    }
}

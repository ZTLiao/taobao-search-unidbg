package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/** 连续 70102，观察 sgext 是否随调用累积增长。 */
class SgSgextRepeatTest {

    @Test
    void repeat() {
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
        for (int i = 0; i < 12; i++) {
            try {
                Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                        false, 0, "mtop.alibaba.havana.login.prelogininfo",
                        "pageId=&pageName=x", "", null, null, "req-" + i, 0, 0);
                String sg = r.get("x-sgext");
                String mw = r.get("x-mini-wua");
                System.out.println("CALL " + i + " sgext=" + (sg == null ? -1 : sg.length())
                        + " miniwua=" + (mw == null ? -1 : mw.length()) + " keys=" + r.keySet());
            } catch (Throwable t) {
                System.out.println("CALL " + i + " ERR " + t);
            }
        }
    }
}

package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** 记录 70102 期间实际调用的 JNI/设备 API。 */
class SgJniTraceTest {

    @Test
    void trace() {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "awT8u+pBXpwDAP6DXvILEyAU", "com.taobao.taobao", "10.69.10", "");
        engine.configure(new SignContext("awT8u+pBXpwDAP6DXvILEyAU", "As_USA", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", ""));
        String payload = "awT8u+pBXpwDAP6DXvILEyAU&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&As_USA&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        engine.feedSensorData(50);
        com.taobao.search.jni.TaobaoJni.traceJni = true;
        try {
            Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                    false, 0, "mtop.alibaba.havana.login.prelogininfo",
                    "pageId=&pageName=x", null, null, null, "req-trace", 0, 0);
            System.out.println("TRACE sgext=" + (r.get("x-sgext") == null ? -1 : r.get("x-sgext").length()));
        } finally {
            com.taobao.search.jni.TaobaoJni.traceJni = false;
        }
    }
}

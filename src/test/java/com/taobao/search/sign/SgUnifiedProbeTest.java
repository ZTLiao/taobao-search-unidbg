package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** getSecurityFactors 路径输出与 70102 对照。 */
class SgUnifiedProbeTest {

    @Test
    void unified() {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "awT8u+pBXpwDAP6DXvILEyAU", "com.taobao.taobao", "10.69.10", "");
        engine.configure(new SignContext("awT8u+pBXpwDAP6DXvILEyAU", "As_USA", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", ""));
        String input = "awT8u+pBXpwDAP6DXvILEyAU&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&As_USA&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        engine.feedSensorData(50);
        Map<String, String> r = engine.unifiedFactors(input, "21646297",
                "mtop.alibaba.havana.login.prelogininfo");
        for (Map.Entry<String, String> e : r.entrySet()) {
            System.out.println("UF " + e.getKey() + " len=" + e.getValue().length()
                    + " head=" + (e.getValue().length() > 20 ? e.getValue().substring(0, 20) : e.getValue()));
        }
    }
}

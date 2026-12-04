package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/** 注入真机现场 ut-uf-factors，验证 10503 是否影响 70102。 */
class SgLiveFactorTest {

    @Test
    void live() throws Exception {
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
        sign(engine, payload, "before");
        String blob = Files.readString(Paths.get("target/ut-live-0.txt"), StandardCharsets.UTF_8);
        engine.putUtFactors(blob);
        sign(engine, payload, "after");
        sign(engine, payload, "after2");
        sign(engine, payload, "after70103");
    }

    private void sign(SecurityGuardEngine e, String payload, String label) {
        Map<String, String> r = e.rawCommand(70102, "21646297", payload, false, 0,
                "mtop.alibaba.havana.login.prelogininfo", "pageId=&pageName=x", null, null, null,
                "req-" + label, 0, 0);
        String sg = r.get("x-sgext");
        System.out.println("LIVE " + label + " sg=" + (sg == null ? -1 : sg.length())
                + " sign=" + (r.get("x-sign") == null ? -1 : r.get("x-sign").length()));
    }
}

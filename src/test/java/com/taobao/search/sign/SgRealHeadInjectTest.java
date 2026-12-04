package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/** 把真机 sgext/miniwua 作为 70102 前置参数，观察输出。 */
class SgRealHeadInjectTest {

    @Test
    void inject() throws Exception {
        String prof = Files.readString(Paths.get("target/live-profile.json"), StandardCharsets.UTF_8);
        com.alibaba.fastjson.JSONObject j = com.alibaba.fastjson.JSON.parseObject(prof);
        String realSgext = j.getString("sgext");
        String realMini = j.getString("miniWua");
        System.out.println("real sgext=" + (realSgext == null ? -1 : realSgext.length())
                + " mini=" + (realMini == null ? -1 : realMini.length()));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine e = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "axIqo+x4lwwDAAfapiTMfZtF", "com.taobao.taobao", "10.69.10", "");
        e.configure(new SignContext("axIqo+x4lwwDAAfapiTMfZtF",
                "cBDPhO9R5cUMQiBQ2x21SBAwUx_0PadBrwVmMpubSzyv2PcFI7Rec9SD4zpI9qI3",
                "29f230ab8593e58f64675ba2e2e0a49d", "2265786202",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", ""));
        String payload = "axIqo+x4lwwDAAfapiTMfZtF&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&sIABM6dLPJgVrwKiPihzp9P39zBn+Ela&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        e.feedSensorData(50);
        run(e, payload, "none", null, null);
        run(e, payload, "arg8mini", null, realMini);
        if (realSgext != null) run(e, payload, "arg7sgext", realSgext, null);
        if (realSgext != null) run(e, payload, "both", realSgext, realMini);
    }

    private void run(SecurityGuardEngine e, String payload, String label, String a7, String a8) {
        Map<String, String> r = e.rawCommand(70102, "21646297", payload, false, 0,
                "mtop.alibaba.havana.login.prelogininfo", "pageId=&pageName=x", null,
                a7 == null ? null : a7, a8 == null ? null : a8, "r_" + label, 0, 0);
        System.out.println("INJ " + label + " sg=" + (r.get("x-sgext") == null ? -1 : r.get("x-sgext").length())
                + " mini=" + (r.get("x-mini-wua") == null ? -1 : r.get("x-mini-wua").length())
                + " sign=" + (r.get("x-sign") == null ? -1 : r.get("x-sign").length()));
    }
}

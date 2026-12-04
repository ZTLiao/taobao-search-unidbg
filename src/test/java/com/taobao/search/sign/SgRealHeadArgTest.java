package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/** 用真机成功四头填充 70102 参数，观察 sgext 是否复现。 */
class SgRealHeadArgTest {

    @Test
    void realHeads() throws Exception {
        byte[] raw = Files.readAllBytes(Paths.get("target/success-heads.json"));
        String json = new String(raw, StandardCharsets.UTF_16);
        com.alibaba.fastjson.JSONObject h = com.alibaba.fastjson.JSON.parseObject(json);
        String realSgext = h.getString("x-sgext");
        String realMini = h.getString("x-mini-wua");
        String realSign = h.getString("x-sign");
        String realUmt = h.getString("x-umt");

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
        run(engine, payload, "null", null, 0, 0);
        run(engine, payload, "realMini", realMini, 0, 0);
        run(engine, payload, "realSgext", realSgext, 0, 0);
        run(engine, payload, "mini+&&+sgext", realMini + "&&" + realSgext, 0, 0);
        run(engine, payload, "sgext+mini", realSgext + realMini, 0, 0);
        run(engine, payload, "realSign", realSign, 0, 0);
        run(engine, payload, "realUmt", realUmt, 0, 0);
        run(engine, payload, "mini biz1", realMini, 1, 3);
    }

    private void run(SecurityGuardEngine e, String payload, String label, String a8, int biz, int flag) {
        try {
            Map<String, String> r = e.rawCommand(70102, "21646297", payload, false, 0,
                    "mtop.alibaba.havana.login.prelogininfo", "pageId=&pageName=x", null, null, null,
                    "req-" + label, biz, flag);
            String sg = r.get("x-sgext");
            System.out.println("RH " + label + " sg=" + (sg == null ? -1 : sg.length())
                    + " sign=" + (r.get("x-sign") == null ? -1 : r.get("x-sign").length())
                    + " head=" + (sg == null ? "" : sg.substring(0, 12)));
        } catch (Throwable t) {
            System.out.println("RH " + label + " ERR " + t);
        }
    }
}

package com.taobao.search.sign;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/** 70102 arg6/arg7/arg8 是否参与 sgext/x-sign。 */
@Disabled("非 null arg8 会触发 Mtop RequestStListener 代理路径，在 unidbg 中不稳定")
class SgArgProbeTest {

    @Test
    void args() {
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
        String marker = "MINIWUA-MARKER-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ-abcdefghijklmnopqrstuvwxyz";
        run(engine, payload, "null", null, null, null);
        run(engine, payload, "arg8-marker", null, null, marker);
        run(engine, payload, "arg7-marker", null, marker, null);
        run(engine, payload, "arg6-marker", marker, null, null);
        run(engine, payload, "arg8-sgextlike", null, null, "M".repeat(400));
    }

    private void run(SecurityGuardEngine e, String payload, String label, String a6, String a7, String a8) {
        Map<String, String> r = e.rawCommand(70102, "21646297", payload, false, 0,
                "mtop.alibaba.havana.login.prelogininfo", "pageId=&pageName=x", a6, a7, a8,
                "req-" + label, 0, 0);
        String sg = r.get("x-sgext");
        String sig = r.get("x-sign");
        System.out.println("ARG " + label + " sg=" + (sg == null ? -1 : sg.length())
                + " sign=" + (sig == null ? -1 : sig.length()));
        if (sg != null) {
            byte[] b = java.util.Base64.getDecoder().decode(sg);
            byte[] key = new byte[]{ (byte) (b[2] ^ 0x23), (byte) (b[3] ^ 0x31) };
            byte[] out = new byte[b.length - 31];
            for (int i = 31; i < b.length; i++) out[i - 31] = (byte) (b[i] ^ key[(i - 31) % 2]);
            String plain = new String(out, StandardCharsets.ISO_8859_1);
            int at = plain.indexOf("MARKER");
            System.out.println("   markerAt=" + at + " printable="
                    + (int) plain.chars().filter(c -> c >= 0x40 && c <= 0x7e).count() + "/" + plain.length());
        }
    }
}

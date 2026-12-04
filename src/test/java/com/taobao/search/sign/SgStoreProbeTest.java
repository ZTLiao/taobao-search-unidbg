package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.util.Map;

/** 探测 SG 存储读写命令，确认 10503 是否真的落库。 */
class SgStoreProbeTest {

    @Test
    void store() {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "awT8u+pBXpwDAP6DXvILEyAU", "com.taobao.taobao", "10.69.10", "");
        engine.configure(new SignContext("awT8u+pBXpwDAP6DXvILEyAU", "As_USA", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", ""));
        engine.putUtFactors("hello-ut-factors");
        for (int cmd : new int[]{10502, 10504, 10505, 10501}) {
            try {
                Map<String, String> m = engine.rawCommand(cmd, 8, "ut-uf-factors", 0);
                System.out.println("READ " + cmd + " keys=" + m.keySet() + " vals=" + m.values());
            } catch (Throwable t) {
                System.out.println("READ " + cmd + " ERR " + t);
            }
        }
        try {
            System.out.println("10503 ret=" + engine.rawCommand(10503, 8, "x-probe", "abc", 0));
        } catch (Throwable t) {
            System.out.println("PUT ERR " + t);
        }
    }
}

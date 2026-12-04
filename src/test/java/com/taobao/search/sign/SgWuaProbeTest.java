package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

class SgWuaProbeTest {
    @Test
    void probeWua() {
        for (String so : new String[]{"src/main/resources/native/arm64-v8a/libsgmainso-6.8.261102.so"}) {
            System.setProperty("unidbg.so-path", so);
            SecurityGuardEngine.resetForProbe();
            SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                    SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                    SgPaths.totemPath(), "21646297", "10.69.0", false);
            com.taobao.search.jni.TaobaoJni.configureDevice(
                    "awJ3hY/Mq3EDAMWt0Bs6MAqV", "com.taobao.taobao", "10.69.0", "");
            SignContext ctx = new SignContext("awJ3hY/Mq3EDAMWt0Bs6MAqV",
                    "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j", "", "",
                    "231200@taobao_android_10.69.0", "openappkey=DEFAULT_AUTH", "27", "", "");
            engine.configure(ctx);
            String w = engine.getWua(String.valueOf(System.currentTimeMillis()), "21646297", 0);
            System.out.println("WUA_FULL=" + w);
            System.out.println("SO " + so + " wuaLen=" + w.length() + " prefix="
                    + (w.length() > 40 ? w.substring(0, 40) : w));
        }
    }
}

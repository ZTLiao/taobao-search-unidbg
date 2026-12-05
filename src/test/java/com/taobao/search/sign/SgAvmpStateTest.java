package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 只读 A/B：对比不挂 rootfs 与挂 rootfs 副本时 70102 的四头。
 * 用于控制验证 AVMP 状态文件是否真的参与 x-sign 计算。不发短信、不发包。
 */
class SgAvmpStateTest {
    @Test
    void compareAvmpState() throws Exception {
        System.setProperty("sg.trace.io", "true");
        Map<String, String> plain = run(false);
        Map<String, String> rooted = run(true);
        for (String key : new String[]{"x-sign", "x-sgext", "x-mini-wua", "x-umt"}) {
            System.out.println("[SG_AVMP_AB] " + key
                    + " plainLen=" + len(plain.get(key)) + " rootedLen=" + len(rooted.get(key))
                    + " plainSha=" + digest(plain.get(key))
                    + " rootedSha=" + digest(rooted.get(key))
                    + " equal=" + java.util.Objects.equals(plain.get(key), rooted.get(key)));
        }
        replayRealForm();
    }

    /** 用真机抓包的 data/t/身份/token 回放，验证 rootfs 状态能否产出真机 x-sign。 */
    private static void replayRealForm() throws Exception {
        java.nio.file.Path path = java.nio.file.Paths.get("target/native-form.json");
        if (!java.nio.file.Files.isRegularFile(path)) {
            System.out.println("[SG_AVMP_REPLAY] SKIP no native-form.json");
            return;
        }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(java.nio.file.Files.readAllBytes(path), "UTF-8"));
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext(nf.getString("utdid"),
                nf.getString("deviceId"), nf.getString("sid"), nf.getString("uid"),
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27",
                nf.getString("lat"), nf.getString("lng"))
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela").withRequestId("7gvVNT78")
                .withPageId(nf.getString("x-page-url"))
                .withPageName(nf.getString("x-page-name"))
                .withMiniWua(nf.getString("x-mini-wua"));
        System.out.println("[SG_AVMP_REPLAY] extendParas=" + ctx.buildExtendParas());
        System.out.println("[SG_AVMP_REPLAY] miniWuaInjected="
                + (ctx.getMiniWua() == null ? "false" : "true len=" + ctx.getMiniWua().length()));
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                nf.getString("appKey"), nf.getString("x-app-ver"), false);
        try {
            engine.configure(ctx);
            String injectKey = System.getProperty("sg.inject.sgext.key");
            if (injectKey != null && !injectKey.isEmpty()) {
                Object put = engine.putDynamicString(injectKey, nf.getString("x-sgext"));
                System.out.println("[SG_AVMP_REPLAY] injectSgext key=" + injectKey + " ret=" + put);
            }
            Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu =
                    (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(5_000_000L);
            java.util.concurrent.ScheduledExecutorService deadline =
                    java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
            deadline.schedule(() -> emu.getBackend().emu_stop(), 25,
                    java.util.concurrent.TimeUnit.SECONDS);
            Map<String, String> got;
            try {
                engine.ensureInitialized();
                got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                        nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            } finally {
                deadline.shutdownNow();
            }
            String expect = nf.getString("sign");
            String gotSign = got.get("x-sign");
            int firstDiff = 0;
            if (gotSign != null && expect != null) {
                int n = Math.min(gotSign.length(), expect.length());
                while (firstDiff < n && gotSign.charAt(firstDiff) == expect.charAt(firstDiff)) firstDiff++;
            }
            System.out.println("[SG_AVMP_REPLAY] match="
                    + java.util.Objects.equals(expect, gotSign)
                    + " gotLen=" + len(gotSign) + " expectLen=" + len(expect)
                    + " firstDiff=" + firstDiff
                    + " gotSha=" + digest(gotSign)
                    + " expectSha=" + digest(expect));
            for (String key : new String[]{"x-sign", "x-mini-wua", "x-sgext", "x-umt"}) {
                String formKey = "x-sign".equals(key) ? "sign" : ("x-umt".equals(key) ? "umt" : key);
                System.out.println("[SG_AVMP_REPLAY_HEAD] " + key
                        + " gotLen=" + len(got.get(key)) + " gotSha=" + digest(got.get(key))
                        + " expectLen=" + len(nf.getString(formKey)) + " expectSha=" + digest(nf.getString(formKey)));
            }
            System.out.println("[SG_AVMP_REPLAY] got=" + gotSign);
            System.out.println("[SG_AVMP_REPLAY] expect=" + expect);
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static Map<String, String> run(boolean rootfs) throws Exception {
        System.setProperty("sg.rootfs", String.valueOf(rootfs));
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext("fxb0kSUSKy5kr+f4p1pWvrnC",
                "uMZhXmDjS-OY0iDcwXtHGPPCLoaB-lt_Z08FXkKQWZMe", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").withRequestId("avmp-ab");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                "21646297", "10.69.10", false);
        try {
            engine.configure(ctx);
            Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu =
                    (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(5_000_000L);
            java.util.concurrent.ScheduledExecutorService deadline =
                    java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
            deadline.schedule(() -> emu.getBackend().emu_stop(), 25,
                    java.util.concurrent.TimeUnit.SECONDS);
            try {
                engine.ensureInitialized();
                return new LinkedHashMap<String, String>(engine.sign(
                        "mtop.com.taobao.mloginService.prelogininfo", "1.0",
                        "{\"probe\":true}", "avmp-ab", 1796366423L, ctx));
            } finally {
                deadline.shutdownNow();
            }
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static int len(String s) { return s == null ? -1 : s.length(); }

    private static String digest(String s) throws Exception {
        if (s == null) return "absent";
        byte[] b = MessageDigest.getInstance("SHA-256")
                .digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder();
        for (byte x : b) out.append(String.format("%02x", x & 0xff));
        return out.toString().substring(0, 16);
    }
}

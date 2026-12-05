package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

/** 记录 22301/22302 期间的真实 JNI 回调，定位 UMID 初始化缺口。 */
class SgUmidTraceTest {

    @Test
    void trace() throws Exception {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.trace.jni", "true");
        System.setProperty("sg.trace.syscall", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("sg.trace.net", "true");
        System.setProperty("sg.trace.hook", "true");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("unidbg.so-path", System.getenv("TEMP") + "/taobao-apk-libs/lib/arm64-v8a/libsgmainso-6.8.260901.so");
        System.setProperty("unidbg.main-zip-path", System.getenv("TEMP") + "/taobao-apk-libs/lib/arm64-v8a/libsgmain.so");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.10", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "fxb0kSUSKy5kr+f4p1pWvrnC", "com.taobao.taobao", "10.69.10", "");
        SignContext ctx = new SignContext("fxb0kSUSKy5kr+f4p1pWvrnC",
                "uMZhXmDjS-OY0iDcwXtHGPPCLoaB-lt_Z08FXkKQWZMe", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela");
        engine.configure(ctx);
        com.taobao.search.jni.TaobaoJni.traceJni = true;
        try {
            java.lang.reflect.Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu = (com.github.unidbg.AndroidEmulator) ef.get(engine);
            try {
                System.out.println("UMID_TRACE_RESULT=" + engine.initUmidAndGetToken(0, "ynuf.aliapp.org"));
            } catch (Throwable t) {
                t.printStackTrace(System.out);
                throw t;
            }
            System.out.println("UMID_AFTER_1S_TRUE=" + engine.rawCommand(22302, 0, true));
            java.lang.reflect.Field mf = SecurityGuardEngine.class.getDeclaredField("module");
            mf.setAccessible(true);
            com.github.unidbg.Module mod = (com.github.unidbg.Module) mf.get(engine);
            java.util.Set<Long> hits = new java.util.LinkedHashSet<Long>();
            com.github.unidbg.arm.backend.CodeHook ch = new com.github.unidbg.arm.backend.CodeHook() {
                @Override public void hook(com.github.unidbg.arm.backend.Backend backend, long address, int size, Object user) {
                    if (size != 4 || hits.size() >= 500) return;
                    try {
                        byte[] b = backend.mem_read(address, 4);
                        int insn = (b[0] & 0xff) | ((b[1] & 0xff) << 8) | ((b[2] & 0xff) << 16) | ((b[3] & 0xff) << 24);
                        if ((insn & 0xfc000000) == 0x94000000) {
                            int imm = insn & 0x03ffffff;
                            if ((imm & 0x02000000) != 0) imm |= 0xfc000000;
                            hits.add(address + ((long) imm << 2));
                        }
                    } catch (Throwable ignored) { }
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) { }
                @Override public void detach() { }
            };
            emu.getBackend().hook_add_new(ch, mod.base, mod.base + mod.size, null);
            engine.rawCommand(22302, 0, true);
            ch.detach();
            StringBuilder hh = new StringBuilder();
            for (Long a : hits) hh.append("0x").append(Long.toHexString(a - mod.base)).append(' ');
            System.out.println("TRACE22302_BL=" + hh);

            System.out.println("AVMP70201=" + engine.rawCommand(70201, "mwua", "sgcipher"));
            String wua = engine.getWua(String.valueOf(System.currentTimeMillis()), "21646297", 0);
            System.out.println("LOCAL_WUA_LEN=" + wua.length());
            final java.util.concurrent.atomic.AtomicInteger hit107 = new java.util.concurrent.atomic.AtomicInteger();
            final java.util.concurrent.atomic.AtomicInteger hit10b = new java.util.concurrent.atomic.AtomicInteger();
            com.github.unidbg.arm.backend.CodeHook ch2 = new com.github.unidbg.arm.backend.CodeHook() {
                @Override public void hook(com.github.unidbg.arm.backend.Backend backend, long address, int size, Object user) {
                    if (address == mod.base + 0x107594) hit107.incrementAndGet();
                    if (address == mod.base + 0x10b554) hit10b.incrementAndGet();
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) { }
                @Override public void detach() { }
            };
            emu.getBackend().hook_add_new(ch2, mod.base + 0x107594, mod.base + 0x10b600, null);
            long fixedT = System.currentTimeMillis() / 1000;
            com.taobao.search.jni.TaobaoJni.setPreferredUmt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            java.util.Map<String, String> sigA = engine.sign("mtop.alibaba.havana.login.prelogininfo", "1.0",
                    "{\"probe\":true}", "req-local", fixedT, ctx);
            com.taobao.search.jni.TaobaoJni.setPreferredUmt("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
            java.util.Map<String, String> sigB = engine.sign("mtop.alibaba.havana.login.prelogininfo", "1.0",
                    "{\"probe\":true}", "req-local", fixedT, ctx);
            ch2.detach();
            System.out.println("SIGN_TOKEN_HITS 107594=" + hit107.get() + " 10b554=" + hit10b.get());
            System.out.println("LOCAL_XUMT=" + sigB.get("x-umt") + " LEN="
                    + (sigB.get("x-umt") == null ? -1 : sigB.get("x-umt").length()));
            com.alibaba.fastjson.JSONObject nf =
                    com.alibaba.fastjson.JSON.parseObject(new String(java.nio.file.Files.readAllBytes(
                            java.nio.file.Paths.get("target/native-form.json")), "UTF-8"));
            SignContext realCtx = new SignContext("axIqo+x4lwwDAAfapiTMfZtF",
                    "cBDPhO9R5cUMQiBQ2x21SBAwUx_0PadBrwVmMpubSzyv2PcFI7Rec9SD4zpI9qI3",
                    "29f230ab8593e58f64675ba2e2e0a49d", "2265786202",
                    "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27",
                    "37.42195", "-122.084013")
                    .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela")
                    .withRequestId("7gvVNT78");
            com.taobao.search.jni.TaobaoJni.setPreferredUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela");
            java.util.Map<String, String> realSig = engine.sign(
                    "mtop.alibaba.havana.login.smssend", "1.0", nf.getString("data"),
                    "7gvVNT78", 1796366423L, realCtx);
            System.out.println("REPLAY_SIGN_MATCH="
                    + java.util.Objects.equals(nf.getString("sign"), realSig.get("x-sign"))
                    + " GOT=" + realSig.get("x-sign")
                    + " EXPECT=" + nf.getString("sign"));

            System.out.println("SIGN_SAME_WITH_DIFFERENT_TOKEN="
                    + java.util.Objects.equals(sigA.get("x-sign"), sigB.get("x-sign"))
                    + " XSIGN_LEN=" + (sigB.get("x-sign") == null ? -1 : sigB.get("x-sign").length())
                    + " PREFIX=" + (sigB.get("x-sign") == null ? "" : sigB.get("x-sign").substring(0, 12))
                    + " XSIGN=" + sigB.get("x-sign"));
            System.out.println("UMID_SECOND_INIT=" + engine.initUmidAndGetToken(0, "ynuf.aliapp.org"));
            System.out.println("UMID_AFTER_SECOND_TRUE=" + engine.rawCommand(22302, 0, true));
        } finally {
            com.taobao.search.jni.TaobaoJni.traceJni = false;
        }
    }
}

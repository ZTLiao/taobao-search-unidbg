package com.taobao.search.sign;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 只读追踪：70102 执行期间抓 x-sgext 字段表标记（1e 6e / 7c）的 native 写入点。
 * 不发包、不发短信、不改签名输出；仅打印 PC 与寄存器供静态反汇编定位。
 */
class SgSgextFieldTraceTest {

    @Test
    void traceSgextFieldWrites() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) {
            System.out.println("[SG_SGEXT_TRACE] SKIP no native-form.json");
            return;
        }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext ctx = new SignContext(nf.getString("utdid"), nf.getString("deviceId"),
                nf.getString("sid"), nf.getString("uid"), "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", nf.getString("lat"), nf.getString("lng"))
                .withUmt("sIABM6dLPJgVrwKiPihzp9P39zBn+Ela")
                .withRequestId("7gvVNT78")
                .withPageId(nf.getString("x-page-url"))
                .withPageName(nf.getString("x-page-name"))
                .withMiniWua(nf.getString("x-mini-wua"));
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                nf.getString("appKey"), nf.getString("x-app-ver"), false);
        try {
            engine.configure(ctx);
            Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
            ef.setAccessible(true);
            com.github.unidbg.AndroidEmulator emu =
                    (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(8_000_000L);
            engine.ensureInitialized(); // 先加载 SO，再找模块；sign 内部再次调用是幂等的。
            com.github.unidbg.Module module = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
            if (module == null) {
                for (com.github.unidbg.Module m : emu.getMemory().getLoadedModules()) {
                    System.out.println("[SG_SGEXT_TRACE] module=" + m.name + " base=0x" + Long.toHexString(m.base));
                    if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) module = m;
                }
            }
            if (module == null) {
                System.out.println("[SG_SGEXT_TRACE] SKIP module not found");
                return;
            }
            final long base = module.base;
            final class Hook implements WriteHook {
                int count = 0;
                com.github.unidbg.arm.backend.UnHook unhook;
                @Override
                public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
                    this.unhook = unHook;
                }
                @Override
                public void detach() {
                    if (unhook != null) unhook.unhook();
                }
                @Override
                public void hook(Backend backend, long address, int size, long value, Object userData) {
                    if (count >= 120) return;
                    byte[] b = new byte[8];
                    for (int i = 0; i < 8; i++) b[i] = (byte) (value >>> (i * 8));
                    boolean marker = false;
                    for (int i = 0; i + 1 < 8; i++) {
                        if ((b[i] & 0xff) == 0x1e && (b[i + 1] & 0xff) == 0x6e) marker = true;
                    }
                    for (int i = 0; i < 8; i++) {
                        if ((b[i] & 0xff) == 0x7c) marker = true;
                    }
                    if (!marker) return;
                    long pc = backend.reg_read(260).longValue(); // UC_ARM64_REG_PC
                    StringBuilder regs = new StringBuilder();
                    for (int i = 0; i <= 7; i++) {
                        if (i > 0) regs.append(' ');
                        regs.append("x").append(i).append("=0x")
                                .append(Long.toHexString(backend.reg_read(199 + i).longValue()));
                    }
                    System.out.println("[SG_SGEXT_WRITE] #" + (count++)
                            + " pc=0x" + Long.toHexString(pc)
                            + " rel=0x" + Long.toHexString(pc - base)
                            + " addr=0x" + Long.toHexString(address)
                            + " size=" + size
                            + " value=" + hex(b)
                            + " " + regs);
                }
                private String hex(byte[] bytes) {
                    StringBuilder sb = new StringBuilder();
                    for (byte x : bytes) sb.append(String.format("%02x", x & 0xff));
                    return sb.toString();
                }
            }
            Hook hook = new Hook();
            emu.getBackend().hook_add_new(hook, 0L, 0x100000000L, null);
            try {
                engine.ensureInitialized();
                Map<String, String> got = engine.sign(nf.getString("api"), nf.getString("v"),
                        nf.getString("data"), nf.getString("x-c-traceid"),
                        Long.parseLong(nf.getString("t")), ctx);
                System.out.println("[SG_SGEXT_TRACE] sign xSignLen=" + len(got.get("x-sign"))
                        + " sgextLen=" + len(got.get("x-sgext")));
            } finally {
                hook.detach();
            }
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static int len(String s) { return s == null ? -1 : s.length(); }
}

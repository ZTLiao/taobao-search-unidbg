package com.taobao.search.sign;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;

/**
 * 极简实时只读探针：hook 里只检测 magic 单字节 0x24 写入，并立即回读该地址后续
 * 字节是否匹配最终 sgext 的前缀。命中即打印 PC——定位 sgext buffer 的真实构造点。
 * 不在 hook 内分配/记录数组，开销最低。不发包、不发短信、不改输出。
 */
class SgSgextMagicProbe {

    @Test
    void probe() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) { System.out.println("[SG_MAGIC] SKIP"); return; }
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
            com.github.unidbg.AndroidEmulator emu = (com.github.unidbg.AndroidEmulator) ef.get(engine);
            emu.setTimeout(12_000_000L);
            engine.ensureInitialized();
            com.github.unidbg.Module module = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
            if (module == null) {
                for (com.github.unidbg.Module m : emu.getMemory().getLoadedModules()) {
                    if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) module = m;
                }
            }
            if (module == null) { System.out.println("[SG_MAGIC] SKIP module"); return; }
            final long base = module.base;

            // 只关心写入 0x24 的事件；命中时回读后续字节做前缀校验
            final class Hook implements WriteHook {
                com.github.unidbg.arm.backend.UnHook unhook;
                long writes = 0, magicWrites = 0, hits = 0;
                final byte[] prefix = new byte[6];
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, long value, Object userData) {
                    writes++;
                    // 检查本次写入的每个字节是否为 0x24
                    int n = Math.min(Math.max(size, 1), 8);
                    for (int j = 0; j < n; j++) {
                        if (((value >>> (j * 8)) & 0xff) != 0x24) continue;
                        magicWrites++;
                        long addr = address + j;
                        if (addr < 0x40000000L || addr > 0x42000000L) continue;
                        try {
                            byte[] m = backend.mem_read(addr, 6);
                            for (int k = 0; k < 6; k++) prefix[k] = m[k];
                        } catch (Throwable t) { continue; }
                        // byte1 应为 fieldCount(0x13/0x14)
                        int fc = prefix[1] & 0xff;
                        if (fc == 0x13 || fc == 0x14) {
                            long pc = backend.reg_read(260).longValue();
                            if (hits < 40) {
                                StringBuilder sb = new StringBuilder();
                                for (byte b : prefix) sb.append(String.format("%02x ", b & 0xff));
                                System.out.printf("[SG_MAGIC] HIT addr=0x%x pc=0x%x rel=0x%x fc=%02x bytes=%s%n",
                                        addr, pc, pc - base, fc, sb);
                            }
                            hits++;
                        }
                    }
                }
            }
            Hook hook = new Hook();
            emu.getBackend().hook_add_new(hook, 0L, 0x100000000L, null);
            Map<String, String> got;
            try {
                got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                        nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            } finally { hook.detach(); }
            System.out.printf("[SG_MAGIC] writes=%d magicWrites=%d hits=%d sgextB64Len=%d%n",
                    hook.writes, hook.magicWrites, hook.hits, len(got.get("x-sgext")));
        } finally { SecurityGuardEngine.resetForProbe(); }
    }

    private static int len(String s) { return s == null ? -1 : s.length(); }
}

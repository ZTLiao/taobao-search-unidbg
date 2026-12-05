package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;

/**
 * 只读证据收集：不开任何写钩子（避免改变模拟行为），签名结束后：
 *  1) 开启 deviceinfo 采集 trace，看 native 初始化/70102 读取了哪些设备字段；
 *  2) 扫描 guest 堆，定位 magic=0x24 且 fieldCount 匹配的 sgext buffer，dump 存储形态。
 * 不发包、不发短信、不改输出。
 */
class SgSgextMemScanTest {

    @Test
    void scan() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) { System.out.println("[SG_SCAN] SKIP"); return; }
        com.alibaba.fastjson.JSONObject nf = com.alibaba.fastjson.JSON.parseObject(
                new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        System.setProperty("sg.rootfs", "true");
        System.setProperty("sg.thread.dispatcher", "false");
        System.setProperty("sg.trace.deviceinfo", "true");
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
            System.out.println("[SG_SCAN] === after ensureInitialized (before sign) ===");
            Map<String, String> got = engine.sign(nf.getString("api"), nf.getString("v"), nf.getString("data"),
                    nf.getString("x-c-traceid"), Long.parseLong(nf.getString("t")), ctx);
            byte[] raw = Base64.getDecoder().decode(got.get("x-sgext"));
            int fc = raw[1] & 0xff;
            System.out.println("[SG_SCAN] sign sgextLen=" + raw.length + " count=" + fc
                    + " b64Len=" + got.get("x-sgext").length());

            // 扫描 guest 堆：找 0x24 0x13/0x14 且后续 8 字节与 raw 前 8 字节一致的 buffer
            com.github.unidbg.memory.Memory mem = emu.getMemory();
            int hits = 0;
            for (long page = 0x40000000L; page < 0x42000000L; page += 0x1000L) {
                byte[] buf;
                try { buf = mem.pointer(page).getByteArray(0, 0x1000); } catch (Throwable t) { continue; }
                if (buf == null) continue;
                for (int i = 0; i < buf.length - 8; i++) {
                    if ((buf[i] & 0xff) == 0x24 && (buf[i + 1] & 0xff) == fc) {
                        long addr = page + i;
                        // 比对前 8 字节
                        boolean match = true;
                        for (int j = 0; j < Math.min(8, raw.length); j++) {
                            if ((buf[i + j] & 0xff) != (raw[j] & 0xff)) { match = false; break; }
                        }
                        StringBuilder sb = new StringBuilder();
                        for (int j = 0; j < Math.min(32, buf.length - i); j++)
                            sb.append(String.format("%02x ", buf[i + j] & 0xff));
                        System.out.printf("[SG_SCAN] CAND addr=0x%x prefixMatch=%s bytes=%s%n", addr, match, sb);
                        if (++hits >= 40) break;
                    }
                }
                if (hits >= 40) break;
            }
            System.out.println("[SG_SCAN] candidates=" + hits);
        } finally { SecurityGuardEngine.resetForProbe(); }
    }
}

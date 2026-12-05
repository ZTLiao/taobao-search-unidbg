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
 * 低开销字节级只读探针：把 70102 期间每次写内存按字节展开进环形缓冲，
 * 签名后用最终 x-sgext 的 fieldCount 与 XOR key，离线定位：
 *   (a) magic 头 "24 <count>" 的写入 PC / 地址；
 *   (b) 编码后字段标记 (1e^k0, 6e^k1) 的写入 PC / 地址。
 * 环形缓冲固定大小，避免全量记录改变模拟器行为。不发包、不发短信、不改输出。
 */
class SgSgextByteTraceTest {

    @Test
    void traceBytes() throws Exception {
        java.nio.file.Path path = Paths.get("target/native-form.json");
        if (!Files.isRegularFile(path)) { System.out.println("[SG_BYTE] SKIP"); return; }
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
            if (module == null) { System.out.println("[SG_BYTE] SKIP module"); return; }
            final long base = module.base;

            final int CAP = 1 << 22; // 4194304 byte slots
            final long[] pcArr = new long[CAP];
            final long[] addrArr = new long[CAP];
            final byte[] byteArr = new byte[CAP];
            final int[] cursor = {0};
            final long[] totalWrites = {0};
            final class Hook implements WriteHook {
                com.github.unidbg.arm.backend.UnHook unhook;
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { this.unhook = h; }
                @Override public void detach() { if (unhook != null) unhook.unhook(); }
                @Override public void hook(Backend backend, long address, int size, long value, Object userData) {
                    totalWrites[0]++;
                    long pc = backend.reg_read(260).longValue();
                    int n = Math.min(Math.max(size, 1), 8);
                    for (int j = 0; j < n; j++) {
                        int idx = cursor[0] & (CAP - 1);
                        pcArr[idx] = pc;
                        addrArr[idx] = address + j;
                        byteArr[idx] = (byte) (value >>> (j * 8));
                        cursor[0]++;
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

            byte[] raw = Base64.getDecoder().decode(got.get("x-sgext"));
            int fc = raw[1] & 0xff;
            int k0, k1;
            if ((fc & 1) == 0) {
                k0 = (raw[2] ^ 0x23) & 0xff;
                k1 = (raw[3] ^ 0x31) & 0xff;
            } else {
                k0 = (raw[2] ^ 0x31) & 0xff;
                k1 = (raw[3] ^ 0x23) & 0xff;
            }
            System.out.printf("[SG_BYTE] writes=%d ringBytes=%d sgextLen=%d count=%02x key=%02x,%02x%n",
                    totalWrites[0], Math.min(cursor[0], CAP), raw.length, fc, k0, k1);

            int n = (int) Math.min(cursor[0], CAP);
            int startIdx = (cursor[0] - n) & (CAP - 1);
            int[] A = new int[n];
            long[] PCs = new long[n];
            long[] ADDRs = new long[n];
            for (int i = 0; i < n; i++) {
                int idx = (startIdx + i) & (CAP - 1);
                A[i] = byteArr[idx] & 0xff;
                PCs[i] = pcArr[idx];
                ADDRs[i] = addrArr[idx];
            }

            // (a) magic 头：连续字节 0x24,0x13 或 0x24,0x14，且地址连续
            int headerHits = 0;
            for (int i = 0; i + 1 < n; i++) {
                if (A[i] == 0x24 && A[i + 1] == fc && ADDRs[i + 1] == ADDRs[i] + 1) {
                    if (headerHits < 30) {
                        System.out.printf("[SG_BYTE] HEADER i=%d addr=0x%x pc=0x%x rel=0x%x bytes=%02x %02x %02x %02x%n",
                                i, ADDRs[i], PCs[i], PCs[i] - base, A[i], A[i+1],
                                i+2<n?A[i+2]:0, i+3<n?A[i+3]:0);
                    }
                    headerHits++;
                }
            }
            System.out.println("[SG_BYTE] headerHits=" + headerHits);

            // (b) 编码后字段标记，key 相位交替：位置偶用 k0、奇用 k1。
            //     由于不知道 body 起点，两种相位都试。
            int[][] pairs = {
                {0x1e ^ k0, 0x6e ^ k1},
                {0x1e ^ k1, 0x6e ^ k0},
            };
            for (int p = 0; p < pairs.length; p++) {
                int x = pairs[p][0], y = pairs[p][1];
                int hits = 0;
                java.util.Map<Long,Integer> hist = new java.util.LinkedHashMap<Long,Integer>();
                for (int i = 0; i + 1 < n; i++) {
                    if (A[i] == x && A[i + 1] == y && ADDRs[i + 1] == ADDRs[i] + 1) {
                        hits++;
                        Long rel = Long.valueOf(PCs[i] - base);
                        Integer c = hist.get(rel);
                        hist.put(rel, c == null ? 1 : c + 1);
                        if (hits <= 25) {
                            System.out.printf("[SG_BYTE] MARKER phase=%d i=%d addr=0x%x pc=0x%x rel=0x%x%n",
                                    p, i, ADDRs[i], PCs[i], PCs[i] - base);
                        }
                    }
                }
                System.out.printf("[SG_BYTE] phase=%d marker %02x %02x hits=%d distinctPc=%d hist=",
                        p, x, y, hits, hist.size());
                for (java.util.Map.Entry<Long,Integer> e : hist.entrySet())
                    System.out.printf("0x%x:%d ", e.getKey(), e.getValue());
                System.out.println();
            }

            // (c) 更严格：1e 6e type id 7c 的编码后记录头（type/id 任意）
            for (int p = 0; p < 2; p++) {
                int m0 = (p == 0) ? (0x1e ^ k0) : (0x1e ^ k1);
                int m1 = (p == 0) ? (0x6e ^ k1) : (0x6e ^ k0);
                int m4 = (p == 0) ? (0x7c ^ k0) : (0x7c ^ k1);
                int hits = 0;
                java.util.Map<Long,Integer> hist = new java.util.LinkedHashMap<Long,Integer>();
                for (int i = 0; i + 4 < n; i++) {
                    if (A[i] == m0 && A[i + 1] == m1 && A[i + 4] == m4
                            && ADDRs[i + 4] == ADDRs[i] + 4) {
                        hits++;
                        Long rel = Long.valueOf(PCs[i] - base);
                        Integer c = hist.get(rel);
                        hist.put(rel, c == null ? 1 : c + 1);
                        if (hits <= 25) {
                            System.out.printf("[SG_BYTE] RECORD phase=%d i=%d addr=0x%x pc=0x%x rel=0x%x bytes=%02x %02x %02x %02x %02x%n",
                                    p, i, ADDRs[i], PCs[i], PCs[i] - base,
                                    A[i], A[i+1], A[i+2], A[i+3], A[i+4]);
                        }
                    }
                }
                System.out.printf("[SG_BYTE] RECORD phase=%d pattern=%02x %02x ?? ?? %02x hits=%d distinctPc=%d hist=",
                        p, m0, m1, m4, hits, hist.size());
                for (java.util.Map.Entry<Long,Integer> e : hist.entrySet())
                    System.out.printf("0x%x:%d ", e.getKey(), e.getValue());
                System.out.println();
            }
        } finally { SecurityGuardEngine.resetForProbe(); }
    }
}

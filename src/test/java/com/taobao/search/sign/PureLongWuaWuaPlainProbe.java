package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 通过「输出密文反查写 PC」定位 70102 x-mini-wua 的最终加密/编码点，
 * 在写密文瞬间 dump 寄存器与邻近内存，拿到加密前明文结构。
 */
public class PureLongWuaWuaPlainProbe {
    static final String APP_KEY = "21646297";
    static final int[] REGS = {
            unicorn.Arm64Const.UC_ARM64_REG_X0, unicorn.Arm64Const.UC_ARM64_REG_X1,
            unicorn.Arm64Const.UC_ARM64_REG_X2, unicorn.Arm64Const.UC_ARM64_REG_X3,
            unicorn.Arm64Const.UC_ARM64_REG_X4, unicorn.Arm64Const.UC_ARM64_REG_X5,
            unicorn.Arm64Const.UC_ARM64_REG_X6, unicorn.Arm64Const.UC_ARM64_REG_X7,
            unicorn.Arm64Const.UC_ARM64_REG_X8, unicorn.Arm64Const.UC_ARM64_REG_X9
    };
    static final Map<Long, Deque<String>> RING = new HashMap<Long, Deque<String>>();
    static int totalWrites = 0;
    static int asciiWrites = 0;
    static long base;

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }

    static String ascii(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static boolean isB64Char(int c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '+' || c == '/' || c == '=';
    }

    static List<Long> scan(Backend bk, byte[] nb, int max) {
        List<Long> out = new ArrayList<Long>();
        for (long addr = 0x40000000L; addr < 0x80000000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) if (mem[off + i] != nb[i]) { ok = false; break; }
                if (ok) {
                    out.add(addr + off);
                    if (out.size() >= max) return out;
                }
            }
        }
        return out;
    }

    static void record(Backend b, long address, int size, long value, long pc, long lr) {
        totalWrites++;
        if (size < 1 || size > 8) return;
        for (int i = 0; i < size; i++) {
            if (!isB64Char((int) ((value >>> (i * 8)) & 0xff))) return;
        }
        asciiWrites++;
        Long page = address & ~0xFFFL;
        Deque<String> q = RING.get(page);
        if (q == null) { q = new ArrayDeque<String>(); RING.put(page, q); }
        if (q.size() >= 64) q.pollFirst();
        StringBuilder sb = new StringBuilder();
        sb.append("addr=0x").append(Long.toHexString(address))
                .append(" size=").append(size)
                .append(" val=").append(Long.toHexString(value))
                .append(" pc=so+0x").append(Long.toHexString(pc - base))
                .append(" lr=so+0x").append(Long.toHexString(lr - base));
        for (int i = 0; i < 4; i++) {
            long rv = b.reg_read(REGS[i]).longValue();
            sb.append(" x").append(i).append("=0x").append(Long.toHexString(rv));
        }
        q.addLast(sb.toString());
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        base = engine.module().base;
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h0 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        String w0 = h0.get("x-mini-wua");
        byte[] raw0 = Base64.getDecoder().decode(w0.substring(1));
        byte[] cipher0 = new byte[raw0.length - 10];
        System.arraycopy(raw0, 10, cipher0, 0, cipher0.length);
        System.out.println("[WPLAIN] BASE wua=" + w0 + " raw=" + raw0.length
                + " env=" + hex(java.util.Arrays.copyOf(raw0, 10)));
        System.out.println("[WPLAIN] CIPHER=" + hex(cipher0));

        bk.hook_add_new(new WriteHook() {
            @Override public void hook(Backend b, long address, int size, long value, Object user) {
                if (address < 0x40800000L || address >= 0x42800000L) return;
                long pc = b.reg_read(260).longValue();
                long lr = b.reg_read(2).longValue();
                record(b, address, size, value, pc, lr);
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, 0x40800000L, 0x42800000L, "wplain-wide");

        Map<String, String> h1 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        String w1 = h1.get("x-mini-wua");
        System.out.println("[WPLAIN] AFTER miniLen=" + w1.length()
                + " totalWrites=" + totalWrites + " asciiWrites=" + asciiWrites);
        List<Long> hits = scan(bk, w1.getBytes(StandardCharsets.US_ASCII), 8);
        System.out.println("[WPLAIN] W1_HITS=" + hits.size());
        for (long a : hits) {
            Long page = a & ~0xFFFL;
            Deque<String> q = RING.get(page);
            System.out.println("[WPLAIN]   @0x" + Long.toHexString(a) + " ring=" + (q == null ? 0 : q.size()));
            if (q != null) {
                for (String s : q) {
                    long addr = Long.parseLong(s.substring(s.indexOf("addr=0x") + 7, s.indexOf(" size=")), 16);
                    if (addr >= a - 8 && addr < a + w1.length() + 8) System.out.println("[WPLAIN]     " + s);
                }
            }
        }
        Map<String, Integer> pcHist = new HashMap<String, Integer>();
        for (Deque<String> q : RING.values()) {
            for (String s : q) {
                int p = s.indexOf(" pc=so+0x");
                String pc = s.substring(p + 9, s.indexOf(" lr=", p));
                Integer n = pcHist.get(pc);
                pcHist.put(pc, n == null ? 1 : n + 1);
            }
        }
        List<Map.Entry<String, Integer>> sorted = new ArrayList<Map.Entry<String, Integer>>(pcHist.entrySet());
        sorted.sort((x, y) -> y.getValue() - x.getValue());
        System.out.println("[WPLAIN] PC_HIST distinct=" + sorted.size());
        for (int i = 0; i < Math.min(25, sorted.size()); i++)
            System.out.println("[WPLAIN]   pc=so+0x" + sorted.get(i).getKey() + " n=" + sorted.get(i).getValue());
    }
}

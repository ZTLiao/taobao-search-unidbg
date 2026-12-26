package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * 挂钩白盒 AES 加密循环：
 *   so+0x118a84 : 0x118a60 AES-CBC 加密循环 bl #0x119cd8 返回点
 *                 [x21-0x10]=原始明文块, [sp+0x30]=CBC前一块/IV, [x20]=密文块
 *   so+0x1188cc : 0x1188b4 AES-ECB 单块循环 bl #0x119cd8 返回点
 *                 [x2]=明文块, [x1]=密文块
 * 用最终 70102 x-mini-wua 密文反查匹配块序列，恢复完整明文与 IV。
 */
public class PureLongWuaAesBlockProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static final int RING = 2048;
    static final List<Block> ring = new ArrayList<Block>(RING);
    static int total = 0;

    static class Block {
        int seq;
        int mode; // 0=CBC, 1=ECB
        byte[] pt;
        byte[] prev;
        byte[] ct;
    }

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

    static void push(Backend bk, int mode) {
        try {
            long sp = bk.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
            long x20 = bk.reg_read(Arm64Const.UC_ARM64_REG_X20).longValue();
            long x21 = bk.reg_read(Arm64Const.UC_ARM64_REG_X21).longValue();
            long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
            long x2 = bk.reg_read(Arm64Const.UC_ARM64_REG_X2).longValue();
            if (sp < 0x10000L || sp > 0xc0000000L) return;
            Block blk = new Block();
            blk.seq = ++total;
            blk.mode = mode;
            if (mode == 0) {
                blk.pt = x21 >= 16 ? bk.mem_read(x21 - 16L, 16) : new byte[16];
                blk.prev = bk.mem_read(sp + 0x30L, 16);
                blk.ct = x20 > 0x10000L && x20 < 0xc0000000L ? bk.mem_read(x20, 16) : new byte[16];
            } else {
                blk.pt = x2 > 0x10000L && x2 < 0xc0000000L ? bk.mem_read(x2, 16) : new byte[16];
                blk.prev = bk.mem_read(sp + 0xd0L, 16);
                blk.ct = x1 > 0x10000L && x1 < 0xc0000000L ? bk.mem_read(x1, 16) : new byte[16];
            }
            ring.add(blk);
            if (ring.size() > RING) ring.remove(0);
        } catch (Throwable ignore) { }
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
        System.setProperty("unidbg.so-path", "samples/libsgmainso-6.8.260901.so");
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
        Backend b = engine.emulator().getBackend();
        CodeHook aesHook = new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                push(bk, address == base + 0x118a84L ? 0 : 1);
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        };
        b.hook_add_new(aesHook, base + 0x118a84L, base + 0x118a88L, "aescbc");
        b.hook_add_new(aesHook, base + 0x1188ccL, base + 0x1188d0L, "aesecb");
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        System.out.println("[AESBLK] ---- 70102 start ----");
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        String w = h.get("x-mini-wua");
        byte[] raw = java.util.Base64.getDecoder().decode(w.substring(1));
        byte[] env = Arrays.copyOf(raw, 10);
        byte[] cipher = Arrays.copyOfRange(raw, 10, raw.length);
        System.out.println("[AESBLK] miniLen=" + w.length() + " raw=" + raw.length
                + " env=" + hex(env) + " cipher=" + hex(cipher) + " totalBlocks=" + total);

        int nblk = cipher.length / 16;
        byte[] lastCt = Arrays.copyOfRange(cipher, cipher.length - 16, cipher.length);
        boolean matched = false;
        for (int start = ring.size() - 1; start >= 0; start--) {
            Block last = ring.get(start);
            if (!Arrays.equals(last.ct, lastCt)) continue;
            List<Block> hit = new ArrayList<Block>();
            int p = start;
            for (int k = nblk - 1; k >= 0; k--, p--) {
                if (p < 0) break;
                Block cur = ring.get(p);
                if (!Arrays.equals(cur.ct, Arrays.copyOfRange(cipher, k * 16, k * 16 + 16))) break;
                hit.add(0, cur);
            }
            if (hit.size() != nblk) continue;
            matched = true;
            System.out.println("[AESBLK] MATCH ringPos=" + start + " blocks=" + hit.size());
            for (int k = 0; k < hit.size(); k++) {
                Block blk = hit.get(k);
                System.out.println("[AESBLK]   blk#" + k + " seq=" + blk.seq + " mode=" + blk.mode);
                System.out.println("[AESBLK]     PT  =" + hex(blk.pt) + " | " + ascii(blk.pt));
                System.out.println("[AESBLK]     PREV=" + hex(blk.prev));
                System.out.println("[AESBLK]     CT  =" + hex(blk.ct));
            }
            StringBuilder plain = new StringBuilder();
            for (Block blk : hit) plain.append(hex(blk.pt));
            System.out.println("[AESBLK] FULL_PLAIN=" + plain);
            System.out.println("[AESBLK] IV_OR_PREV0=" + hex(hit.get(0).prev));
            break;
        }
        if (!matched) {
            System.out.println("[AESBLK] NO_MATCH; diag cipher blocks:");
            for (int k = 0; k < nblk; k++) {
                byte[] cb = Arrays.copyOfRange(cipher, k * 16, k * 16 + 16);
                int hits = 0;
                for (Block blk : ring) if (Arrays.equals(blk.ct, cb)) hits++;
                System.out.println("[AESBLK]   cipher#" + k + " hits=" + hits + " " + hex(cb));
            }
            System.out.println("[AESBLK] diag last 30 blocks:");
            for (int i = Math.max(0, ring.size() - 30); i < ring.size(); i++) {
                Block blk = ring.get(i);
                System.out.println("[AESBLK]   #" + i + " seq=" + blk.seq + " m=" + blk.mode
                        + " PT=" + hex(blk.pt) + " | " + ascii(blk.pt)
                        + " PREV=" + hex(blk.prev) + " CT=" + hex(blk.ct) + " | " + ascii(blk.ct));
            }
        }
    }
}

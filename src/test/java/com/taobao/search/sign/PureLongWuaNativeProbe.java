package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.taobao.search.jni.TaobaoJni;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;

/**
 * 纯服务端「设备指纹 B」native 注入探针。
 *
 * 目的：验证把纯服务端自产 sdfsd-0 / eeid / x1 注入 unidbg guest 态后，
 * libsgmainso-6.8.260901.so 的 70102 是否切到长 wua 分支（miniLen 293）。
 * 完全不读取真机抓包或真机 rootfs；输入仅为 config/pure-long-wua-state.json
 * 与 config/pure-server-device.json。
 *
 * 运行：
 *   java -cp "target/test-classes;target/classes;$(cat target/cp.txt)" \
 *     -Dexport.profile=config/pure-server-device.json \
 *     -Dexport.data=target/pure-server-data-sim.json \
 *     -Dsg.long-wua-state=config/pure-long-wua-state.json \
 *     com.taobao.search.sign.PureLongWuaNativeProbe
 */
public class PureLongWuaNativeProbe {

    static final String APP_KEY = "21646297";
    static final byte[] SG_KEY = hex("37871b9b91212f977bc064eb7dc297fb");
    static final byte[] KNOWN_HEAD = hex("131d911e784cf3f4");

    static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    static byte[] aesCbc(int mode, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
        SecretKeySpec k = new SecretKeySpec(SG_KEY, "AES");
        IvParameterSpec iv = new IvParameterSpec(SG_KEY);
        c.init(mode, k, iv);
        return c.doFinal(data);
    }

    static String report(String tag, Map<String, String> h) {
        String mini = h.get("x-mini-wua");
        String gst = h.get("x-gst");
        System.out.println("[PROBE] " + tag + " miniLen=" + (mini == null ? -1 : mini.length())
                + " miniHead=" + (mini == null ? "-" : mini.substring(0, Math.min(24, mini.length())))
                + " gstLen=" + (gst == null ? -1 : gst.length()));
        return mini == null ? "" : mini;
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String statePath = System.getProperty("sg.long-wua-state", "config/pure-long-wua-state.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        JSONObject state = JSON.parseObject(new String(Files.readAllBytes(Paths.get(statePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        // 诊断：真机 MemoryAccessMonitor 定位到的 .4jjd 只读消费 PC（libsgmainso-6.8.260901.so）
        if (Boolean.getBoolean("probe.jjd.pc")) {
            final long baseAddr = engine.module().base;
            long[] pcs = {0x18d6b0L, 0x18bd04L, 0x17c584L};
            for (final long off : pcs) {
                engine.emulator().getBackend().hook_add_new(new com.github.unidbg.arm.backend.CodeHook() {
                    int n = 0;
                    @Override public void hook(Backend b, long address, int size, Object user) {
                        n++;
                        if (n > 24) return;
                        try {
                            long lr = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                            long x0 = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                            long x1 = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                            long x2 = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                            String head = "";
                            if (x0 > 0x10000L) {
                                byte[] m = b.mem_read(x0, 32);
                                StringBuilder sb = new StringBuilder();
                                for (byte c : m) sb.append((c >= 32 && c < 127) ? (char) c : '.');
                                head = " x0mem=" + toHex(m, 16) + " '" + sb + "'";
                            }
                            System.out.println("[JJD_PC] so+0x" + Long.toHexString(off) + " #" + n
                                    + " x0=0x" + Long.toHexString(x0) + " x1=0x" + Long.toHexString(x1)
                                    + " x2=0x" + Long.toHexString(x2)
                                    + " lr=so+0x" + Long.toHexString(lr - baseAddr) + head);
                        } catch (Throwable ignore) { }
                    }
                    @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                    @Override public void detach() { }
                }, baseAddr + off, baseAddr + off + 4L, "jjd-pc-" + Long.toHexString(off));
            }
            System.out.println("[JJD_PC] hooks installed on 0x18d6b0 0x18bd04 0x17c584");
        }
        // 诊断：repTg.json 硬件上报响应消费点（so+0x1b0afc FFI 闭包返回）
        if (Boolean.getBoolean("probe.hook.net")) {
            final long baseAddr = engine.module().base;
            engine.emulator().getBackend().hook_add_new(new com.github.unidbg.arm.backend.CodeHook() {
                @Override public void hook(Backend b, long address, int size, Object user) {
                    try {
                        long x0 = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                        byte[] head = x0 > 0x10000L ? b.mem_read(x0, 160) : new byte[0];
                        StringBuilder sb = new StringBuilder();
                        for (byte c : head) sb.append((c >= 32 && c < 127) ? (char) c : '.');
                        String s = sb.toString();
                        System.out.println("[PROBE_NET] so+0x" + Long.toHexString(address - baseAddr)
                                + " x0=0x" + Long.toHexString(x0)
                                + " x1=0x" + Long.toHexString(b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue())
                                + " head=" + s.substring(0, Math.min(120, s.length())));
                    } catch (Throwable ignore) { }
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                @Override public void detach() { }
            }, baseAddr + 0x1b0af0L, baseAddr + 0x1b0b00L, "probe-net-consumer");
        }
        Map<String, String> base = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        report("baseline", base);
        if (Boolean.getBoolean("probe.dump.token")) {
            byte[] needle = "\"sdfsd-0\"".getBytes(StandardCharsets.US_ASCII);
            int tn = 0;
            for (long addr = 0x40000000L; addr < 0x44000000L; addr += 0x100000L) {
                byte[] mem;
                try { mem = engine.emulator().getBackend().mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                for (int off = 0; off + needle.length <= mem.length; off++) {
                    boolean ok = true;
                    for (int i = 0; i < needle.length; i++) if (mem[off + i] != needle[i]) { ok = false; break; }
                    if (!ok) continue;
                    tn++;
                    if (tn > 3) break;
                    int s = Math.max(0, off - 256), e = Math.min(mem.length, off + 1536);
                    String txt = new String(mem, s, e - s, StandardCharsets.ISO_8859_1);
                    System.out.println("[TOKEN_GUEST] #" + tn + " @0x" + Long.toHexString(addr + off)
                            + " start=0x" + Long.toHexString(addr + s) + " len=" + (e - s));
                    System.out.println("[TOKEN_GUEST_TEXT] #" + tn + " " + txt.replace("\0", "."));
                }
                if (tn > 3) break;
            }
            System.out.println("[TOKEN_GUEST] hits=" + tn);
        }
        if (Boolean.getBoolean("probe.scan.eeid")) {
            byte[] eeidNeedle = state.getString("eeid").getBytes(StandardCharsets.US_ASCII);
            byte[] m1gNeedle = "a_11_201_M1g".getBytes(StandardCharsets.US_ASCII);
            int n = 0, m = 0;
            for (long addr = 0x40000000L; addr < 0x46000000L; addr += 0x100000L) {
                byte[] mem;
                try { mem = engine.emulator().getBackend().mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                for (int off = 0; off + eeidNeedle.length <= mem.length; off++) {
                    int i = 0;
                    while (i < eeidNeedle.length && mem[off + i] == eeidNeedle[i]) i++;
                    if (i == eeidNeedle.length) {
                        n++;
                        if (n <= 10) System.out.println("[PROBE] eeid guest hit @0x" + Long.toHexString(addr + off));
                    }
                    i = 0;
                    while (i < m1gNeedle.length && mem[off + i] == m1gNeedle[i]) i++;
                    if (i == m1gNeedle.length) {
                        m++;
                        if (m <= 10) System.out.println("[PROBE] M1g guest hit @0x" + Long.toHexString(addr + off));
                    }
                }
            }
            System.out.println("[PROBE] eeid guest hits=" + n + " M1g guest hits=" + m);
        }
        // 黄金对照：把 guest 中 SGSAFETOKEN_IN 的全部等长字段按真机 JSON 覆盖，
        // 判定长短分支是否由 stid45-0 + sdfsd-0 成对绑定驱动（仅定位，非最终自产路径）。
        String realTokenJson = System.getProperty("probe.inject.real-token", "");
        if (!realTokenJson.isEmpty()) {
            JSONObject tj = JSON.parseObject(new String(Files.readAllBytes(Paths.get(realTokenJson)), StandardCharsets.UTF_8));
            String[] fields = {"rck", "mv", "probe", "sdfsd-0", "tpkg", "stid45-0", "rt_cdn_url0"};
            int total = 0;
            for (long addr = 0x40000000L; addr < 0x44000000L; addr += 0x100000L) {
                byte[] mem;
                try { mem = engine.emulator().getBackend().mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                int js = -1;
                for (int off = 0; off + 12 <= mem.length; off++) {
                    if (mem[off] == '{' && mem[off + 1] == '"' && mem[off + 2] == 'r'
                            && mem[off + 3] == 'c' && mem[off + 4] == 'k') { js = off; break; }
                }
                if (js < 0) continue;
                int je = -1;
                for (int off = js; off + 1 < mem.length; off++) {
                    if (mem[off] == '}' && mem[off + 1] == 0) { je = off; break; }
                }
                if (je < 0) je = Math.min(mem.length, js + 1400);
                boolean changed = false;
                for (String key : fields) {
                    String val = tj.getString(key);
                    if (val == null) continue;
                    String pat = "\"" + key + "\":\"";
                    byte[] pb = pat.getBytes(StandardCharsets.US_ASCII);
                    byte[] vb = val.getBytes(StandardCharsets.US_ASCII);
                    for (int off = js; off + pb.length + vb.length + 1 <= je; off++) {
                        boolean ok = true;
                        for (int i = 0; i < pb.length; i++) if (mem[off + i] != pb[i]) { ok = false; break; }
                        if (!ok) continue;
                        int vs = off + pb.length;
                        if (mem[vs + vb.length] != '"') continue;
                        System.arraycopy(vb, 0, mem, vs, vb.length);
                        total++;
                        changed = true;
                        break;
                    }
                }
                if (changed) {
                    engine.emulator().getBackend().mem_write(addr, mem);
                    System.out.println("[PROBE] real-token patched @0x" + Long.toHexString(addr + js)
                            + " jsonLen=" + (je - js + 1));
                }
            }
            System.out.println("[PROBE] real-token field replacements=" + total);
            report("after-real-token", engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                    data, "7i6b2e2e", t + 4, ctx));
            return;
        }
        System.out.println("[PROBE] pure state: eeid=" + state.getString("eeid")
                + " sdfsd0=" + state.getString("sdfsd0")
                + " x1=" + state.getString("x1").substring(0, 32) + "...");

        Backend b = engine.emulator().getBackend();
        byte[] ourCipher = Base64.getDecoder().decode(state.getString("sdfsd0"));
        byte[] ourX1 = aesCbc(Cipher.DECRYPT_MODE, ourCipher);
        System.out.println("[PROBE] our x1 " + toHex(ourX1, 16));

        // 1) 扫描 guest 内存中 128B sdfsd-0 二进制密文（按已知首 8B 或解密命中 "BSTATEB"）
        int hitHead = 0, hitX1 = 0;
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + 128 <= mem.length; off += 4) {
                boolean match = true;
                for (int i = 0; i < KNOWN_HEAD.length; i++) {
                    if (mem[off + i] != KNOWN_HEAD[i]) { match = false; break; }
                }
                if (match) {
                    hitHead++;
                    byte[] block = new byte[128];
                    System.arraycopy(mem, off, block, 0, 128);
                    b.mem_write(addr + off, ourCipher);
                } else {
                    byte[] block = new byte[128];
                    System.arraycopy(mem, off, block, 0, 128);
                    try {
                        byte[] dec = aesCbc(Cipher.DECRYPT_MODE, block);
                        if (dec[0] == 'B' && dec[1] == 'S' && dec[2] == 'T' && dec[3] == 'A') {
                            hitX1++;
                        }
                    } catch (Throwable ignore) { }
                }
            }
        }
        System.out.println("[PROBE] sdfsd-0 binary cipher hits=" + hitHead + " ourX1Already=" + hitX1);
        Map<String, String> afterCipher = engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                data, "7i6b2e2e", t + 1, ctx);
        report("after-sdfsd0-cipher", afterCipher);

        // 2) 把 guest 中 172B ASCII "009&...sdfsd-0" 值替换为纯服务端自产密文
        String ascii = "009&2d0916bf" + state.getString("sdfsd0");
        byte[] asciiBytes = ascii.getBytes(StandardCharsets.US_ASCII);
        int asciiHits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + 12 <= mem.length; off++) {
                if (mem[off] == '0' && mem[off + 1] == '0' && mem[off + 2] == '9'
                        && mem[off + 3] == '&' && mem[off + 4] == '2' && mem[off + 5] == 'd') {
                    // 仅替换紧邻 "sdfsd-0" 的值，避免误伤其它 009& 字段
                    byte[] before = new byte[24];
                    int blen = Math.min(24, off);
                    if (blen > 0) {
                        System.arraycopy(mem, off - blen, before, 0, blen);
                        if (new String(before, 0, blen, StandardCharsets.ISO_8859_1).contains("sdfsd-0")) {
                            b.mem_write(addr + off, asciiBytes);
                            asciiHits++;
                        }
                    }
                }
            }
        }
        System.out.println("[PROBE] ascii sdfsd-0 hits=" + asciiHits);
        Map<String, String> afterAscii = engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                data, "7i6b2e2e", t + 2, ctx);
        report("after-sdfsd0-ascii", afterAscii);

        // 2b) 黄金对照：把 guest 中 184 字符的 sdfsd-0 等长替换为外部输入的真机 sdfsd-0，
        // 验证 sdfsd-0 是否为长短 wua 分支的唯一开关（仅用于定位，不是最终自产路径）。
        String realSdfsdJson = System.getProperty("probe.inject.real-sdfsd", "");
        if (!realSdfsdJson.isEmpty()) {
            JSONObject tj = JSON.parseObject(new String(Files.readAllBytes(Paths.get(realSdfsdJson)), StandardCharsets.UTF_8));
            String realVal = tj.getString("sdfsd-0");
            if (realVal != null && realVal.length() == 184) {
                byte[] realBytes = realVal.getBytes(StandardCharsets.US_ASCII);
                int rh = 0;
                for (long addr = start; addr < end; addr += chunk) {
                    byte[] mem;
                    try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
                    boolean changed = false;
                    for (int off = 0; off + 184 <= mem.length; off++) {
                        if (mem[off] != '0' || mem[off + 1] != '0' || mem[off + 2] != '9' || mem[off + 3] != '&') continue;
                        String s = new String(mem, off, 184, StandardCharsets.ISO_8859_1);
                        if (!s.startsWith("009&2d0916bf")) continue;
                        String before = new String(mem, Math.max(0, off - 24), Math.min(24, off), StandardCharsets.ISO_8859_1);
                        if (!before.contains("sdfsd-0")) continue;
                        System.arraycopy(realBytes, 0, mem, off, 184);
                        changed = true;
                        rh++;
                    }
                    if (changed) b.mem_write(addr, mem);
                }
                System.out.println("[PROBE] real sdfsd-0 equal-length replace hits=" + rh);
                report("after-real-sdfsd0", engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                        data, "7i6b2e2e", t + 3, ctx));
            } else {
                System.out.println("[PROBE] invalid real sdfsd-0 len=" + (realVal == null ? -1 : realVal.length()));
            }
        }

        // 3) 注入纯服务端 eeid 与 x1 到独立 4KB 页，供后续 native 缓存指针定位
        long page = 0x45100000L;
        b.mem_map(page, 0x1000L, 7);
        byte[] eeid = state.getString("eeid").getBytes(StandardCharsets.US_ASCII);
        b.mem_write(page, eeid);
        b.mem_write(page + 0x100, ourX1);
        b.mem_write(page + 0x200, hex(state.getString("state40")));
        System.out.println("[PROBE] injected eeid/x1/state40 at 0x45100000");
    }

    static String toHex(byte[] data, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, data.length); i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        return sb.toString();
    }
}

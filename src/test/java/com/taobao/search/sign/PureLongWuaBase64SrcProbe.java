package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 挂钩 so+0x14ef10（字符串缓冲追加 memcpy 调用点），
 * 捕获写入 x-mini-wua 字符串的源缓冲 x1，并 dump 其前后内存以定位 base64/明文来源。
 */
public class PureLongWuaBase64SrcProbe {
    static final String APP_KEY = "21646297";
    static int hits = 0;
    static String lastWua = "";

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

    static void install(Backend b, final long base, final long off) {
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    int w2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 < 60 || w2 > 400) return;
                    if (x1 < 0x10000L || x1 > 0xc0000000L) return;
                    byte[] src = bk.mem_read(x1, Math.min(w2, 400));
                    String s = ascii(src);
                    if (!s.startsWith("a") && !s.startsWith("FKr2_")) return;
                    int alpha = 0;
                    for (byte c : src) {
                        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                                || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '_' || c == '-') alpha++;
                    }
                    if (alpha < src.length * 0.95) return;
                    System.out.println("[B64SRC] #" + (++hits) + " hook=so+0x" + Long.toHexString(off)
                            + " x0=0x" + Long.toHexString(x0) + " x1=0x" + Long.toHexString(x1) + " len=" + w2);
                    System.out.println("[B64SRC]   SRC=" + s);
                    if (w2 == 101 && s.length() == 101) lastWua = s;
                    byte[] pre = bk.mem_read(Math.max(0x40000000L, x1 - 64), 64);
                    System.out.println("[B64SRC]   PRE=" + hex(pre) + " | " + ascii(pre));
                    if (w2 == 101) {
                        byte[] raw = java.util.Base64.getDecoder().decode(s.substring(1));
                        for (long lo = x1 - 0x4000L; lo <= x1 + 0x4000L; lo += 0x1000L) {
                            byte[] mem;
                            try { mem = bk.mem_read(lo, 0x1000); } catch (Throwable ignore) { continue; }
                            for (int off = 0; off + raw.length <= mem.length; off++) {
                                boolean eq = true;
                                for (int i = 0; i < raw.length; i++) if (mem[off + i] != raw[i]) { eq = false; break; }
                                if (eq) System.out.println("[B64SRC]   RAW_AT=0x" + Long.toHexString(lo + off));
                            }
                        }
                    }
                } catch (Throwable t) {
                    System.out.println("[B64SRC] ERR " + t);
                }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + off, base + off + 4L, "b64src-" + Long.toHexString(off));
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
        long base = engine.module().base;
        Backend b = engine.emulator().getBackend();
        install(b, base, 0x14ef10L);
        install(b, base, 0x14dca0L);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[B64SRC] miniLen=" + h.get("x-mini-wua").length() + " hits=" + hits);
        if (lastWua.length() > 1) {
            byte[] raw = java.util.Base64.getDecoder().decode(lastWua.substring(1));
            System.out.println("[B64SRC] RAW_LEN=" + raw.length + " ENV=" + hex(java.util.Arrays.copyOf(raw, 10)));
            byte[] cipher = java.util.Arrays.copyOfRange(raw, 10, raw.length);
            System.out.println("[B64SRC] CIPHER=" + hex(cipher));
            for (int k = 0; k < 2; k++) {
                byte[] needle = k == 0 ? raw : cipher;
                int found = 0;
                for (long addr = 0x40000000L; addr < 0x80000000L; addr += 0x100000L) {
                    byte[] mem;
                    try { mem = b.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                    for (int off = 0; off + needle.length <= mem.length; off++) {
                        boolean ok = true;
                        for (int i = 0; i < needle.length; i++) if (mem[off + i] != needle[i]) { ok = false; break; }
                        if (ok) {
                            System.out.println("[B64SRC] NEEDLE" + k + " @0x" + Long.toHexString(addr + off));
                            found++;
                            if (found >= 8) break;
                        }
                    }
                    if (found >= 8) break;
                }
                System.out.println("[B64SRC] NEEDLE" + k + "_HITS=" + found);
            }
        }
    }
}

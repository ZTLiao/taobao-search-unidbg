package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 两段式：先抓 base64 wua 源缓冲 x1，再对所在页安装窄写钩，
 * 捕获 base64 编码写入 PC 与寄存器的原始密文/明文指针。
 */
public class PureLongWuaB64WriteProbe {
    static final String APP_KEY = "21646297";
    static long srcAddr = 0;
    static int hookHits = 0, writeHits = 0;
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
        Backend b = engine.emulator().getBackend();
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    int w2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 != 101) return;
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    byte[] src = bk.mem_read(x1, 101);
                    String s = ascii(src);
                    if (!s.startsWith("a") || !s.endsWith("=")) return;
                    srcAddr = x1;
                    hookHits++;
                    System.out.println("[B64W] SRC#" + hookHits + " @0x" + Long.toHexString(x1) + " " + s);
                    long sp = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_SP).longValue();
                    byte[] raw = java.util.Base64.getDecoder().decode(s.substring(1));
                    byte[] c16 = java.util.Arrays.copyOfRange(raw, 10, 26);
                    System.out.println("[B64W]   ENV=" + hex(java.util.Arrays.copyOf(raw, 10))
                            + " C16=" + hex(c16) + " sp=0x" + Long.toHexString(sp));
                    byte[] stack = bk.mem_read(sp, 0x400);
                    for (int off = 0; off + 16 <= stack.length; off += 8) {
                        boolean eq = true;
                        for (int i = 0; i < 16; i++) if (stack[off + i] != c16[i]) { eq = false; break; }
                        if (eq) System.out.println("[B64W]   STACK_C16 @sp+0x" + Integer.toHexString(off));
                        long ptr = 0;
                        for (int i = 0; i < 8; i++) ptr |= (stack[off + i] & 0xffL) << (i * 8);
                        if (ptr > 0x40000000L && ptr < 0x42800000L) {
                            try {
                                byte[] m = bk.mem_read(ptr, 16);
                                eq = true;
                                for (int i = 0; i < 16; i++) if (m[i] != c16[i]) { eq = false; break; }
                                if (eq) System.out.println("[B64W]   STACK_PTR @sp+0x" + Integer.toHexString(off)
                                        + " -> 0x" + Long.toHexString(ptr));
                            } catch (Throwable ignore) { }
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dca0L, base + 0x14dca4L, "b64-src");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[B64W] SIGN1 srcAddr=0x" + Long.toHexString(srcAddr));
        if (srcAddr == 0) return;

        final long lo = srcAddr & ~0xFFFL;
        final long hi = lo + 0x1000L;
        b.hook_add_new(new WriteHook() {
            @Override public void hook(Backend bk, long address, int size, long value, Object user) {
                if (size < 4 || size > 8) return;
                for (int i = 0; i < size; i++) if (!isB64Char((int) ((value >>> (i * 8)) & 0xff))) return;
                if (writeHits++ >= 60) return;
                long pc = bk.reg_read(260).longValue();
                long lr = bk.reg_read(2).longValue();
                long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                long x3 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X3).longValue();
                System.out.println("[B64W] W#" + writeHits + " addr=0x" + Long.toHexString(address)
                        + " size=" + size + " val=" + Long.toHexString(value)
                        + " pc=so+0x" + Long.toHexString(pc - base)
                        + " lr=so+0x" + Long.toHexString(lr - base)
                        + " x0=0x" + Long.toHexString(x0) + " x1=0x" + Long.toHexString(x1)
                        + " x2=" + x2 + " x3=" + x3);
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, lo, hi, "b64-w");
        System.out.println("[B64W] HOOKED 0x" + Long.toHexString(lo) + "..0x" + Long.toHexString(hi));

        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[B64W] SIGN2 miniLen=" + h.get("x-mini-wua").length()
                + " srcHits=" + hookHits + " writeHits=" + writeHits);
    }
}

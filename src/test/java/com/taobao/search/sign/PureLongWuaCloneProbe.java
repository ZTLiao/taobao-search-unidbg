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
import java.util.Map;
import java.util.TreeMap;

/**
 * 纯服务端 0x14dee0 字符串 clone 探针：与真机 frida_m1g_clone_src.js 对照，
 * 检查纯服务端是否存在 112B/82B M1g 源字符串对象，以及 0x14e19c 分配谱。
 */
public class PureLongWuaCloneProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static boolean armed = false;
    static int cloneSeq = 0, allocSeq = 0, m1gSrc = 0;
    static long lastOp = -1;
    static final Map<Integer, Integer> cloneLen = new TreeMap<Integer, Integer>();
    static final Map<Integer, Integer> allocLen = new TreeMap<Integer, Integer>();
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
    static void inc(Map<Integer, Integer> m, int k) { m.put(k, m.getOrDefault(k, 0) + 1); }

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
        try {
            byte[] tbl = b.mem_read(base + 0x2d1a90L, 0x40 * 8);
            for (int i = 0; i < 0x40; i++) {
                long v = 0;
                for (int j = 0; j < 8; j++) v |= ((long) tbl[i * 8 + j] & 0xffL) << (8 * j);
                if (v != 0) System.out.println("[CL] TBL 0x2d1a90[" + i + "]=0x" + Long.toHexString(v - base));
            }
        } catch (Throwable e) { System.out.println("[CL] TBL ERR " + e); }

        final long[] lastHandler = { -1L };
        final boolean[] dispPath = { false };
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                long x8 = bk.reg_read(Arm64Const.UC_ARM64_REG_X8).longValue();
                lastHandler[0] = x8;
                dispPath[0] = true;
                int w3 = bk.reg_read(Arm64Const.UC_ARM64_REG_W3).intValue();
                if (w3 == 0x1d) System.out.println("[CL] DISP_M1GOP w3=" + w3 + " x8=0x" + Long.toHexString(x8 - base));
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x162e48L, base + 0x162e4cL, "cl-disp");

        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                long fn = bk.reg_read(Arm64Const.UC_ARM64_REG_X19).longValue() - base;
                lastOp = fn;
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x161bdcL, base + 0x161be0L, "cl-op");

        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    if (x0 < 0x10000L || x0 > 0xc0000000L) return;
                    int len = bk.mem_read(x0 + 8, 4)[0] & 0xff;
                    len |= (bk.mem_read(x0 + 9, 4)[0] & 0xff) << 8;
                    len |= (bk.mem_read(x0 + 10, 4)[0] & 0xff) << 16;
                    len |= (bk.mem_read(x0 + 11, 4)[0] & 0xff) << 24;
                    long ptr = ((long) bk.mem_read(x0, 8)[0] & 0xff)
                            | (((long) bk.mem_read(x0 + 1, 8)[0] & 0xff) << 8)
                            | (((long) bk.mem_read(x0 + 2, 8)[0] & 0xff) << 16)
                            | (((long) bk.mem_read(x0 + 3, 8)[0] & 0xff) << 24)
                            | (((long) bk.mem_read(x0 + 4, 8)[0] & 0xff) << 32)
                            | (((long) bk.mem_read(x0 + 5, 8)[0] & 0xff) << 40)
                            | (((long) bk.mem_read(x0 + 6, 8)[0] & 0xff) << 48)
                            | (((long) bk.mem_read(x0 + 7, 8)[0] & 0xff) << 56);
                    if (len < 0 || len > 8192 || ptr < 0x10000L || ptr > 0xc0000000L) return;
                    cloneSeq++;
                    inc(cloneLen, len);
                    if (dispPath[0] && len >= 80 && len <= 300) {
                        System.out.println("[CL] SEQ #" + cloneSeq + " len=" + len + " head=" + hex(java.util.Arrays.copyOf(bk.mem_read(ptr, Math.min(len, 12)), Math.min(12, len))));
                    }
                    dispPath[0] = false;
                    if (len == 82 || len == 112 || len == 74 || len == 101 || len == 154 || len == 209) {
                        byte[] buf = bk.mem_read(ptr, Math.min(len, 128));
                        boolean m1g = len == 112 && ascii(buf).startsWith("M1g");
                        boolean raw82 = len == 82 && buf.length >= 2 && buf[0] == 0x33 && buf[1] == 0x58;
                        if (m1g || raw82) m1gSrc++;
                        if (m1gSrc <= 12 || (len == 82 || len == 112)) {
                            System.out.println("[CL] #" + cloneSeq + " len=" + len + " lastOp=0x" + Long.toHexString(lastOp)
                                    + " head=" + hex(java.util.Arrays.copyOf(buf, Math.min(24, buf.length)))
                                    + " asc=" + ascii(java.util.Arrays.copyOf(buf, Math.min(32, buf.length))));
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dee0L, base + 0x14dee4L, "cl-clone");

        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                int w0 = bk.reg_read(Arm64Const.UC_ARM64_REG_W0).intValue();
                if (w0 > 0 && w0 < 8192) { allocSeq++; inc(allocLen, w0); }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14e19cL, base + 0x14e1a0L, "cl-alloc");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        System.out.println("[CL] RESULT miniLen=" + r.get("x-mini-wua").length()
                + " cloneSeq=" + cloneSeq + " m1gSrc=" + m1gSrc + " allocSeq=" + allocSeq);
        System.out.println("[CL] CLONE_LEN=" + cloneLen);
        System.out.println("[CL] ALLOC_LEN=" + allocLen);
    }
}

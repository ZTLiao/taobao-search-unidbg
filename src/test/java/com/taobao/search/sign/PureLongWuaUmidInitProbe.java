package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 验证 22303/22301/22302 UMID 初始化链是否会触发 us-ummt / repEd eeid 签发，
 * 并把 70102 的 x-mini-wua 从 101B 切到 293B。
 */
public class PureLongWuaUmidInitProbe {
    static final String APP_KEY = "21646297";

    static long find(Backend bk, String needle) {
        byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) {
                    if (mem[off + i] != nb[i]) { ok = false; break; }
                }
                if (ok) return addr + off;
            }
        }
        return -1;
    }

    static int count(Backend bk, String needle) {
        byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
        int hits = 0;
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) {
                    if (mem[off + i] != nb[i]) { ok = false; break; }
                }
                if (ok) hits++;
            }
        }
        return hits;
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
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);

        Map<String, String> h0 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[UMIDINIT] BASE miniLen=" + h0.get("x-mini-wua").length()
                + " M1g=" + count(bk, "M1g"));

        for (String needle : new String[]{"us-ummt.alibaba.com", "repEd", "rmdata", "eeid_%d"}) {
            long a = find(bk, needle);
            System.out.println("[UMIDINIT] FIND " + needle + " = 0x" + Long.toHexString(a));
            if (a > 0) {
                final String nn = needle;
                final long addr = a;
                bk.hook_add_new(new ReadHook() {
                    @Override public void hook(Backend b, long address, int size, Object user) {
                        if (address > addr || address + size <= addr) return;
                        long pc = b.reg_read(260).longValue();
                        long lr = b.reg_read(2).longValue();
                        System.out.println("[UMIDINIT] READ " + nn + " pc=so+0x" + Long.toHexString(pc - base)
                                + " lr=so+0x" + Long.toHexString(lr - base));
                    }
                    @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                    @Override public void detach() { }
                }, addr, addr + needle.length(), nn);
            }
        }

        String umidHost = System.getProperty("umid.host", "ynuf.aliapp.org");
        int umidEnv = Integer.parseInt(System.getProperty("umid.env", "0"));
        System.out.println("[UMIDINIT] 22303 host=" + umidHost + " env=" + umidEnv);
        String token = engine.initUmidAndGetToken(umidEnv, umidHost);
        System.out.println("[UMIDINIT] initUmidAndGetToken -> len=" + (token == null ? -1 : token.length())
                + " M1g=" + count(bk, "M1g"));

        Map<String, String> h1 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[UMIDINIT] AFTER miniLen=" + h1.get("x-mini-wua").length()
                + " gstLen=" + (h1.get("x-gst") == null ? -1 : h1.get("x-gst").length())
                + " M1g=" + count(bk, "M1g"));
        if (h1.get("x-mini-wua").length() > 101) {
            Files.write(Paths.get("target/umidinit-long-wua.txt"), h1.get("x-mini-wua").getBytes(StandardCharsets.US_ASCII));
            System.out.println("[UMIDINIT] *** LONG WUA *** " + h1.get("x-mini-wua"));
        }
        System.out.println("[UMIDINIT] DONE");
    }
}

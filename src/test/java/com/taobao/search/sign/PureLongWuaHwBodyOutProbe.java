package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** 定位 3116B base64 硬件上报体的最终写出 PC 与明文->密文调用链。 */
public class PureLongWuaHwBodyOutProbe {
    static final String APP_KEY = "21646297";
    static long outAddr = 0L;
    static long base = 0L;
    static final Set<String> seen = new HashSet<String>();
    static int printed = 0;

    static void installWriteHook(Backend b) {
        b.hook_add_new(new WriteHook() {
            @Override public void hook(Backend bk, long address, int size, long value, Object user) {
                long outLen = Long.parseLong(System.getProperty("hwout.len", "3116"));
                if (outAddr == 0L || address < outAddr || address >= outAddr + outLen) return;
                long pc = bk.reg_read(260).longValue();
                long lr = bk.reg_read(2).longValue();
                String tag = "pc=0x" + Long.toHexString(pc - base) + " lr=0x" + Long.toHexString(lr - base);
                if (!seen.add(tag)) return;
                if (printed++ >= 40) return;
                System.out.println("[HWOUT] #" + printed + " off=0x" + Long.toHexString(address - outAddr)
                        + " size=" + size + " " + tag
                        + " x0=0x" + Long.toHexString(bk.reg_read(199).longValue())
                        + " x1=0x" + Long.toHexString(bk.reg_read(200).longValue())
                        + " x2=" + bk.reg_read(201).longValue());
            }
            @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
            @Override public void detach() { }
        }, outAddr, outAddr + 3116, "hwout");
    }

    static long findBody(Backend b) {
        byte[] needle = java.util.Base64.getDecoder().decode(openBody());
        needle = java.util.Arrays.copyOf(needle, 24);
        return findBytes(b, needle);
    }

    static byte[] openBody() {
        try {
            return Files.readAllBytes(Paths.get("target/pure-hw-report-body.bin"));
        } catch (Throwable t) { return "hPG0NHNvs31+/nBkZCzahcue".getBytes(StandardCharsets.US_ASCII); }
    }

    static long findBytes(Backend b, byte[] needle) {
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) if (mem[off + i] != needle[i]) { ok = false; break; }
                if (ok) return addr + off;
            }
        }
        return 0L;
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
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        Backend b = engine.emulator().getBackend();
        long found = findBody(b);
        System.out.println("[HWOUT] bodyAddr=0x" + Long.toHexString(found));
        String ap = System.getProperty("hwout.addr", "");
        if (!ap.isEmpty()) {
            outAddr = Long.parseLong(ap.replaceFirst("(?i)^0x", ""), 16);
            installWriteHook(b);
            engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
            System.out.println("[HWOUT] uniquePCs=" + printed);
        }
    }
}

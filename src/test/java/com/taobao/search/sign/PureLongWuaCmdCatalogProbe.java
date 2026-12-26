package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.linux.android.dvm.DvmObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * 按 SG 插件 DEX 反编译出的完整 doCommand 命令号表逐一探测，
 * 观察哪条命令会激活 us-ummt.alibaba.com / repEd / rmdata / M1g eeid 分支。
 */
public class PureLongWuaCmdCatalogProbe {
    static final String APP_KEY = "21646297";
    static final int[] CMDS = {
            10401, 10501, 10502, 10503,
            10601, 10602, 10603, 10604, 10605,
            10901, 11601, 11901, 12101, 12102, 12801,
            13204, 13426, 13501, 13701,
            13801, 13802, 13806, 13813, 13814, 13815, 13816, 13819, 13821, 13823,
            20101, 20102, 20103, 20104, 20105, 20109, 20110, 20111, 20112, 20113,
            20401, 20801, 20802, 20803, 21361,
            22301, 22302, 22303, 22304,
            70101, 70102, 70103, 70501, 70502, 70504, 70506, 70507,
            70602, 70603, 70902, 71101, 71501
    };
    static volatile int ummtReads = 0;
    static volatile int repEdReads = 0;
    static volatile int rmdataReads = 0;
    static volatile int eeidKeyReads = 0;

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

    static void watch(Backend bk, final String needle) {
        long a = find(bk, needle);
        System.out.println("[CMDCAT] FIND " + needle + " = 0x" + Long.toHexString(a));
        if (a < 0) return;
        bk.hook_add_new(new ReadHook() {
            @Override public void hook(Backend b, long address, int size, Object user) {
                if (address > a || address + size <= a) return;
                if ("us-ummt.alibaba.com".equals(needle)) ummtReads++;
                else if ("repEd".equals(needle)) repEdReads++;
                else if ("rmdata".equals(needle)) rmdataReads++;
                else if ("eeid_%d".equals(needle)) eeidKeyReads++;
            }
            @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
            @Override public void detach() { }
        }, a, a + needle.length(), needle);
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
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[CMDCAT] BASE M1g=" + count(bk, "M1g"));

        for (String s : new String[]{"us-ummt.alibaba.com", "repEd", "rmdata", "eeid_%d"}) watch(bk, s);

        int[] only = null;
        String onlyProp = System.getProperty("cmdcat.only", "");
        if (!onlyProp.isEmpty()) {
            String[] ps = onlyProp.split(",");
            only = new int[ps.length];
            for (int i = 0; i < ps.length; i++) only[i] = Integer.parseInt(ps[i]);
        }
        int[] list = only == null ? CMDS : only;
        for (int cmd : list) {
            int u0 = ummtReads, r0 = repEdReads, m0 = rmdataReads, e0 = eeidKeyReads;
            Object ret = null;
            String err = "";
            try {
                ret = engine.probeDoCommand(cmd, new DvmObject<?>[0]);
            } catch (Throwable ex) {
                err = ex.getClass().getSimpleName();
            }
            String rv = ret == null ? "null" : String.valueOf(ret);
            if (rv.length() > 60) rv = rv.substring(0, 60);
            System.out.println("[CMDCAT] CMD " + cmd + " ret=" + rv + " err=" + err
                    + " dUmmt=" + (ummtReads - u0) + " dRepEd=" + (repEdReads - r0)
                    + " dRmdata=" + (rmdataReads - m0) + " dEeidKey=" + (eeidKeyReads - e0)
                    + " M1g=" + count(bk, "M1g"));
            if (ummtReads > u0 || repEdReads > r0 || rmdataReads > m0 || count(bk, "M1g") > 0) {
                System.out.println("[CMDCAT] *** EEID BRANCH HIT on cmd=" + cmd + " ***");
            }
        }
        System.out.println("[CMDCAT] DONE ummt=" + ummtReads + " repEd=" + repEdReads
                + " rmdata=" + rmdataReads + " eeidKey=" + eeidKeyReads);
    }
}

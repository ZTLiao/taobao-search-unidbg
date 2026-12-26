package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 按真机冷启动 doCommandNative 序列，把纯服务端缺失的命令逐条回放，
 * 定位使 70102 / 20102 从短 wua 切到长 wua 的激活点。
 */
public class PureLongWuaColdCmdProbe {
    static final String APP_KEY = "21646297";

    static Object call(SecurityGuardEngine e, int cmd, Object... vals) {
        DvmObject<?>[] args = new DvmObject<?>[vals.length];
        for (int i = 0; i < vals.length; i++) {
            Object v = vals[i];
            if (v == null) args[i] = null;
            else if (v instanceof Integer) args[i] = DvmInteger.valueOf(e.probeVm(), (Integer) v);
            else if (v instanceof Boolean) args[i] = DvmBoolean.valueOf(e.probeVm(), (Boolean) v);
            else args[i] = new StringObject(e.probeVm(), String.valueOf(v));
        }
        try { return e.probeDoCommand(cmd, args); }
        catch (Throwable t) { return "THROW:" + t; }
    }

    static int count(Backend bk, byte[] needle) {
        int c = 0;
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) if (mem[off + i] != needle[i]) { ok = false; break; }
                if (ok) c++;
            }
        }
        return c;
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        String cfgPath = System.getProperty("cmd11153.json", "target/real-cmd11153.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        String cfg = new String(Files.readAllBytes(Paths.get(cfgPath)), StandardCharsets.UTF_8).trim();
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

        String[] keys = {"atsk14", "lbxvi", "fcbxst", "fc_ubw_act", "wvmlfcdm", "u_nw_59", "bru_1120"};
        int[][] stages = {
                {10103}, {13702}, {10602}, {13805}, {11153}, {11155}, {11154},
                {10107}, {10401}, {13204}, {20102}, {22301}, {22302}, {13701}
        };
        System.out.println("[COLDCMD] BASE miniLen=" + engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx).get("x-mini-wua").length());
        for (int[] st : stages) {
            int cmd = st[0];
            Object ret = null;
            switch (cmd) {
                case 10103: ret = call(engine, 10103); break;
                case 13702: ret = call(engine, 13702); break;
                case 10602: ret = call(engine, 10602, 0, ""); break;
                case 13805: ret = call(engine, 13805, 0); break;
                case 11153: ret = call(engine, 11153, cfg); break;
                case 11155: ret = call(engine, 11155); break;
                case 11154: ret = call(engine, 11154); break;
                case 10107: ret = call(engine, 10107); break;
                case 10401: ret = call(engine, 10401, "{INPUT=2&reg0g2fMTI6vCOSjCkQukpmQ0BF0BjTp&21646297&1}", APP_KEY, 3, "", true); break;
                case 13204:
                    for (String k : keys) call(engine, 13204, 0, k, 0, 1);
                    ret = "7 keys";
                    break;
                case 20102:
                    engine.securityBodyData(null, null, "", 4, 0);
                    engine.securityBodyData(null, null, null, 8, 4);
                    ret = "style4+8";
                    break;
                case 22301: ret = call(engine, 22301, 0); break;
                case 22302: ret = call(engine, 22302, 0, true); break;
                case 13701:
                    ret = call(engine, 13701, "https://mum-init.alibabachengdun.com/repTg.json?pn=com.taobao.taobao&pv=10.69.0&pt=1&nv=3.0&os=0&os2=a&sv=142&e=&lt=" + t,
                            2028, 200, 25298, 702, t * 1000L);
                    break;
            }
            Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
            String w4 = engine.securityBodyData(null, null, "", 4, 0);
            String w8 = engine.securityBodyData(null, null, null, 8, 4);
            System.out.println("[COLDCMD] CMD " + cmd + " ret=" + String.valueOf(ret).substring(0, Math.min(60, String.valueOf(ret).length()))
                    + " miniLen=" + h.get("x-mini-wua").length()
                    + " wua4=" + (w4 == null ? -1 : w4.length())
                    + " wua8=" + (w8 == null ? -1 : w8.length()));
        }
        System.out.println("[COLDCMD] FINAL M1g=" + count(bk, "M1g".getBytes(StandardCharsets.US_ASCII)));
        System.out.println("[COLDCMD] DONE");
    }
}

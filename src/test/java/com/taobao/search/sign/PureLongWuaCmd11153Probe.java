package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

/**
 * 受控 A/B：真机冷启动在 11153 中把外部开关配置（116/127/128/130）注入 SG native；
 * 纯服务端此前从未调用 11153。本探针验证补齐 11153 后 70102 是否切到长 wua 分支。
 */
public class PureLongWuaCmd11153Probe {
    static final String APP_KEY = "21646297";

    static int count(Backend bk, byte[] needle) {
        int c = 0;
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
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
        final int[] ummtReads = {0}, repEdReads = {0};
        ReadHook watch = new ReadHook() {
            @Override public void hook(Backend b, long address, int size, Object user) {
                if (address <= 0x41b42f85L && address + size > 0x41b42f85L) ummtReads[0]++;
                if (address <= 0x41b42f7fL && address + size > 0x41b42f7fL) repEdReads[0]++;
            }
            @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
            @Override public void detach() { }
        };
        bk.hook_add_new(watch, 0x41b42f70L, 0x41b43000L, "cmd11153_ummt");
        bk.hook_add_new(watch, 0x41b41c00L, 0x41b41c40L, "cmd11153_reped");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h0 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[11153] BASE miniLen=" + h0.get("x-mini-wua").length()
                + " umt=" + h0.get("x-umt") + " dUmmt=" + ummtReads[0] + " dRepEd=" + repEdReads[0]);

        JSONObject cfgObj = JSON.parseObject(cfg);
        String[] variants = new String[]{
                "FULL", "116", "127", "128", "130", "116+127"
        };
        for (String v : variants) {
            String payload;
            if ("FULL".equals(v)) payload = cfg;
            else if ("116+127".equals(v)) {
                JSONObject o = new JSONObject();
                o.put("116", cfgObj.getString("116"));
                o.put("127", cfgObj.getString("127"));
                payload = o.toJSONString();
            } else payload = "{\"" + v + "\":" + cfgObj.get(v) + "}";
            Object ret = null;
            try {
                ret = engine.probeDoCommand(11153, new DvmObject<?>[]{new StringObject(engine.probeVm(), payload)});
            } catch (Throwable e) {
                System.out.println("[11153] " + v + " THROW " + e);
            }
            int u0 = ummtReads[0], r0 = repEdReads[0];
            Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
            System.out.println("[11153] " + v + " ret=" + ret + " miniLen=" + h.get("x-mini-wua").length()
                    + " dUmmt=" + (ummtReads[0] - u0) + " dRepEd=" + (repEdReads[0] - r0)
                    + " M1g=" + count(bk, "M1g".getBytes(StandardCharsets.US_ASCII)));
        }
        System.out.println("[11153] DONE");
    }
}

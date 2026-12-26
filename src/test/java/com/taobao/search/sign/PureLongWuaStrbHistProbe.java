package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.arm.backend.UnHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 统计单字节 base64 字符写 PC 直方图，定位 70102 x-mini-wua 的 base64 编码点。
 */
public class PureLongWuaStrbHistProbe {
    static final String APP_KEY = "21646297";
    static long base;
    static final Map<Long, int[]> PC = new HashMap<Long, int[]>();

    static boolean isB64(int c) {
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
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);

        b.hook_add_new(new WriteHook() {
            @Override public void hook(Backend bk, long address, int size, long value, Object user) {
                if (size != 1 || !isB64((int) (value & 0xff))) return;
                if (address < 0x40800000L || address >= 0x42800000L) return;
                long pc = bk.reg_read(260).longValue();
                int[] rec = PC.get(pc);
                if (rec == null) { rec = new int[3]; PC.put(pc, rec); }
                rec[0]++;
                if (rec[1] == 0 || address < rec[1]) rec[1] = (int) address;
                if (address > rec[2]) rec[2] = (int) address;
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, 0x40800000L, 0x42800000L, "strbhist");

        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        List<Map.Entry<Long, int[]>> list = new ArrayList<Map.Entry<Long, int[]>>(PC.entrySet());
        list.sort((x, y) -> y.getValue()[0] - x.getValue()[0]);
        System.out.println("[STRBH] miniLen=" + h.get("x-mini-wua").length() + " distinctPC=" + list.size());
        for (int i = 0; i < Math.min(30, list.size()); i++) {
            Map.Entry<Long, int[]> e = list.get(i);
            System.out.println("[STRBH] pc=so+0x" + Long.toHexString(e.getKey() - base)
                    + " n=" + e.getValue()[0]
                    + " addr=0x" + Integer.toHexString(e.getValue()[1])
                    + "..0x" + Integer.toHexString(e.getValue()[2]));
        }
    }
}

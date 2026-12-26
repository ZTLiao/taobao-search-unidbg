package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 跟踪 5064B 硬件上报明文缓冲的读取 PC，定位压缩/加密入口与密钥来源。
 */
public class PureLongWuaHwCipherProbe {
    static final String APP_KEY = "21646297";
    static long plainAddr = 0L;
    static long plainLen = 5064L;
    static long base = 0L;
    static final Set<String> seen = new HashSet<String>();
    static int printed = 0;

    static void installReadHook(Backend b) {
        b.hook_add_new(new ReadHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (plainAddr == 0L || address < plainAddr || address >= plainAddr + plainLen) return;
                long pc = bk.reg_read(260).longValue();
                long lr = bk.reg_read(2).longValue();
                String tag = "pc=0x" + Long.toHexString(pc - base) + " lr=0x" + Long.toHexString(lr - base);
                if (!seen.add(tag)) return;
                if (printed++ >= 60) return;
                long x0 = bk.reg_read(199).longValue();
                long x1 = bk.reg_read(200).longValue();
                long x2 = bk.reg_read(201).longValue();
                System.out.println("[HWCIPHER] #" + printed + " off=0x" + Long.toHexString(address - plainAddr)
                        + " size=" + size + " " + tag
                        + " x0=0x" + Long.toHexString(x0) + " x1=0x" + Long.toHexString(x1)
                        + " x2=" + x2);
            }
            @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
            @Override public void detach() { }
        }, plainAddr, plainAddr + plainLen, "hwcipher");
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
        com.taobao.search.jni.TaobaoJni.SG_NET_REQ_PROBE = (url, body) -> {
            if (body == null) return;
            System.out.println("[HWCIPHER] SEND url=" + url + " len=" + body.length);
            if (url != null && url.contains("repTd")) {
                try { Files.write(Paths.get("target/reptd-body.bin"), body); } catch (Throwable ignored) { }
            }
        };
        com.taobao.search.jni.TaobaoJni.SG_NET_RESP_PROBE = (url, resp) -> {
            System.out.println("[HWCIPHER] RESP url=" + url + " len=" + resp.length() + " body=" + resp.substring(0, Math.min(600, resp.length())));
        };
        String addrProp = System.getProperty("plain.addr", "0x4150d400").trim().replaceFirst("(?i)^0x", "");
        plainAddr = Long.parseLong(addrProp, 16);
        Backend b = engine.emulator().getBackend();
        installReadHook(b);
        System.out.println("[HWCIPHER] installed ReadHook @0x" + Long.toHexString(plainAddr));
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h1 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[HWCIPHER] miniLen=" + (h1.get("x-mini-wua") == null ? -1 : h1.get("x-mini-wua").length())
                + " uniquePCs=" + printed);
    }
}

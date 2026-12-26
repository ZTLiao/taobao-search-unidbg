package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 纯服务端 dt（硬件上报响应）消费链路探针。
 *
 * 目标：确认 SG native 向 mum.alibabachengdun.com/repTg.json 上报后收到的
 * 服务端 dt（含 eeid/风险特征）是否落入 guest 态、被谁消费，以及能否驱动
 * 70102 切到长 wua 分支。零真机依赖。
 */
public class PureLongWuaDtProbe {

    static final String APP_KEY = "21646297";
    static final List<String> DTS = new ArrayList<>();
    static long base;
    static final Pattern DT_PAT = Pattern.compile("\"dt\"\\s*:\\s*\"([^\"]+)\"");

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        TaobaoJni.SG_NET_RESP_PROBE = (url, response) -> {
            if (Boolean.getBoolean("probe.dump.netresp")) {
                System.out.println("[NETRESP] url=" + url + "\n[NETRESP_BODY] " + response);
            }
            Matcher m = DT_PAT.matcher(response);
            while (m.find()) {
                String dt = m.group(1);
                DTS.add(dt);
                System.out.println("[DT] url=" + url.substring(0, Math.min(80, url.length()))
                        + " dtLen=" + dt.length() + " head=" + dt.substring(0, 24));
            }
        };
        engine.configure(ctx);

        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data,
                "7i6b2e2e", t, ctx);
        TaobaoJni.SG_NET_RESP_PROBE = null;
        System.out.println("[DT] baseline miniLen=" + h.get("x-mini-wua").length()
                + " dtCount=" + DTS.size());
        if (DTS.isEmpty()) return;

        Backend b = engine.emulator().getBackend();
        base = engine.module().base;
        for (int di = 0; di < DTS.size(); di++) {
            String dt = DTS.get(di);
            byte[] ascii = dt.getBytes(StandardCharsets.US_ASCII);
            byte[] raw = Base64.getDecoder().decode(dt + "=".repeat((-dt.length()) & 3));
            scan("dt#" + di + "-ascii", b, ascii);
            scan("dt#" + di + "-raw", b, raw);
        }
        scanInnerTokens(b);
        phase2(b, h, profile, data, t);
    }

    static void scanInnerTokens(Backend b) {
        byte[] needle = "009&2d0916bf".getBytes(StandardCharsets.US_ASCII);
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                long hit = addr + off;
                hits++;
                if (hits <= 30) {
                    int max = Math.min(200, (int)(addr + chunk - hit));
                    byte[] tail = b.mem_read(hit, max);
                    StringBuilder sb = new StringBuilder();
                    for (byte c : tail) {
                        if (c == 0 || c == '"' || c == ',' || c == '}') break;
                        sb.append((c >= 32 && c < 127) ? (char) c : '.');
                    }
                    System.out.println("[INNER] #" + hits + " @0x" + Long.toHexString(hit)
                            + " len=" + sb.length() + " val=" + sb.toString());
                }
            }
        }
        System.out.println("[INNER_SCAN] totalHits=" + hits);
    }

    static void scan(String tag, Backend b, byte[] needle) {
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                long hit = addr + off;
                hits++;
                if (hits <= 8) {
                    System.out.println("[DT_HIT] " + tag + " @0x" + Long.toHexString(hit)
                            + " len=" + needle.length);
                    int pre = 256, post = needle.length + 128;
                    byte[] ctxMem = b.mem_read(hit - pre, pre + post);
                    StringBuilder sb = new StringBuilder();
                    for (byte c : ctxMem) sb.append((c >= 32 && c < 127) ? (char) c : '.');
                    System.out.println("[DT_CTX] " + sb.toString());
                    b.hook_add_new(new ReadHook() {
                        int cnt = 0;
                        @Override public void hook(Backend bk, long address, int size, Object user) {
                            if (cnt++ >= 12) return;
                            long pc = bk.reg_read(260).longValue();
                            long lr = bk.reg_read(2).longValue();
                            System.out.printf("[DT_READ] %s off=0x%x size=%d pc=0x%x(rel=0x%x) lr=0x%x%n",
                                    tag, address - hit, size, pc, pc - base, lr);
                        }
                        @Override public void onAttach(UnHook h) { }
                        @Override public void detach() { }
                    }, hit, hit + needle.length, tag);
                }
            }
        }
        System.out.println("[DT_SCAN] " + tag + " totalHits=" + hits);
    }

    static void phase2(Backend b, Map<String, String> first, JSONObject profile, String data, long t) {
        System.out.println("[DT_PHASE2] re-sign with dt read hooks armed");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data,
                "7i6b2e2e", t + 1, ctx);
        System.out.println("[DT_PHASE2] miniLen=" + h.get("x-mini-wua").length());
    }
}

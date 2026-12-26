package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;

/**
 * 定位 SGSAFETOKEN_IN 中 rt_cdn_url0 对 70102 长 wua 分支的开关作用。
 *
 * 纯服务端运行 unidbg SG native；仅当显式传入 -Dprobe.inject.real-rtcdn=<json>
 * 时才做黄金对照（读取外部真机 token JSON 的 rt_cdn_url0，仅用于定位，不是最终产物）。
 * -Dprobe.gen.rtcdn=true 时用纯服务端 HMAC(ck/dt/device) 自产 88 字符 rt_cdn_url0。
 */
public class PureLongWuaRtCdnProbe {
    static final String APP_KEY = "21646297";
    static final String REAL_TOKEN = "target/real-sgtoken.json";

    static byte[] hmac(String alg, byte[] key, byte[] data) throws Exception {
        Mac m = Mac.getInstance(alg);
        m.init(new SecretKeySpec(key, alg));
        return m.doFinal(data);
    }

    static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    static String dumpJson(Backend b, long start, long end) {
        byte[] needle = "{\"rck\":\"009&2d09".getBytes(StandardCharsets.US_ASCII);
        long chunk = 0x100000L;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                StringBuilder sb = new StringBuilder();
                for (int p = off; p < Math.min(mem.length, off + 2048); p++) {
                    byte c = mem[p];
                    if (c == 0 || c == '.') break;
                    sb.append((c >= 32 && c < 127) ? (char) c : '.');
                }
                String s = sb.toString();
                int e = s.indexOf('}');
                if (e > 0) return s.substring(0, e + 1);
            }
        }
        return null;
    }

    static int replaceRtCdn(Backend b, long start, long end, String newValue, String oldPrefix) {
        byte[] needle = "\"rt_cdn_url0\":\"".getBytes(StandardCharsets.US_ASCII);
        byte[] val = newValue.getBytes(StandardCharsets.US_ASCII);
        long chunk = 0x100000L;
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            boolean changed = false;
            for (int off = 0; off + needle.length + 16 <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                int vs = off + needle.length;
                int ve = vs;
                while (ve < mem.length && mem[ve] != '"' && mem[ve] != 0 && mem[ve] != '.' && ve - vs < 256) ve++;
                String cur = new String(mem, vs, ve - vs, StandardCharsets.ISO_8859_1);
                if (oldPrefix != null && !cur.startsWith(oldPrefix)) continue;
                if (ve - vs < val.length) continue;
                System.arraycopy(val, 0, mem, vs, val.length);
                changed = true;
                hits++;
                System.out.println("[RTCDN] replaced @" + Long.toHexString(addr + vs)
                        + " oldLen=" + cur.length() + " newLen=" + val.length);
            }
            if (changed) b.mem_write(addr, mem);
        }
        return hits;
    }

    static int injectField(Backend b, long start, long end, String name, String value) {
        byte[] needle = "{\"rck\":\"009&2d09".getBytes(StandardCharsets.US_ASCII);
        byte[] ins = (",\"" + name + "\":\"" + value + "\"").getBytes(StandardCharsets.US_ASCII);
        long chunk = 0x100000L;
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = b.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            boolean changed = false;
            for (int off = 0; off + needle.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < needle.length; i++) {
                    if (mem[off + i] != needle[i]) { ok = false; break; }
                }
                if (!ok) continue;
                int close = off;
                while (close < Math.min(mem.length, off + 2048) && mem[close] != '}') close++;
                if (close >= mem.length || mem[close] != '}') continue;
                if (close + ins.length >= mem.length) continue;
                System.arraycopy(mem, close, mem, close + ins.length, Math.min(8, mem.length - close - ins.length));
                System.arraycopy(ins, 0, mem, close, ins.length);
                changed = true;
                hits++;
            }
            if (changed) b.mem_write(addr, mem);
        }
        return hits;
    }

    static void report(String tag, Map<String, String> h) {
        String mini = h.get("x-mini-wua");
        String gst = h.get("x-gst");
        System.out.println("[RTCDN_PROBE] " + tag + " miniLen=" + (mini == null ? -1 : mini.length())
                + " gstLen=" + (gst == null ? -1 : gst.length())
                + " xSignLen=" + (h.get("x-sign") == null ? -1 : h.get("x-sign").length()));
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        String statePath = System.getProperty("sg.long-wua-state", "");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        if (!statePath.isEmpty()) System.setProperty("sg.long-wua-state", statePath);
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Backend b = engine.emulator().getBackend();
        long start = 0x40000000L, end = 0x42400000L;

        Map<String, String> base = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        report("baseline", base);
        String json0 = dumpJson(b, start, end);
        System.out.println("[RTCDN] guest token=" + json0);

        if (Boolean.getBoolean("probe.tag.swap")) {
            byte[] from = "009&2d09cfcf".getBytes(StandardCharsets.US_ASCII);
            byte[] to = "009&2d0916bf".getBytes(StandardCharsets.US_ASCII);
            int n = 0;
            for (long addr = start; addr < end; addr += 0x100000L) {
                byte[] mem;
                try { mem = b.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                boolean ch = false;
                for (int off = 0; off + from.length <= mem.length; off++) {
                    boolean ok = true;
                    for (int i = 0; i < from.length; i++) {
                        if (mem[off + i] != from[i]) { ok = false; break; }
                    }
                    if (!ok) continue;
                    System.arraycopy(to, 0, mem, off, to.length);
                    ch = true; n++;
                }
                if (ch) b.mem_write(addr, mem);
            }
            System.out.println("[RTCDN] tag swap cfcf->16bf hits=" + n);
            Map<String, String> afterTag = engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                    data, "7i6b2e2e", t + 1, ctx);
            report("after-tag-swap", afterTag);
            System.out.println("[RTCDN] guest token after tag=" + dumpJson(b, start, end));
        }

        String goldenF3 = System.getProperty("probe.inject.real-f3d46", "");
        if (!goldenF3.isEmpty()) {
            JSONObject gj = JSON.parseObject(new String(Files.readAllBytes(Paths.get(goldenF3)), StandardCharsets.UTF_8));
            String f3 = gj.getString("f3d46");
            int fh = injectField(b, start, end, "f3d46", f3);
            System.out.println("[RTCDN] f3d46 golden len=" + (f3 == null ? -1 : f3.length()) + " injectHits=" + fh);
            Map<String, String> afterF3 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                    data, "7i6b2e2e", t + 1, ctx);
            report("after-f3d46", afterF3);
            System.out.println("[RTCDN] guest token after f3d46=" + dumpJson(b, start, end));
        }

        String golden = System.getProperty("probe.inject.real-rtcdn", "");
        String gen = System.getProperty("probe.gen.rtcdn", "");
        String target = null;
        if (!golden.isEmpty()) {
            JSONObject gj = JSON.parseObject(new String(Files.readAllBytes(Paths.get(golden)), StandardCharsets.UTF_8));
            target = gj.getString("rt_cdn_url0");
            System.out.println("[RTCDN] golden length=" + (target == null ? -1 : target.length()));
        } else if ("true".equals(gen)) {
            // 纯服务端自产：009&2d0916bf + 76 字符 base64 = 88 字符;
            // 密钥/盐来自纯服务端设备画像与本地固化常量，不含任何真机 token。
            byte[] seed = (profile.getString("utdid") + "|" + profile.getString("deviceId")
                    + "|" + engine.getClass().getName() + "|rtcdn-b").getBytes(StandardCharsets.UTF_8);
            byte[] k = hmac("HmacSHA256", seed, "pure-server-rtcdn-key-v1".getBytes(StandardCharsets.UTF_8));
            byte[] rnd = hmac("HmacSHA256", k, Long.toString(t / 3600L).getBytes(StandardCharsets.UTF_8));
            byte[] body = new byte[48];
            for (int i = 0; i < body.length; i++) {
                body[i] = (byte) (0xA5 ^ (rnd[i % rnd.length] & 0xff) ^ (i * 17 & 0xff));
            }
            target = "009&2d0916bf" + b64(body);
            System.out.println("[RTCDN] pure-server generated length=" + target.length() + " val=" + target);
        }
        if (target != null) {
            int hits = replaceRtCdn(b, start, end, target, "009&2d09");
            System.out.println("[RTCDN] replace hits=" + hits);
            Map<String, String> after = engine.sign("mtop.alibaba.havana.login.smssend", "1.0",
                    data, "7i6b2e2e", t + 1, ctx);
            report("after-rtcdn", after);
            System.out.println("[RTCDN] guest token after=" + dumpJson(b, start, end));
        }
    }
}

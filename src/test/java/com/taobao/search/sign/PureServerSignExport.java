package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;

/**
 * 纯服务端签名落盘工具（决定性实验用）。
 *
 * 用真机身份（与 44 头 ground truth 静态身份一致）让 unidbg SG 引擎对 smssend data
 * 现场执行 70102，把四头 + data + t + traceId 落盘到 JSON，不发包。
 * Python 端（tools/pure_server_full_headers.py）读取本产物，组装 44 头 + 走 H3 发包。
 *
 * 运行：
 *   mvn -q -Dtest=PureServerSignExport test
 * 或：
 *   java -cp <test classpath> com.taobao.search.sign.PureServerSignExport
 *
 * 可通过系统属性覆盖：
 *   -Dexport.api=mtop.alibaba.havana.login.smssend
 *   -Dexport.data=target/fresh-sign-buildParamsOut.json   （读其 data 字段）
 *   -Dexport.phone=18819343561                             （覆盖 loginInfo.loginId）
 *   -Dexport.utdid=... -Dexport.devid=... -Dexport.umt=...
 *   -Dexport.out=target/pure-server-sign.json
 */
public class PureServerSignExport {

    static final String APP_KEY = "21646297";

    public static void main(String[] args) throws Exception {
        String api = System.getProperty("export.api", "mtop.alibaba.havana.login.smssend");
        String srcJson = System.getProperty("export.data", "target/fresh-sign-buildParamsOut.json");
        String phone = System.getProperty("export.phone", "");
        String out = System.getProperty("export.out", "target/pure-server-sign.json");

        // 身份：由 -Dexport.profile 指定纯服务端设备画像；签名 INPUT / data / HTTP 头共用同一套。
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        JSONObject profile = null;
        for (String p : new String[]{profilePath, "config/simulated-device.json"}) {
            if (p != null && !p.isEmpty() && Files.isRegularFile(Paths.get(p))) {
                profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(p)), StandardCharsets.UTF_8));
                break;
            }
        }
        String utdid = System.getProperty("export.utdid",
                profile != null ? profile.getString("utdid") : "AAAAAAAAAAAAAAAAAAAAAA==");
        String devid = System.getProperty("export.devid",
                profile != null ? profile.getString("deviceId") : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        String umt = System.getProperty("export.umt",
                profile != null ? profile.getString("umt") : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        String ttid = System.getProperty("export.ttid",
                profile != null ? profile.getString("ttid") : "231200@taobao_android_10.69.0");
        String appVer = profile != null ? profile.getString("appVersion") : "10.69.0";
        if (appVer == null || appVer.isEmpty()) appVer = "10.69.0";

        // 1) 读 data（真机 smssend data 结构）
        JSONObject src = JSON.parseObject(new String(Files.readAllBytes(Paths.get(srcJson)), StandardCharsets.UTF_8));
        String data = src.getString("data");
        if (data == null) throw new IllegalStateException("no data field in " + srcJson);

        // 2) 按需覆盖手机号 + 刷新 t（可用 -Dexport.t 锁定，用于与真机签名同条件对比）
        // 关键：用字符串级替换，绝不 parseObject/toJSONString——那会改变字段顺序/空格，
        // 导致 data 字节与真机不同，dataMd5 失配，签名必然 ILEGAL（无法判断算法本身）。
        String tOverride = System.getProperty("export.t", "");
        long tSec = tOverride.isEmpty() ? System.currentTimeMillis() / 1000L : Long.parseLong(tOverride);
        String oldPhone = "?";
        // data 是从 JSON 字符串字段读出的内容，内部引号是 \" 转义形式。
        // 历史 bug：正则按真实引号匹配，静默失配，导致手机号/t 从未真正替换。
        // EQ = 正则片段，匹配字面 \"
        final String EQ = "\\\\\"";
        final String V = "[^\\\\\"]*";
        if (!phone.isEmpty()) {
            // 在 loginInfo 内替换 loginId 值（字符串级，保持其余字节顺序不变）
            java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                    "(" + EQ + "loginId" + EQ + "\\s*:\\s*" + EQ + ")" + V + "(" + EQ + ")").matcher(data);
            StringBuffer sb = new StringBuffer();
            boolean hit = false;
            while (m.find()) { m.appendReplacement(sb, Matcher.quoteReplacement(m.group(1) + phone + m.group(2))); hit = true; }
            m.appendTail(sb);
            if (!hit) throw new IllegalStateException("loginId (escaped) not found in data: " + srcJson);
            data = sb.toString();
            // 新会话的 smsSid 必须清空（同样为转义形式）
            data = data.replaceFirst("(" + EQ + "smsSid" + EQ + "\\s*:\\s*" + EQ + ")" + V + "(" + EQ + ")", "$1$2");
        }
        if (tOverride.isEmpty()) {
            // 刷新 loginInfo.t（带引号的毫秒串，第二个 t；第一个 t 无引号属于另一嵌套对象）
            String trep = data.replaceFirst("(" + EQ + "t" + EQ + "\\s*:\\s*" + EQ + ")" + V + "(" + EQ + ")",
                    "$1" + (tSec * 1000L) + "$2");
            if (trep.equals(data)) throw new IllegalStateException("loginInfo.t (escaped) not found in data");
            data = trep;
        }

        System.out.println("[EX] api=" + api + " phone=" + oldPhone + " -> " + phone + " t=" + tSec);
        System.out.println("[EX] utdid=" + utdid + " devid=" + devid.substring(0, 8) + "... umt=" + umt);
        Files.write(Paths.get("target/pure-server-data.json"), data.getBytes(StandardCharsets.UTF_8));

        // 3) 纯服务端模拟设备画像（native 采集态与 HTTP 身份同源）
        boolean umid = Boolean.getBoolean("export.umid");
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("sg.syscall.fix", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", umid ? "false" : "true");
        System.setProperty("sg.device.profile", profilePath.isEmpty() ? "config/pure-server-device.json" : profilePath);
        // native 侧系统属性必须与模拟设备 Pixel 2 画像同源，
        // 不能残留真机 build.prop 的 serialno/model/fingerprint。
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        if (umid) System.setProperty("sg.thread.dispatcher", "true");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, appVer, false);

        SignContext ctx = new SignContext(utdid, devid, "", "", ttid,
                "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(umt)
                .withPageId("http://m.taobao.com/index.htm")
                .withPageName("com.taobao.tao.welcome.Welcome");

        // x-c-traceid / x-falco-id 是 8 位随机串；70102 requestId 用 r_<tsec>
        String traceId = "7i" + Long.toHexString(tSec).substring(0, Math.min(6, Long.toHexString(tSec).length()));
        String requestId = "r_" + tSec;
        ctx.withRequestId(requestId);
        engine.configure(ctx);

        // 真机动态 DeviceInfo 值注入（同源回放）：-Dexport.devinfo=<采集json>
        // 用 tools/probe_devinfo_remote.py 采集的当次真机值覆盖 cmd146 等动态 cmd，
        // 修复"硬编码单一 cmd146 值"与真机不同构的问题。生产默认不注入。
        String devinfoJson = System.getProperty("export.devinfo", "");
        if (devinfoJson != null && !devinfoJson.isEmpty()) {
            int n = TaobaoJni.loadDeviceInfoOverrides(devinfoJson);
            System.out.println("[export] DeviceInfo overrides loaded=" + n + " from " + devinfoJson);
        }

        // 纯服务端补环境统一由 SecurityGuardEngine 承担（pre12 / count / 550B 字段表），
        // 与 70102 同步产出四头，保证 x-sign 与 x-sgext 同源。
        System.setProperty("sg.sgext.premid", "real");
        System.setProperty("sg.sgext.count", "0x14");
        System.setProperty("sg.sgext.fields",
                String.valueOf(Boolean.parseBoolean(System.getProperty("export.sgext.fields", "true"))));

        // UMID 22301 初始化链：已证实可让 sgext 补上 id=00（342B）
        if (umid) {
            try {
                String ck = engine.initUmidAndGetToken(0, "ynuf.aliapp.org");
                System.out.println("[EX] UMID ck=" + (ck == null ? -1 : ck.length()));
                if (ck != null && !ck.isEmpty()) { TaobaoJni.setPreferredUmt(ck); ctx.withUmt(ck); }
            } catch (Throwable t) {
                System.out.println("[EX] UMID ERR " + t);
            }
        }

        Map<String, String> heads = engine.sign(api, "1.0", data, requestId, tSec, ctx);

        // Native 调用日志（还原辅助）：紧接着签名导出，避免尾部退出逻辑吞掉。
        // 纯本地产物，不发网络请求；-Dsg.calllog=true 生效。
        try {
            String callLog = TaobaoJni.dumpCallLog();
            Files.write(Paths.get("target/native-calllog.json"), callLog.getBytes(StandardCharsets.UTF_8));
            System.out.println("[EX] native calllog -> target/native-calllog.json (" + callLog.length() + " chars)");
        } catch (Throwable t) {
            System.out.println("[EX] calllog FAILED: " + t);
        }

        String xsign = heads.get("x-sign");
        if (xsign == null || xsign.isEmpty()) {
            System.out.println("[EX] FATAL: 70102 未产出 x-sign heads=" + heads);
            System.exit(2);
        }
        int sgextCount = sgextCount(heads.get("x-sgext"));
        System.out.println("[EX] FOUR signLen=" + xsign.length()
                + " sgextLen=" + (heads.get("x-sgext") == null ? -1 : heads.get("x-sgext").length())
                + " sgextCount=" + String.format("0x%02x", sgextCount)
                + " miniLen=" + (heads.get("x-mini-wua") == null ? -1 : heads.get("x-mini-wua").length())
                + " gstLen=" + (heads.get("x-gst") == null ? -1 : heads.get("x-gst").length())
                + " fidelity=" + engine.sgextFidelityStatus());

        // 4) 落盘：四头 + data + t + 身份 + 44 头动态字段
        JSONObject o = new JSONObject(true);
        o.put("api", api);
        o.put("v", "1.0");
        o.put("t", String.valueOf(tSec));
        o.put("data", data);
        o.put("utdid", utdid);
        o.put("deviceId", devid);
        o.put("umt", umt);
        o.put("ttid", ttid);
        o.put("x-c-traceid", traceId);
        o.put("x-falco-id", traceId);
        o.put("x-sign", xsign);
        o.put("x-sgext", heads.get("x-sgext"));
        o.put("x-mini-wua", heads.get("x-mini-wua"));
        o.put("x-gst", heads.get("x-gst"));
        o.put("x-umt", heads.get("x-umt") == null ? umt : heads.get("x-umt"));
        o.put("sgextCount", String.format("0x%02x", sgextCount));
        Files.write(Paths.get(out), o.toJSONString().getBytes(StandardCharsets.UTF_8));
        System.out.println("[EX] wrote " + out + " (" + o.toJSONString().length() + " chars)");
    }

    private static int sgextCount(String b64) {
        if (b64 == null || b64.length() < 2) return -1;
        try {
            String pad = b64 + "==".substring(0, (4 - b64.length() % 4) % 4);
            byte[] raw = Base64.getDecoder().decode(pad);
            return raw.length > 1 ? raw[1] & 0xff : -1;
        } catch (Throwable t) {
            return -1;
        }
    }
}

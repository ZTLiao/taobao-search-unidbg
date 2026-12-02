package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SignContext;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 纯客户端短信登录探针（app 网关 + SecurityGuard 四头，不走 H5）。
 *
 *   send : mtop.alibaba.havana.login.smssend
 *   login: mtop.alibaba.havana.login.smslogin
 *
 * 用法: java -cp <cp> com.taobao.search.probe.SmsLoginProbe send <phone>
 *       java -cp <cp> com.taobao.search.probe.SmsLoginProbe login <phone> <smsCode> <smsSid>
 */
public class SmsLoginProbe {

    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String V = "1.0";
    static final String UTDID = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
    static final String DEVICEID = "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j";
    static final String UMT = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";

    public static void main(String[] args) throws Exception {
        String step = args.length > 0 ? args[0] : "send";
        String phone = args.length > 1 ? args[1] : "13800138000";

        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APPKEY, "10.69.10", false);
        if (!engine.isAvailable()) { System.out.println("[PROBE] SG engine unavailable"); return; }
        SignContext ctx = new SignContext(UTDID, DEVICEID, "", "", TTID,
                "openappkey=DEFAULT_AUTH", "27", "37.42195", "-122.084013");

        String api;
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        if ("login".equals(step)) {
            String code = args.length > 2 ? args[2] : "";
            String sid = args.length > 3 ? args[3] : "";
            api = "mtop.alibaba.havana.login.smslogin";
            m.put("loginId", phone); m.put("countryCode", "86");
            m.put("smsCode", code); m.put("smsSid", sid);
            m.put("scene", "login"); m.put("source", "taobao");
        } else {
            api = "mtop.alibaba.havana.login.smssend";
            m.put("nick", phone); m.put("phoneCode", "86");
            m.put("countryCode", "86"); m.put("codeLength", "6");
            m.put("sdkTraceId", "sms_probe_" + System.currentTimeMillis());
        }
        String data = JSON.toJSONString(m);
        long t = System.currentTimeMillis() / 1000;
        Map<String, String> sign = engine.sign(api, V, data, "r_sms_" + t, t, ctx);
        String xSign = firstNonEmpty(sign, "x-sign", "sign");
        System.out.println("[PROBE] api=" + api);
        System.out.println("[PROBE] x-sign=" + xSign);
        System.out.println("[PROBE] x-umt=" + sign.get("x-umt"));

        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", xSign); p.put("api", api); p.put("v", V);
        p.put("type", "json"); p.put("dataType", "json");
        p.put("ttid", TTID); p.put("data", data);
        String body = encode(p);

        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", "6.3"); h.put("m-appkey", APPKEY);
        h.put("m-sign", xSign); h.put("m-t", String.valueOf(t));
        h.put("x-app-ver", "10.69.10"); h.put("x-ttid", TTID);
        h.put("f-refer", "mtop"); h.put("x-features", "27");
        h.put("netType", "WIFI"); h.put("nq", "4G");
        for (Map.Entry<String, String> e : sign.entrySet()) {
            if (e.getKey().startsWith("x-")) h.put(e.getKey(), e.getValue());
        }
        if (h.containsKey("x-umt") && h.get("x-umt").matches("0+")) h.put("x-umt", UMT);

        String url = GW + api + "/" + V + "/";
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setRequestMethod("POST"); conn.setDoOutput(true);
        conn.setConnectTimeout(15000); conn.setReadTimeout(20000);
        for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
        OutputStream os = conn.getOutputStream(); os.write(body.getBytes("UTF-8")); os.flush(); os.close();

        int code = conn.getResponseCode();
        InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String resp = readAll(is);
        System.out.println("[PROBE] HTTP=" + code);
        System.out.println("[PROBE] RESP=" + resp);
        for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
            if ("Set-Cookie".equalsIgnoreCase(e.getKey()))
                System.out.println("[PROBE] SET-COOKIE=" + e.getValue());
        }
    }

    static String firstNonEmpty(Map<String, String> m, String... keys) {
        for (String k : keys) { String v = m.get(k); if (v != null && !v.isEmpty()) return v; }
        return "";
    }
    static String encode(Map<String, String> p) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : p.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(e.getKey()).append('=').append(URLEncoder.encode(e.getValue(), "UTF-8"));
        }
        return sb.toString();
    }
    static String readAll(InputStream is) throws Exception {
        if (is == null) return "";
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096]; int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return new String(bos.toByteArray(), "UTF-8");
    }
}

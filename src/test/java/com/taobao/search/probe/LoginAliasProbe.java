package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SignContext;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 对照：同一份设备态与签名，分别请求搜索 API（已知过签名层）和登录 API 的多个别名，
 * 定位登录 ILEGEL_SIGN 是否与 api 命名空间 / 别名有关。
 */
public class LoginAliasProbe {
    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String V = "1.0";
    static final String UTDID = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
    static final String DEVICEID = "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j";
    static final String UMT = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";

    public static void main(String[] args) throws Exception {
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APPKEY, "10.69.10", false);
        SignContext ctx = new SignContext(UTDID, DEVICEID, "", "", TTID,
                "openappkey=DEFAULT_AUTH", "27", "37.42195", "-122.084013");

        String[] apis = {
                "mtop.relationrecommend.MtopRecommend.recommend",   // 搜索：已知过签名层
                "mtop.alibaba.havana.login.smssend",
                "mtop.taobao.mloginService.smsSend",
                "mtop.taobao.mloginService.smsSend.nick",
                "mtop.alibaba.havana.login.smslogin",
                "mtop.taobao.mloginService.smsLogin",
        };
        for (String api : apis) {
            Map<String, Object> biz = new LinkedHashMap<String, Object>();
            if (api.contains("MtopRecommend")) {
                biz.put("q", "iphone"); biz.put("page", "1");
            } else {
                biz.put("nick", "13000000000"); biz.put("phoneCode", "86");
                biz.put("countryCode", "86"); biz.put("codeLength", "6");
                biz.put("sdkTraceId", "sms_alias_" + System.currentTimeMillis());
            }
            String data = JSON.toJSONString(biz);
            long t = System.currentTimeMillis() / 1000;
            Map<String, String> sign = engine.sign(api, V, data, "r_alias_" + t, t, ctx);
            String xSign = sign.get("x-sign") == null ? "" : sign.get("x-sign");
            send(api, xSign, sign, t, data);
        }
    }

    static void send(String api, String xSign, Map<String, String> sign, long t, String data) {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", xSign); p.put("api", api); p.put("v", V);
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data);
        p.put("utdid", UTDID); p.put("deviceId", ""); p.put("sid", ""); p.put("uid", "");
        p.put("umt", UMT); p.put("extdata", "openappkey=DEFAULT_AUTH");
        p.put("x-features", "27"); p.put("x-app-conf-v", "0");
        p.put("x-app-ver", "10.69.10"); p.put("netType", "HSPA"); p.put("nq", "3G");
        p.put("f-refer", "mtop");

        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", "8.1.0"); h.put("m-appkey", APPKEY);
        h.put("m-sign", xSign); h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t)); h.put("x-app-ver", "10.69.10");
        h.put("x-features", "27"); h.put("x-utdid", UTDID); h.put("x-devid", DEVICEID);
        h.put("x-c-traceid", "r_alias_" + t); h.put("x-falco-id", "r_alias_" + t);
        h.put("x-ttid", TTID); h.put("f-refer", "mtop");
        h.put("netType", "HSPA"); h.put("nq", "3G");
        h.put("umt", UMT);
        for (Map.Entry<String, String> e : sign.entrySet()) {
            if (e.getKey().startsWith("x-")) h.put(e.getKey(), e.getValue());
        }

        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            conn = (HttpURLConnection) new URL(GW + api + "/" + V + "/").openConnection();
            conn.setRequestMethod("POST"); conn.setDoOutput(true);
            conn.setConnectTimeout(10000); conn.setReadTimeout(15000);
            for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            OutputStream os = conn.getOutputStream();
            os.write(body.getBytes("UTF-8")); os.flush(); os.close();
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String resp = readAll(is);
            System.out.println("[ALIAS] " + api + " -> " + resp.substring(0, Math.min(240, resp.length())));
        } catch (Exception e) {
            System.out.println("[ALIAS] " + api + " EX=" + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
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

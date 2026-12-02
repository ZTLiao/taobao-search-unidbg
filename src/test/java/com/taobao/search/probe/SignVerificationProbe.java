package com.taobao.search.probe;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 决定性实验：搜索 API 是否真的校验 sign？
 * 用明显错误的 sign="abc" 对比正常 x-sign，看 ret 是否变化。
 * 若两者都 USER_VALIDATE -> 搜索 API 的风控层抢先拦截，签名从未被验证；
 * 若 abc -> ILEGEL_SIGN -> 搜索 API 确实校验 sign，我们的 x-sign 合法。
 */
public class SignVerificationProbe {
    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String UTDID = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
    static final String UMT = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";
    static final String API = "mtop.relationrecommend.MtopRecommend.recommend";

    public static void main(String[] args) {
        String data = "{\"q\":\"iphone\",\"page\":1}";
        long t = System.currentTimeMillis() / 1000;
        String[] signs = {
                "abc",
                "00000000000000000000000000000000",
                "azYBCM007xAAuCFO/Z7ZWcUmitHBWCFIK08BHpbW7mF3X1XstH4XzyROtZxlXGVcgn9XHMTPFuxS8iUMggllTHD8d9ghTS0YEVghSC"
        };
        String[] labels = {"ABC", "ZEROS", "OUR_XSIGN"};
        for (int i = 0; i < signs.length; i++) {
            send(labels[i], signs[i], t, data);
        }
    }

    static void send(String label, String sign, long t, String data) {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", sign); p.put("api", API); p.put("v", "1.0");
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data); p.put("utdid", UTDID); p.put("deviceId", "");
        p.put("sid", ""); p.put("uid", ""); p.put("umt", UMT);
        p.put("extdata", "openappkey=DEFAULT_AUTH"); p.put("x-features", "27");
        p.put("x-app-conf-v", "0"); p.put("x-app-ver", "10.69.10");
        p.put("netType", "HSPA"); p.put("nq", "3G"); p.put("f-refer", "mtop");

        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", "8.1.0"); h.put("m-appkey", APPKEY);
        h.put("m-sign", sign); h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t)); h.put("x-app-ver", "10.69.10");
        h.put("x-features", "27"); h.put("x-utdid", UTDID);
        h.put("x-c-traceid", "r_verify_" + t); h.put("x-falco-id", "r_verify_" + t);
        h.put("umt", UMT);

        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            conn = (HttpURLConnection) new URL(GW + API + "/1.0/").openConnection();
            conn.setRequestMethod("POST"); conn.setDoOutput(true);
            conn.setConnectTimeout(10000); conn.setReadTimeout(15000);
            for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            OutputStream os = conn.getOutputStream();
            os.write(body.getBytes("UTF-8")); os.flush(); os.close();
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String resp = readAll(is);
            System.out.println("[VERIFY] " + label + " HTTP=" + code + " ret=" + extractRet(resp));
        } catch (Exception e) {
            System.out.println("[VERIFY] " + label + " EX=" + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
    static String extractRet(String resp) {
        int i = resp.indexOf("FAIL_SYS");
        if (i >= 0) return resp.substring(i, Math.min(resp.length(), i + 100));
        if (resp.contains("SUCCESS")) return "SUCCESS...";
        return resp.substring(0, Math.min(120, resp.length()));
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

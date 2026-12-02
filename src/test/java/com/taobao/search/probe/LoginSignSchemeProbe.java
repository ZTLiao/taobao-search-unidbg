package com.taobao.search.probe;

import java.io.*;
import java.net.*;
import java.security.MessageDigest;
import java.util.*;

/**
 * 登录 API 签名方案对照：逐一测试网关认可的 sign 构造方式。
 * 候选：H5 token MD5 / app x-sign / m-sign 变体。用假手机号，只看签名层返回。
 */
public class LoginSignSchemeProbe {
    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String H5GW = "https://h5api.m.taobao.com/h5/";
    static final String APPKEY_APP = "21646297";
    static final String APPKEY_H5 = "12574478";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String API = "mtop.alibaba.havana.login.smssend";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";

    public static void main(String[] args) {
        String data = "{\"codeLength\":\"6\",\"countryCode\":\"86\",\"nick\":\"13000000000\",\"phoneCode\":\"86\",\"sdkTraceId\":\"sms_scheme_" + System.currentTimeMillis() + "\"}";
        String token = "";

        // 先探测 token（Set-Cookie）
        String[] tok = probeToken(data);
        token = tok[0];
        System.out.println("[SCHEME] token=" + (token.isEmpty() ? "EMPTY" : token) + " cookies=" + tok[1]);

        long t = System.currentTimeMillis() / 1000;
        String dataMd5 = md5(data);

        // A. H5 MD5 sign（app 网关 + app appKey）
        send("A_h5md5_appkey_app", GW, APPKEY_APP, token, t, data,
                md5(token + "&" + t + "&" + APPKEY_APP + "&" + data), false);
        // B. H5 MD5 sign（h5 网关 + h5 appKey）
        send("B_h5md5_appkey_h5", H5GW, APPKEY_H5, token, t, data,
                md5(token + "&" + t + "&" + APPKEY_H5 + "&" + data), false);
        // C. 无 token 的 H5 MD5 sign
        send("C_md5_no_token_app", GW, APPKEY_APP, "", t, data,
                md5("&" + t + "&" + APPKEY_APP + "&" + data), false);
        // D. dataMd5 直接当 sign
        send("D_dataMd5", GW, APPKEY_APP, "", t, data, dataMd5, false);
    }

    static String[] probeToken(String data) {
        long t = System.currentTimeMillis() / 1000;
        String sign = md5("&" + t + "&" + APPKEY_H5 + "&" + data);
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY_H5); p.put("t", String.valueOf(t));
        p.put("sign", sign); p.put("api", API); p.put("v", "1.0");
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data);
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(H5GW + API + "/1.0/?jsv=2.7.2&appKey=" + APPKEY_H5
                    + "&t=" + t + "&sign=" + sign).openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(10000); conn.setReadTimeout(15000);
            conn.setRequestProperty("User-Agent", UA);
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String body = readAll(is);
            System.out.println("[SCHEME] token probe HTTP=" + code + " body=" + body.substring(0, Math.min(200, body.length())));
            List<String> sc = conn.getHeaderFields().get("Set-Cookie");
            String token = "", cookies = "";
            if (sc != null) for (String c : sc) {
                cookies += c + ";";
                if (c.contains("_m_h5_tk=")) {
                    String v = c.substring(c.indexOf("_m_h5_tk=") + 9);
                    token = v.split(";")[0].split("_")[0];
                }
            }
            return new String[]{token, cookies};
        } catch (Exception e) {
            return new String[]{"", "EX=" + e.getMessage()};
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    static void send(String label, String gw, String appKey, String token, long t,
                     String data, String sign, boolean appMode) {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", appKey); p.put("t", String.valueOf(t));
        p.put("sign", sign); p.put("api", API); p.put("v", "1.0");
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data);
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        if (!token.isEmpty()) h.put("Cookie", "_m_h5_tk=" + token + "_" + (t - 1));
        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            String url = gw + API + "/1.0/" + (appMode ? "" : "?" + body);
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setRequestMethod("POST"); conn.setDoOutput(!appMode);
            conn.setConnectTimeout(10000); conn.setReadTimeout(15000);
            for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            if (!appMode) {
                OutputStream os = conn.getOutputStream();
                os.write(body.getBytes("UTF-8")); os.flush(); os.close();
            }
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String resp = readAll(is);
            System.out.println("[SCHEME] " + label + " HTTP=" + code + " RESP=" + resp.substring(0, Math.min(300, resp.length())));
        } catch (Exception e) {
            System.out.println("[SCHEME] " + label + " EX=" + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    static String md5(String s) {
        try {
            byte[] b = MessageDigest.getInstance("MD5").digest(s.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x", x & 0xff));
            return sb.toString();
        } catch (Exception e) { return ""; }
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

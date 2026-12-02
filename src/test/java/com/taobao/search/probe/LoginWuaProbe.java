package com.taobao.search.probe;

import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 用 unidbg 20102 产出的 WUA token，按真机 LoginComponent 的 data 结构
 * （loginInfo + riskControlInfo）请求登录 API，验证能否越过 ILEGEL_SIGN。
 */
public class LoginWuaProbe {
    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String UTDID = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
    static final String DEVICEID = "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j";
    static final String UMT = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";
    static final String API = "mtop.alibaba.havana.login.smssend";

    public static void main(String[] args) {
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine e = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                APPKEY, "10.69.10", false);
        String ts = String.valueOf(System.currentTimeMillis());
        String wua = e.getWua(ts, 0);
        System.out.println("[LWUA] wua.len=" + (wua==null?0:wua.length()));

        String loginInfo = "{\"appName\":\"taobao\",\"sdkVersion\":\"3.1.1.7\",\"ttid\":\"" + TTID
                + "\",\"utdid\":\"" + UTDID + "\",\"deviceId\":\"" + DEVICEID
                + "\",\"site\":0,\"locale\":\"zh_CN\",\"loginType\":\"taobao\""
                + ",\"nick\":\"13000000000\",\"countryCode\":\"86\",\"phoneCode\":\"86\",\"codeLength\":\"4\"}";
        String risk = "{\"wua\":\"" + esc(wua) + "\",\"t\":\"" + ts + "\",\"umidToken\":\"" + UMT + "\"}";
        String[] datas = {
                "{\"loginInfo\":" + loginInfo + ",\"riskControlInfo\":" + risk + "}",
                "{\"loginInfo\":" + loginInfo + ",\"riskControlInfo\":" + risk + ",\"ext\":\"{}\"}"
        };
        for (int i = 0; i < datas.length; i++) {
            String data = datas[i];
            long t = System.currentTimeMillis() / 1000;
            // 用 H5 token MD5 sign（登录通道）或 x-sign
            String xsign = e.sign(API, "1.0", data, "r_wua_" + t, t,
                    new com.taobao.search.sign.SignContext(UTDID, DEVICEID, "", "", TTID,
                            "openappkey=DEFAULT_AUTH", "27", "37.42195", "-122.084013")).get("x-sign");
            send("wua_" + i, xsign, t, data, wua);
        }
    }

    static void send(String label, String xSign, long t, String data, String wua) {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", xSign); p.put("api", API); p.put("v", "1.0");
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data); p.put("utdid", UTDID); p.put("deviceId", DEVICEID);
        p.put("sid", ""); p.put("uid", ""); p.put("umt", UMT);
        p.put("extdata", "openappkey=DEFAULT_AUTH"); p.put("x-features", "27");
        p.put("x-app-ver", "10.69.10");
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", "8.1.0"); h.put("m-appkey", APPKEY);
        h.put("m-sign", xSign); h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t)); h.put("x-utdid", UTDID);
        h.put("x-devid", DEVICEID); h.put("umt", UMT);
        h.put("x-mini-wua", wua == null ? "" : wua);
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
            int i = resp.indexOf("FAIL_SYS");
            String ret = i >= 0 ? resp.substring(i, Math.min(resp.length(), i + 100)) : resp.substring(0, Math.min(300, resp.length()));
            System.out.println("[LWUA] " + label + " HTTP=" + code + " -> " + ret);
        } catch (Exception ex) {
            System.out.println("[LWUA] " + label + " EX=" + ex.getMessage());
        } finally { if (conn != null) conn.disconnect(); }
    }
    static String esc(String s) { return s == null ? "" : s.replace("\\","\\\\").replace("\"","\\\""); }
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

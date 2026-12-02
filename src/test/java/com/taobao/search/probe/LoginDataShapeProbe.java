package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SignContext;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 登录 data 结构探测：按真机 smali 还原 data = loginInfo + riskControlInfo + ext，
 * 逐步验证哪种结构能让网关越过 ILEGEL_SIGN。
 */
public class LoginDataShapeProbe {
    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String UTDID = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
    static final String DEVICEID = "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j";
    static final String UMT = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
    static final String UA = "MTOPSDK/3.1.1.7 (Android;13;Xiaomi;22081212C) DeviceType(Phone)";
    static final String API = "mtop.alibaba.havana.login.smssend";

    public static void main(String[] args) throws Exception {
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APPKEY, "10.69.10", false);
        SignContext ctx = new SignContext(UTDID, DEVICEID, "", "", TTID,
                "openappkey=DEFAULT_AUTH", "27", "37.42195", "-122.084013");

        String t0 = String.valueOf(System.currentTimeMillis());
        String wua = "{\"wua\":\"\",\"t\":\"" + t0 + "\"}";
        String loginInfo = "{\"nick\":\"13000000000\",\"countryCode\":\"86\",\"phoneCode\":\"86\",\"codeLength\":\"4\",\"appName\":\"taobao\",\"sdkVersion\":\"3.1.1.7\",\"ttid\":\"" + TTID + "\",\"utdid\":\"" + UTDID + "\",\"deviceId\":\"" + DEVICEID + "\",\"site\":0,\"locale\":\"zh_CN\",\"loginType\":\"taobao\"}";

        String[] datas = {
                "{\"nick\":\"13000000000\",\"phoneCode\":\"86\",\"countryCode\":\"86\",\"codeLength\":\"6\"}",
                "{\"loginInfo\":" + loginInfo + "}",
                "{\"loginInfo\":" + loginInfo + ",\"riskControlInfo\":" + wua + "}",
                "{\"loginInfo\":" + loginInfo + ",\"riskControlInfo\":" + wua + ",\"ext\":\"{}\"}",
        };
        String[] labels = {"FLAT", "LOGININFO", "LOGININFO+RISK", "LOGININFO+RISK+EXT"};

        for (int i = 0; i < datas.length; i++) {
            String data = datas[i];
            long t = System.currentTimeMillis() / 1000;
            Map<String, String> sign = engine.sign(API, "1.0", data, "r_shape_" + t, t, ctx);
            String xSign = sign.get("x-sign");
            send(labels[i], xSign, sign, t, data);
        }
    }

    static void send(String label, String xSign, Map<String, String> sign, long t, String data) {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", xSign); p.put("api", API); p.put("v", "1.0");
        p.put("type", "json"); p.put("dataType", "json"); p.put("ttid", TTID);
        p.put("data", data); p.put("utdid", UTDID); p.put("deviceId", "");
        p.put("sid", ""); p.put("uid", ""); p.put("umt", UMT);
        p.put("extdata", "openappkey=DEFAULT_AUTH"); p.put("x-features", "27");
        p.put("x-app-conf-v", "0"); p.put("x-app-ver", "10.69.10");
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", "8.1.0"); h.put("m-appkey", APPKEY);
        h.put("m-sign", xSign); h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t)); h.put("x-utdid", UTDID);
        h.put("umt", UMT);
        for (Map.Entry<String, String> e : sign.entrySet()) {
            if (e.getKey().startsWith("x-")) h.put(e.getKey(), e.getValue());
        }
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
            String ret = i >= 0 ? resp.substring(i, Math.min(resp.length(), i + 80)) : resp.substring(0, Math.min(180, resp.length()));
            System.out.println("[SHAPE] " + label + " -> " + ret);
        } catch (Exception e) {
            System.out.println("[SHAPE] " + label + " EX=" + e.getMessage());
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

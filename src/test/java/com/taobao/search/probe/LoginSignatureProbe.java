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
 * 登录签名形态对照探针：同一份 x-sign，用三种请求形态打 acs 网关，
 * 找出能越过签名层的表单/头部组合。
 *
 * 用假手机号，只观察签名层返回（ILEGEL_SIGN vs 其它），不真实验证短信。
 */
public class LoginSignatureProbe {

    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String APPKEY = "21646297";
    static final String TTID = "231200@taobao_android_10.69.10";
    static final String V = "1.0";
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

        Map<String, Object> biz = new LinkedHashMap<String, Object>();
        biz.put("nick", "13000000000");
        biz.put("phoneCode", "86");
        biz.put("countryCode", "86");
        biz.put("codeLength", "6");
        biz.put("sdkTraceId", "sms_probe_" + System.currentTimeMillis());
        String data = JSON.toJSONString(biz);

        long t = System.currentTimeMillis() / 1000;
        Map<String, String> sign = engine.sign(API, V, data, "r_lsp_" + t, t, ctx);
        String xSign = first(sign, "x-sign");
        System.out.println("[PROBE] x-sign=" + xSign);
        System.out.println("[PROBE] x-umt=" + sign.get("x-umt"));

        test("A_minimal", engine, sign, xSign, t, data, false, "6.3");
        test("B_full_identity", engine, sign, xSign, t, data, true, "6.3");
        test("C_full_pv81", engine, sign, xSign, t, data, true, "8.1.0");
    }

    static void test(String name, SecurityGuardEngine engine, Map<String, String> sign,
                     String xSign, long t, String data, boolean full, String mPv) throws Exception {
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("jsv", "2.7.2"); p.put("appKey", APPKEY); p.put("t", String.valueOf(t));
        p.put("sign", xSign); p.put("api", API); p.put("v", V);
        p.put("type", "json"); p.put("dataType", "json");
        p.put("ttid", TTID); p.put("data", data);
        if (full) {
            p.put("utdid", UTDID); p.put("deviceId", DEVICEID);
            p.put("sid", ""); p.put("uid", "");
            p.put("umt", UMT); p.put("extdata", "openappkey=DEFAULT_AUTH");
            p.put("x-features", "27"); p.put("x-app-conf-v", "0");
            p.put("x-app-ver", "10.69.10"); p.put("netType", "WIFI");
            p.put("nq", "4G"); p.put("f-refer", "mtop");
        }

        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", UA);
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("m-pv", mPv); h.put("m-appkey", APPKEY);
        h.put("m-sign", xSign); h.put("m-t", String.valueOf(t));
        h.put("x-app-ver", "10.69.10"); h.put("x-ttid", TTID);
        h.put("f-refer", "mtop"); h.put("x-features", "27");
        h.put("netType", "WIFI"); h.put("nq", "4G");
        if (full) {
            h.put("x-utdid", UTDID); h.put("x-devid", DEVICEID); h.put("umt", UMT);
            h.put("x-c-traceid", "r_lsp_" + t); h.put("x-falco-id", "r_lsp_" + t);
        }
        for (Map.Entry<String, String> e : sign.entrySet()) {
            if (e.getKey().startsWith("x-")) h.put(e.getKey(), e.getValue());
        }
        if (h.containsKey("x-umt") && h.get("x-umt").matches("0+")) h.put("x-umt", UMT);

        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            conn = (HttpURLConnection) new URL(GW + API + "/" + V + "/").openConnection();
            conn.setRequestMethod("POST"); conn.setDoOutput(true);
            conn.setConnectTimeout(15000); conn.setReadTimeout(20000);
            for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            OutputStream os = conn.getOutputStream();
            os.write(body.getBytes("UTF-8")); os.flush(); os.close();
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String resp = readAll(is);
            System.out.println("[PROBE] " + name + " HTTP=" + code + " RESP=" + resp);
        } catch (Exception e) {
            System.out.println("[PROBE] " + name + " EX=" + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    static String first(Map<String, String> m, String k) { return m.get(k) == null ? "" : m.get(k); }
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

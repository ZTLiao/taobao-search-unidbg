package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.jni.TaobaoJni;
import com.taobao.search.login.ClientLoginRequest;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SignContext;
import com.taobao.search.sign.SignHealth;

import java.util.Map;

/**
 * 本地自检：复刻后的登录请求结构 + SG 20102 WUA + 70102 x-sign 健康度。
 * 不发任何网络请求，不触发短信。
 */
public class LoginReplicaProbe {
    public static void main(String[] args) {
        String appKey = "21646297";
        String utdid = "awJ3hY/Mq3EDAMWt0Bs6MAqV";
        String deviceId = "AuBCx84bur5HR28RMM72yrJz4vwoHvSvwGKrf56_wj6j";
        String ttid = "231200@taobao_android_10.69.10";

        TaobaoJni.configureDevice(utdid, "com.taobao.taobao", "10.69.10", "");
        SecurityGuardEngine e = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                appKey, "10.69.10", false);

        long now = System.currentTimeMillis();
        String wua = e.getWua(String.valueOf(now), appKey, 0);
        System.out.println("[PROBE] WUA len=" + (wua == null ? 0 : wua.length())
                + " preview=" + preview(wua));

        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        d.appKey = appKey;
        d.ttid = ttid;
        d.utdid = utdid;
        d.deviceId = deviceId;
        d.umidToken = "nQkBd8pLPL4NaAKiAeNTMq1rozOWT26L";
        d.hid = "0";

        String data = ClientLoginRequest.sendData(d, "13800000000", now,
                "sms_" + now, new ClientLoginRequest.Wua(wua, String.valueOf(now)), false);
        JSONObject top = JSON.parseObject(data);
        System.out.println("[PROBE] data keys=" + top.keySet());
        JSONObject ext = JSON.parseObject(top.getString("ext"));
        JSONObject loginInfo = JSON.parseObject(top.getString("loginInfo"));
        JSONObject risk = JSON.parseObject(top.getString("riskControlInfo"));
        System.out.println("[PROBE] ext=" + ext);
        System.out.println("[PROBE] loginInfo.appName=" + loginInfo.getString("appName")
                + " sdkVersion=" + loginInfo.getString("sdkVersion")
                + " loginType=" + loginInfo.getString("loginType")
                + " codeLength=" + loginInfo.getString("codeLength")
                + " t=" + loginInfo.getLongValue("t"));
        System.out.println("[PROBE] risk.wua.len=" + len(risk.getString("wua"))
                + " umidToken=" + risk.getString("umidToken")
                + " appStore=" + risk.getString("appStore"));

        SignContext ctx = new SignContext(utdid, deviceId, "", "", ttid,
                "openappkey=DEFAULT_AUTH", "27", "", "");
        Map<String, String> headers = e.sign("mtop.alibaba.havana.login.smssend", "1.0",
                data, "r_" + now, now / 1000, ctx);
        Map<String, Object> health = SignHealth.check(headers);
        System.out.println("[PROBE] health=" + health);
        System.out.println("[PROBE] x-sign.len=" + len(headers.get("x-sign"))
                + " x-umt=" + headers.get("x-umt"));
        boolean ok = wua != null && wua.length() > 20
                && "2.0".equals(ext.getString("apiVersion"))
                && "taobao".equals(loginInfo.getString("loginType"))
                && loginInfo.getLongValue("t") > 0
                && Boolean.TRUE.equals(health.get("healthy"));
        System.out.println("[PROBE] RESULT=" + (ok ? "PASS" : "FAIL"));
    }

    private static int len(String s) { return s == null ? 0 : s.length(); }
    private static String preview(String s) {
        if (s == null) return "";
        return s.length() > 48 ? s.substring(0, 48) + "..." : s;
    }
}

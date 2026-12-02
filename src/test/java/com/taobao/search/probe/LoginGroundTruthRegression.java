package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.login.ClientLoginRequest;
import com.taobao.search.login.RealDeviceProfile;

/** 离线真机 login_send_capture 的结构对照；不联网、不发送验证码。 */
public final class LoginGroundTruthRegression {
    public static void main(String[] args) {
        RealDeviceProfile p = RealDeviceProfile.load("target/real-device/profile.json");
        if (p == null) throw new AssertionError("missing profile");
        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        d.appKey = p.appKey; d.appVersion = p.appVersion; d.sdkVersion = p.sdkVersion;
        d.ttid = p.ttid; d.utdid = p.utdid; d.deviceId = p.deviceId;
        d.deviceBrand = p.deviceBrand; d.loginDeviceBrand = p.loginDeviceBrand;
        d.deviceModel = p.deviceModel; d.screenSize = p.screenSize;
        d.osVersion = p.osVersion; d.apdId = p.apdId; d.umidToken = p.umidToken;
        d.aFrom = p.aFrom; d.apiReferer = p.apiReferer;
        d.firstLogin = p.firstLogin; d.supportNewWebBridge = p.supportNewWebBridge;
        d.sdkSessionTraceID = p.sdkSessionTraceID;
        String data = ClientLoginRequest.sendData(d, "15900000000", 1795659670923L, "",
                new ClientLoginRequest.Wua(p.wua, p.wuaT), false);
        JSONObject top = JSON.parseObject(data);
        JSONObject ext = JSON.parseObject(top.getString("ext"));
        JSONObject login = JSON.parseObject(top.getString("loginInfo"));
        JSONObject risk = JSON.parseObject(top.getString("riskControlInfo"));
        JSONObject capture = JSON.parseObject(readCapture());
        JSONObject rpc = capture.getJSONArray("rpcRequests").getJSONObject(0).getJSONObject("params");
        JSONObject expectedExt = JSON.parseObject(rpc.getString("ext"));
        JSONObject expectedLogin = JSON.parseObject(rpc.getString("loginInfo"));
        JSONObject expectedRisk = JSON.parseObject(rpc.getString("riskControlInfo"));
        if (!ext.keySet().equals(expectedExt.keySet())) throw new AssertionError("ext keys " + ext.keySet());
        for (String key : new String[]{"appName", "appVersion", "sdkVersion", "deviceId",
                "deviceName", "locale", "ttid", "utdid", "codeLength"}) {
            if (!String.valueOf(login.get(key)).equals(String.valueOf(expectedLogin.get(key))))
                throw new AssertionError("loginInfo." + key + " actual=" + login.get(key)
                        + " expected=" + expectedLogin.get(key));
        }
        // 离线样本由空 LoginBaseParam 触发，真实输入号码后的 loginId/countryCode 等是合法增量。
        if (!login.keySet().containsAll(expectedLogin.keySet()))
            throw new AssertionError("loginInfo missing capture keys " + expectedLogin.keySet());
        for (String key : new String[]{"deviceBrand", "deviceModel", "deviceName", "appStore", "screenSize"}) {
            if (!String.valueOf(risk.get(key)).equals(String.valueOf(expectedRisk.get(key))))
                throw new AssertionError("riskControlInfo." + key);
        }
        if (!risk.keySet().equals(expectedRisk.keySet())) throw new AssertionError("risk keys");
        System.out.println("LOGIN_GROUND_TRUTH_RESULT=PASS");
    }

    private static String readCapture() {
        try {
            byte[] b = java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get("target/real-device/login_send_capture.json"));
            return new String(b, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
}

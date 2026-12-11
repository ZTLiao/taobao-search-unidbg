package com.taobao.search.login;

import com.alibaba.fastjson.JSON;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 淘宝登录 SDK（gradledex/com/ali/user/mobile）客户端请求结构的 1:1 复刻。
 *
 * 关键结论（来自反编译源码，不是经验猜测）：
 * <pre>
 *   LoginComponent.buildSendSmsByLoginRequest():
 *     ext             = JSON.toJSONString({apiVersion:"2.0", deviceName:Build.MODEL,
 *                                           sdkTraceId, alipayInstalled})
 *     loginInfo       = JSON.toJSONString(SMSLoginRequest{...buildBaseRequest...})
 *     riskControlInfo = JSON.toJSONString(SecurityGuardManagerWraper.buildWSecurityData())
 *
 * REA/JADX 二次实证（2026-11-26，见 HOOK_GUIDE §39）：
 *   buildWSecurityData() = buildWSecurityData(getWUA())
 *   getWUA()             = SecurityBodyComp.getSecurityBodyDataEx(t, appKey, "", null, 4, env)
 *   buildWSecurityData(WUAData) 的 12 字段 = apdId/appStore/deviceBrand/deviceModel/
 *     deviceName/foreignLocation/osName/osVersion/screenSize/t/umidToken/wua
 *   buildExt 的 aFrom 前缀：BX_RETRY -> "bx:"，否则 "mtop:" + apiName + "/" + v
 *   UserValidate 无客户端类，是纯服务端返回码。
 *
 *   LoginComponent.buildSmsLoginRequest():
 *     riskControlInfo = JSON.toJSONString(UserLoginServiceImpl.getScanFaceWSecurityData())
 *                       = WSecurityData + extRiskData.scanfaceWua
 *
 *   MTOPWrapper.buildMtopRequest():
 *     data = JSON.toJSONString({ext:<string>, loginInfo:<string>, riskControlInfo:<string>})
 * </pre>
 * 旧实现直接把 nick/phoneCode 平铺到 data 顶层，网关校验签名时必然对不上真机结构。
 */
public final class ClientLoginRequest {

    private ClientLoginRequest() { }

    /** 与真机 sdk/data provider 对齐的一组设备态。 */
    public static final class Device {
        public String appKey;
        public String ttid;
        public String utdid;
        public String deviceId;
        public String appVersion = "10.69.10";
        public String sdkVersion = "android_5.3.15";
        public String deviceModel = "Pixel 2";
        public String deviceBrand = "google";
        /** 登录信息的 Build.BRAND；真机 riskControlInfo.deviceBrand 可与之不同。 */
        public String loginDeviceBrand = "";
        public String screenSize = "1080x1920";
        public String osVersion = "8.1.0";
        public String locale = "zh_CN";
        public String umidToken = "";
        public String apdId = "";
        public String hid = "0";
        public int site = 0;
        public boolean foreignLocation = false;
        // 真机 loginInfo.ext 原样字段
        public String sdkSessionTraceID = "";
        public String aFrom = "";
        public String apiReferer = "";
        public String supportNewWebBridge = "";
        public String firstLogin = "true";
        /** FingerprintService.isFingerprintSetable/Available 的真机态；空则不发送。 */
        public String supportBiometricType = "";
        public String biometricState = "";
        /** NumberAuthService.getAuthInfoMap().number；普通短信登录通常为空。 */
        public String maskMobile = "";
        /** LoginStatus 的 miid；仅非空时进入 loginInfo.ext。 */
        public String miid = "";
        /** 上次成功登录下发的设备令牌；sign 由 SG SafeToken 产出。 */
        public String deviceTokenKey = "";
        public String deviceTokenSign = "";
        /**
         * 真机 UserLoginServiceImpl.buildExt 的 aFrom 前缀分支（REA 反编译实证）：
         *   正常业务调用  -> "mtop:" + apiName + "/" + v
         *   BX_RETRY 事件 -> "bx:"   + apiName + "/" + v
         * 复刻 baxia 挑战后的重试帧时设为 true，仅影响 loginInfo.ext.aFrom 的首段。
         */
        public boolean bxRetry = false;
    }

    /** SG 20102 产出的 WUA 及其时间戳，对应 WUAData{wua,t,appKey}。 */
    public static final class Wua {
        public final String value;
        public final String t;
        public Wua(String value, String t) {
            this.value = value == null ? "" : value;
            this.t = t == null ? "" : t;
        }
    }

    /** 生成 mtop.taobao.mloginService.smsSend / mtop.alibaba.havana.login.smssend 的 data。 */
    public static String sendData(Device d, String phone, long nowMs,
                                   String sdkTraceId, Wua wua, boolean nick) {
        return sendData(d, phone, "CN", "86", nowMs, sdkTraceId, wua, nick);
    }

    public static String sendData(Device d, String phone, String countryCode, String phoneCode, long nowMs,
                                  String sdkTraceId, Wua wua, boolean nick) {
        String api = nick ? "mtop.taobao.mloginService.smsSend.nick" : "mtop.taobao.mloginService.smsSend";
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiVersion", "2.0");
        ext.put("deviceName", d.deviceModel);
        ext.put("sdkTraceId", sdkTraceId);
        ext.put("alipayInstalled", "false");

        Map<String, Object> loginInfo = baseLoginInfo(d, nowMs, sdkTraceId, api);
        if (nick) {
            loginInfo.put("nick", phone);            // smsSend.nick
        } else {
            loginInfo.put("loginId", phone);         // PasswordLoginRequest.loginId
        }
        loginInfo.put("countryCode", countryCode);
        loginInfo.put("phoneCode", phoneCode);
        loginInfo.put("codeLength", "4");            // 真机是 4，不是旧实现的 6
        loginInfo.put("resendAlert", false);
        loginInfo.put("smsSid", "");

        return wrap(d, ext, loginInfo, securityData(d, wua, null));
    }

    /** 生成 smsLogin / smsLogin.nick 的 data。 */
    public static String loginData(Device d, String phone, String smsCode, String smsSid,
                                    long nowMs, String sdkTraceId,
                                    Wua wua, Wua rpWua, boolean nick) {
        return loginData(d, phone, "CN", "86", smsCode, smsSid, nowMs, sdkTraceId, wua, rpWua, nick);
    }

    public static String loginData(Device d, String phone, String countryCode, String phoneCode, String smsCode, String smsSid,
                                   long nowMs, String sdkTraceId,
                                   Wua wua, Wua rpWua, boolean nick) {
        String api = nick ? "mtop.taobao.mloginService.smsLogin.nick" : "mtop.taobao.mloginService.smsLogin";
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiVersion", "2.0");
        ext.put("deviceName", d.deviceModel);
        ext.put("sdkTraceId", sdkTraceId);
        ext.put("alipayInstalled", "false");

        Map<String, Object> loginInfo = baseLoginInfo(d, nowMs, sdkTraceId, api);
        if (nick) {
            loginInfo.put("nick", phone);
        } else {
            loginInfo.put("loginId", phone);
        }
        loginInfo.put("countryCode", countryCode);
        loginInfo.put("phoneCode", phoneCode);
        loginInfo.put("smsCode", smsCode == null ? "" : smsCode);
        loginInfo.put("smsSid", smsSid == null ? "" : smsSid);

        // smsLogin 用的是 ScanFaceWSecurityData，不是普通 WSecurityData
        return wrap(d, ext, loginInfo, securityData(d, wua, rpWua));
    }

    /** AppLaunchDataPresenter.fireAppLaunchRequest：登录页前置探测。 */
    public static String preloginData(Device d, long nowMs, String sdkTraceId, Wua wua, Wua rpWua) {
        Map<String, Object> loginInfo = baseLoginInfo(d, nowMs, sdkTraceId,
                "mtop.com.taobao.mloginService.prelogininfo");
        @SuppressWarnings("unchecked")
        Map<String, Object> ext = (Map<String, Object>) loginInfo.get("ext");
        ext.put("lastLoginType", "");
        ext.put("expandRecommendPage", "true");
        loginInfo.put("firstLogin", true);
        loginInfo.put("onceLogined", false);
        loginInfo.put("alipayInstalled", false);
        // buildLoginFlowRequest: NetworkUtil.checkEnv() = SIM 就绪 + 非飞行 + 移动网络开启
        loginInfo.put("mobileNetworkOn", true);
        loginInfo.put("pad", false);
        Map<String, Object> outerExt = new LinkedHashMap<String, Object>();
        outerExt.put("sdkTraceId", sdkTraceId);
        return wrap(d, outerExt, loginInfo, securityData(d, wua, rpWua));
    }

    /** BeforeLogoutBiz.callBeforeLogout。 */
    public static String logoutPrecheckData(Device d, long nowMs, String sdkTraceId, Wua wua) {
        Map<String, Object> request = baseLoginInfo(d, nowMs, sdkTraceId,
                "mtop.taobao.havana.mlogin.logout.precheck");
        request.put("loggedUserNum", 1);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("request", JSON.toJSONString(request));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        return JSON.toJSONString(data);
    }

    /** AutoLoginBusiness.autoLogin：tokenInfo 承载 TokenLoginRequest，userId 平铺。 */
    public static String autoLoginData(Device d, String uid, String autoLoginToken, long nowMs,
                                       String sdkTraceId, Wua wua) {
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiReferer", "mtop");
        Map<String, Object> tokenInfo = baseLoginInfo(d, nowMs, sdkTraceId,
                "com.taobao.mtop.mLoginUnitService.autoLogin");
        tokenInfo.put("token", autoLoginToken == null ? "" : autoLoginToken);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("ext", JSON.toJSONString(ext));
        try { data.put("userId", Long.parseLong(uid)); }
        catch (Exception e) { data.put("userId", uid == null ? "" : uid); }
        data.put("tokenInfo", JSON.toJSONString(tokenInfo));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        return JSON.toJSONString(data);
    }

    /** LogoutBusiness.logout：request 为完整 LogoutRequest，userId 同时平铺。 */
    public static String logoutData(Device d, String sid, String uid, String subSid, String autoLoginToken) {
        Map<String, Object> request = new LinkedHashMap<String, Object>();
        request.put("apdid", d.apdId);
        request.put("appKey", d.appKey);
        request.put("autoLoginToken", autoLoginToken == null ? "" : autoLoginToken);
        if (subSid != null && !subSid.isEmpty()) {
            Map<String, Object> attributes = new LinkedHashMap<String, Object>();
            attributes.put("subSid", subSid);
            request.put("attributes", attributes);
        }
        request.put("deviceId", d.deviceId);
        request.put("sid", sid == null ? "" : sid);
        request.put("ttid", d.ttid);
        request.put("umidToken", d.umidToken);
        request.put("userId", uid == null ? "" : uid);
        request.put("utdid", d.utdid);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("request", JSON.toJSONString(request));
        data.put("userId", uid == null ? "" : uid);
        return JSON.toJSONString(data);
    }

    /**
     * UserLoginServiceImpl.buildPwdLoginRequest；setNewMtopApi 后实际 API 为
     * mtop.alibaba.havana.login.passwordlogin（aFrom 仍用原类名）。
     * loginInfo.password 已是 RSA 密文，pwdEncrypted=true；riskControlInfo 用
     * getScanFaceWSecurityData（含 extRiskData.scanfaceWua）。
     */
    public static String passwordData(Device d, String loginId, String encryptedPassword, long nowMs,
                                      String sdkTraceId, Wua wua, Wua rpWua) {
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiVersion", "2.0");
        ext.put("deviceName", d.deviceModel);
        ext.put("sdkTraceId", sdkTraceId);
        ext.put("alipayInstalled", "false");

        Map<String, Object> loginInfo = baseLoginInfo(d, nowMs, sdkTraceId,
                "com.taobao.mtop.mloginService.login");
        loginInfo.put("loginId", loginId);
        loginInfo.put("password", encryptedPassword == null ? "" : encryptedPassword);
        loginInfo.put("pwdEncrypted", true);

        return wrap(d, ext, loginInfo, securityData(d, wua, rpWua));
    }

    /** UIHavanaComponent.genQrCode：qrCodeGenInfo + 普通 WSecurityData。 */
    public static String qrCodeData(Device d, long nowMs, Wua wua, int qrSize) {
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("appName", d.appKey);
        info.put("genQrImage", true);
        info.put("genShortUrl", true);
        info.put("qrCodeSize", qrSize);
        info.put("sdkVersion", d.sdkVersion);
        info.put("utdid", d.utdid);

        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("qrCodeGenInfo", JSON.toJSONString(info));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        data.put("ext", "{}");
        return JSON.toJSONString(data);
    }

    /** UIHavanaComponent.getRpcRequest：tokenInfo 只带 buildBaseLoginRequest 的 4 个设备字段。 */
    public static String qrTokenLoginData(Device d, String token, String tokenType, Wua wua) {
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("appName", d.appKey);
        info.put("sdkVersion", d.sdkVersion);
        info.put("ttid", d.ttid);
        info.put("utdid", d.utdid);
        info.put("token", token == null ? "" : token);
        info.put("tokenType", tokenType == null ? "newQRCode" : tokenType);

        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("tokenInfo", JSON.toJSONString(info));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        data.put("ext", "{}");
        return JSON.toJSONString(data);
    }

    /**
     * UserLoginServiceImpl.getScanToken / buildScanRequest：
     * loginInfo（buildBaseRequest + 字符串 hid）+ scanface riskControlInfo。
     */
    public static String faceScanData(Device d, long nowMs, String sdkTraceId, Wua wua, Wua rpWua) {
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiVersion", "2.0");
        ext.put("deviceName", d.deviceModel);
        ext.put("sdkTraceId", sdkTraceId);

        Map<String, Object> loginInfo = baseTokenInfo(d, nowMs, sdkTraceId,
                "mtop.taobao.mloginService.preScanFaceLogin");
        loginInfo.put("hid", d.hid == null ? "0" : d.hid);

        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("ext", JSON.toJSONString(ext));
        data.put("loginInfo", JSON.toJSONString(loginInfo));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, rpWua)));
        return JSON.toJSONString(data);
    }

    /**
     * UserLoginServiceImpl.getTokenLoginRpcRequest（人脸验证成功后的 token 提交）：
     * tokenInfo.tokenType 固定 mloginToken，token/scene 来自 preScanFaceLogin。
     */
    public static String faceTokenLoginData(Device d, String token, String scene, long nowMs,
                                            String sdkTraceId, Wua wua) {
        Map<String, Object> ext = new LinkedHashMap<String, Object>();
        ext.put("apiVersion", "2.0");
        ext.put("deviceName", d.deviceModel);
        ext.put("sdkTraceId", sdkTraceId);

        Map<String, Object> info = baseTokenInfo(d, nowMs, sdkTraceId,
                "com.taobao.mtop.mloginService.mloginTokenLogin");
        info.put("tokenType", "mloginToken");
        info.put("scene", scene == null ? "" : scene);
        info.put("token", token == null ? "" : token);

        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("ext", JSON.toJSONString(ext));
        data.put("tokenInfo", JSON.toJSONString(info));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        return JSON.toJSONString(data);
    }

    /**
     * UserLoginServiceImpl.buildUnifySsoTokenLoginRequest：
     * tokenInfo 只有 buildBaseRequest + token，tokenType 为空。
     */
    public static String uccTokenLoginData(Device d, String token, long nowMs,
                                           String sdkTraceId, Wua wua) {
        Map<String, Object> info = baseTokenInfo(d, nowMs, sdkTraceId,
                "mtop.com.taobao.mloginservice.unifyssotokenlogin");
        info.put("token", token == null ? "" : token);

        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("tokenInfo", JSON.toJSONString(info));
        data.put("riskControlInfo", JSON.toJSONString(securityData(d, wua, null)));
        return JSON.toJSONString(data);
    }

    /** LoginRequestBase + MemberRequestBase，对应 UserLoginServiceImpl.buildBaseRequest。 */
    private static Map<String, Object> baseLoginInfo(Device d, long nowMs, String sdkTraceId, String apiName) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();

        Map<String, Object> innerExt = new LinkedHashMap<String, Object>();
        // buildExt: LoginStatus.source 为空时按 mtop:{apiName}/{v} 现场生成；
        // BX_RETRY 事件把首段从 "mtop:" 改为 "bx:"。
        String aFrom = d.aFrom == null || d.aFrom.isEmpty() ? "mtop:" + apiName + "/1.0" : d.aFrom;
        if (d.bxRetry && aFrom.startsWith("mtop:")) aFrom = "bx:" + aFrom.substring("mtop:".length());
        innerExt.put("aFrom", aFrom);
        innerExt.put("apiReferer", d.apiReferer == null || d.apiReferer.isEmpty() ? "mtop" : d.apiReferer);
        innerExt.put("huaweiLogin", "false"); // LoginStatus.huaweiLogin
        innerExt.put("firstLogin", d.firstLogin == null || d.firstLogin.isEmpty() ? "true" : d.firstLogin);
        innerExt.put("sdkSessionTraceID",
                d.sdkSessionTraceID == null || d.sdkSessionTraceID.isEmpty() ? sdkTraceId : d.sdkSessionTraceID);
        if (d.supportNewWebBridge != null && !d.supportNewWebBridge.isEmpty()) {
            innerExt.put("supportNewWebBridge", d.supportNewWebBridge);
        }
        if (d.miid != null && !d.miid.isEmpty()) innerExt.put("miid", d.miid);
        m.put("ext", innerExt);

        m.put("appName", d.appKey);          // DataProvider.getAppkey()
        m.put("appVersion", d.appVersion != null && d.appVersion.startsWith("android_")
                ? d.appVersion : "android_" + d.appVersion); // AppInfo.getAndroidAppVersion()
        m.put("sdkVersion", d.sdkVersion);   // android_5.3.15
        m.put("ttid", d.ttid);
        m.put("utdid", d.utdid);
        m.put("deviceId", d.deviceId);
        m.put("site", d.site);
        m.put("locale", d.locale);           // ResourceUtil.getLocaleStr() -> zh_CN
        m.put("t", nowMs);                   // 毫秒，不是网关 query 的秒级 t
        m.put("deviceName", (d.loginDeviceBrand == null || d.loginDeviceBrand.isEmpty()
                ? d.deviceBrand : d.loginDeviceBrand) + "(" + d.deviceModel + ")");
        m.put("useDeviceToken", true);
        m.put("useAcitonType", true);        // 真机字段名就是这个拼写
        m.put("hid", d.hid);
        m.put("loginType", "taobao");        // AccountType.TAOBAO_ACCOUNT.getType()
        m.put("pwdEncrypted", false);
        if (notEmpty(d.supportBiometricType)) m.put("supportBiometricType", d.supportBiometricType);
        if (notEmpty(d.biometricState)) m.put("biometricState", d.biometricState);
        if (notEmpty(d.maskMobile)) m.put("maskMobile", d.maskMobile);
        if (notEmpty(d.deviceTokenKey) && notEmpty(d.deviceTokenSign)) {
            m.put("deviceTokenKey", d.deviceTokenKey);
            m.put("deviceTokenSign", d.deviceTokenSign);
        }
        return m;
    }

    /**
     * TokenLoginRequest / LoginRequestBase 的字段集：不带 PasswordLoginRequest 的
     * loginType/pwdEncrypted，也没有 SMSLoginRequest 的内层 ext（ext 走 data 顶层）。
     */
    private static Map<String, Object> baseTokenInfo(Device d, long nowMs, String sdkTraceId, String apiName) {
        Map<String, Object> m = baseLoginInfo(d, nowMs, sdkTraceId, apiName);
        m.remove("loginType");
        m.remove("pwdEncrypted");
        m.remove("ext");
        return m;
    }

    private static boolean notEmpty(String value) { return value != null && !value.isEmpty(); }

    /** SecurityGuardManagerWraper.buildWSecurityData / getScanFaceWSecurityData。 */
    private static Map<String, Object> securityData(Device d, Wua wua, Wua rpWua) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("apdId", d.apdId);             // AlipayInfo.getApdid()
        m.put("appStore", d.ttid);           // DataProvider.getTTID()
        m.put("deviceBrand", d.deviceBrand);
        m.put("deviceModel", d.deviceModel);
        m.put("deviceName", d.deviceModel);
        m.put("foreignLocation", d.foreignLocation);
        m.put("osName", "android");
        m.put("osVersion", d.osVersion == null || d.osVersion.isEmpty() ? "8.1.0" : d.osVersion);
        m.put("screenSize", d.screenSize);
        m.put("t", wua == null ? "" : wua.t);
        m.put("umidToken", d.umidToken);
        m.put("wua", wua == null ? "" : wua.value);
        if (rpWua != null) {
            Map<String, Object> extRisk = new LinkedHashMap<String, Object>();
            extRisk.put("scanfaceWua", rpWua.value);
            m.put("extRiskData", extRisk);
        }
        return m;
    }

    /** MTOPWrapper.buildMtopRequest：三个字段的值都是 JSON 字符串。 */
    private static String wrap(Device d, Map<String, Object> ext,
                               Map<String, Object> loginInfo, Map<String, Object> risk) {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("ext", JSON.toJSONString(ext));
        data.put("loginInfo", JSON.toJSONString(loginInfo));
        data.put("riskControlInfo", JSON.toJSONString(risk));
        return JSON.toJSONString(data);
    }
}

package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.login.ClientLoginRequest;
import com.taobao.search.login.LoginPhone;
import com.taobao.search.login.RealDeviceProfile;
import com.taobao.search.sign.SignContext;
import com.taobao.search.sign.SignerRouter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * 纯客户端短信登录服务（app 网关 + app 私有签名，不走 H5）。
 *
 * 链路（从淘宝 smali 逆向 + 本次真机调用链确认）：
 *   0) prelogininfo: 登录页前置探测（失败不阻断）
 *   1) smssend : 发送短信验证码，从 returnValue.extMap.smsSid 关联挑战
 *   2) smslogin: 提交验证码，解析 returnValue.data 中 App 会话模型的
 *      sid/userId/cookies/externalCookies，执行 registerSessionInfo 等价注册
 *   3) token.get: 登录后的附属 access/refresh token（失败不撤销登录）
 *   4) logout: 先 precheck，成功后再远端注销；失败保留本地会话
 *
 * 网关固定 https://acs.m.taobao.com/gw/ 。H5 网关对该 API 返回 UNAUTHORIZED_ENTRANCE，
 * 只能走 app 网关 + 合法 x-sign。签名源通过 {@link SignerRouter} 可插拔。
 *
 * 请求结构按 gradle-project 反编译源码 1:1 复刻（{@link ClientLoginRequest}）：
 *   data = {"ext":"{...}", "loginInfo":"{...}", "riskControlInfo":"{...}"}
 * riskControlInfo 来自 SG 20102 WUA，与 x-sign 共用同一个 unidbg 引擎实例。
 *
 * 登录成功后模拟 LoginDataHelper.onLoginSuccess/registerSessionInfo，将会话 sid/userId
 * 与可能下发的 Cookie 存入 {@link LoginSession}；后续 MTOP 签名和请求使用该 sid/userId。
 */
@Service
public class LoginService {

    private static final Logger log = LoggerFactory.getLogger(LoginService.class);

    static final String GW = "https://acs.m.taobao.com/gw/";
    static final String V = "1.0";
    static final String API_SEND = "mtop.alibaba.havana.login.smssend";
    static final String API_LOGIN = "mtop.alibaba.havana.login.smslogin";
    static final String API_PRELOGIN = "mtop.alibaba.havana.login.prelogininfo";
    static final String API_LOGOUT_PRECHECK = "mtop.alibaba.havana.login.logout.precheck";
    static final String API_LOGOUT = "mtop.alibaba.havana.login.logout";
    static final String API_TOKEN_GET = "mtop.taobao.login.token.get";
    static final String API_AUTOLOGIN = "mtop.alibaba.havana.login.autologin";

    @Value("${login.gateway:https://acs.m.taobao.com/gw/}")
    private String gateway;

    @Autowired
    private SignerRouter signerRouter;

    @Autowired
    private LoginSession session;

    @Value("${mtop.app-key:21646297}")
    private String appKey;

    @Value("${mtop.ttid:231200@taobao_android_10.69.10}")
    private String ttid;

    @Value("${mtop.utdid:}")
    private String utdid;

    @Value("${mtop.device-id:}")
    private String deviceId;

    @Value("${mtop.umt:}")
    private String umt;

    @Value("${mtop.lat:37.42195}")
    private String lat;

    @Value("${mtop.lng:-122.084013}")
    private String lng;

    @Value("${login.sign-backend:rpc}")
    private String signBackend;

    @Value("${login.app-version:10.69.10}")
    private String appVersion;

    @Value("${login.timeout-ms:30000}")
    private int timeoutMs;

    @Value("${login.sdk-version:android_5.3.15}")
    private String sdkVersion;

    @Value("${login.device-model:22081212C}")
    private String deviceModel;

    @Value("${login.device-brand:Xiaomi}")
    private String deviceBrand;

    @Value("${login.login-device-brand:}")
    private String loginDeviceBrand;

    @Value("${login.screen-size:1080x2400}")
    private String screenSize;

    @Value("${login.site:0}")
    private int site;

    @Value("${login.hid:0}")
    private String hid;

    @Value("${login.wua-env:0}")
    private int wuaEnv;

    /** live=请求时生成并使用当次 t；snapshot=显式允许过期的真机离线样本（仅研究）。 */
    @Value("${login.wua-source:live}")
    private String wuaSource;

    /**
     * 复刻真机 buildExt 的 BX_RETRY 分支：挑战后重试帧把 aFrom 首段从 mtop: 改为 bx:。
     * REA/JADX 反编译实证（HOOK_GUIDE §39），默认 false 不影响正常首次 smssend。
     */
    @Value("${login.bx-retry:false}")
    private boolean bxRetry;

    @Value("${login.lat:}")
    private String loginLat;

    @Value("${login.lng:}")
    private String loginLng;

    /**
     * x-umt 来源：native=使用 SG 70102 产出的 token；config=强制替换为 mtop.umt 真机快照，
     * 使 x-umt / form umt / header umt / riskControlInfo.umidToken 四处严格同源。
     */
    @Value("${login.x-umt-source:native}")
    private String xUmtSource;

    @Value("${login.page-url:taobao://login}")
    private String pageUrl;

    @Value("${login.page-name:com.ali.user.mobile.login.ui.MobileLoginActivity}")
    private String pageName;

    @Value("${login.support-biometric-type:}")
    private String supportBiometricType;

    @Value("${login.biometric-state:}")
    private String biometricState;

    @Value("${login.mask-mobile:}")
    private String maskMobile;

    @Value("${login.miid:}")
    private String miid;

    /** 服务端可在真机 RPC 在线时签设备令牌；默认开启，失败不阻断短信登录。 */
    @Value("${login.device-token-sign:true}")
    private boolean deviceTokenSignEnabled;

    /** 真机 App 抓包快照；设置后优先于所有静态配置，实现设备态同源。 */
    @Value("${login.device-profile:}")
    private String deviceProfilePath;

    private volatile RealDeviceProfile profile;
    private RealDeviceProfile profile() {
        if (profile == null) profile = RealDeviceProfile.load(deviceProfilePath);
        return profile;
    }

    /** 移动端 UA：模拟量产 Xiaomi 10.69.10，避免暴露模拟器/PC 形态 */
    private String userAgent() {
        RealDeviceProfile p = profile();
        String brand = p != null && notEmpty(p.deviceBrand) ? p.deviceBrand : deviceBrand;
        String model = p != null && notEmpty(p.deviceModel) ? p.deviceModel : deviceModel;
        String os = p != null && notEmpty(p.osVersion) ? p.osVersion : "13";
        return "MTOPSDK/3.1.1.7 (Android;" + os + ";" + brand + ";" + model + ") DeviceType(Phone)";
    }

    private ClientLoginRequest.Device device() {
        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        d.appKey = appKey;
        d.ttid = ttid;
        d.utdid = utdid;
        d.deviceId = deviceId;
        d.appVersion = appVersion;
        d.sdkVersion = sdkVersion;
        d.deviceModel = deviceModel;
        d.deviceBrand = deviceBrand;
        d.loginDeviceBrand = loginDeviceBrand;
        d.screenSize = screenSize;
        d.umidToken = umt;
        d.hid = hid;
        d.site = site;
        d.bxRetry = bxRetry;
        d.supportBiometricType = supportBiometricType;
        d.biometricState = biometricState;
        d.maskMobile = maskMobile;
        d.miid = miid;
        d.deviceTokenKey = session.deviceTokenKey();

        RealDeviceProfile p = profile();
        if (p != null) {
            if (notEmpty(p.utdid)) d.utdid = p.utdid;
            if (notEmpty(p.deviceId)) d.deviceId = p.deviceId;
            if (notEmpty(p.umt)) d.umidToken = p.umidToken;
            if (notEmpty(p.umidToken)) d.umidToken = p.umidToken;
            if (notEmpty(p.appKey)) d.appKey = p.appKey;
            if (notEmpty(p.ttid)) d.ttid = p.ttid;
            if (notEmpty(p.appVersion)) d.appVersion = p.appVersion;
            if (notEmpty(p.sdkVersion)) d.sdkVersion = p.sdkVersion;
            if (notEmpty(p.deviceModel)) d.deviceModel = p.deviceModel;
            if (notEmpty(p.deviceBrand)) d.deviceBrand = p.deviceBrand;
            if (notEmpty(p.loginDeviceBrand)) d.loginDeviceBrand = p.loginDeviceBrand;
            if (notEmpty(p.screenSize)) d.screenSize = p.screenSize;
            if (notEmpty(p.osVersion)) d.osVersion = p.osVersion;
            if (notEmpty(p.apdId)) d.apdId = p.apdId;
            if (notEmpty(p.hid)) d.hid = p.hid;
            d.site = p.site;
            if (notEmpty(p.sdkSessionTraceID)) d.sdkSessionTraceID = p.sdkSessionTraceID;
            if (notEmpty(p.aFrom)) d.aFrom = p.aFrom;
            if (notEmpty(p.apiReferer)) d.apiReferer = p.apiReferer;
            if (notEmpty(p.supportNewWebBridge)) d.supportNewWebBridge = p.supportNewWebBridge;
            if (notEmpty(p.firstLogin)) d.firstLogin = p.firstLogin;
        }
        if (notEmpty(session.mtopUid())) d.hid = session.mtopUid();
        return d;
    }

    /** App 仅在 hid≠0 且本地有 tokenKey 时生成；参数顺序由 TreeMap 固定。 */
    private void signDeviceToken(ClientLoginRequest.Device d, boolean autoLogin, long now) {
        if (!deviceTokenSignEnabled || !notEmpty(d.deviceTokenKey) || !notEmpty(session.deviceTokenSalt()))
            return;
        String uid = session.mtopUid();
        if (!notEmpty(uid)) return;
        d.hid = uid;
        Map<String, String> params = new TreeMap<String, String>();
        params.put("appKey", d.appKey);
        params.put("appVersion", d.appVersion != null && d.appVersion.startsWith("android_")
                ? d.appVersion : "android_" + d.appVersion);
        params.put("havanaId", uid);
        params.put("timestamp", String.valueOf(now));
        params.put("sdkVersion", d.sdkVersion);
        if (autoLogin) params.put("autoLoginToken", session.autoLoginToken());
        try {
            d.deviceTokenSign = signerRouter.deviceTokenSign(
                    d.deviceTokenKey, params, signBackend);
        } catch (Exception e) {
            log.warn("设备令牌签名不可用，省略 deviceTokenSign: {}", e.getMessage());
        }
    }

    private static boolean notEmpty(String s) { return s != null && !s.trim().isEmpty(); }

    /** 与登录请求同一次调用的 SG 20102 WUA；失败时返回空结构而不是编造 token。 */
    private ClientLoginRequest.Wua wua(long nowMs) {
        String ts = String.valueOf(nowMs);
        RealDeviceProfile p = profile();
        if ("snapshot".equalsIgnoreCase(wuaSource)) {
            if (p == null || !p.hasWua()) throw new IllegalStateException("login.wua-source=snapshot 但真机快照无 WUA");
            // 快照与当前请求时间不绑定，只能用于离线对比，不能作为在线成功依据。
            return new ClientLoginRequest.Wua(p.wua, p.wuaT == null || p.wuaT.isEmpty() ? ts : p.wuaT);
        }
        if (!"live".equalsIgnoreCase(wuaSource)) throw new IllegalArgumentException("未知 login.wua-source: " + wuaSource);
        String effectiveAppKey = p != null && notEmpty(p.appKey) ? p.appKey : appKey;
        String value = signerRouter.wua(ts, effectiveAppKey, wuaEnv, signBackend);
        if (!notEmpty(value)) throw new IllegalStateException("签名后端 " + signBackend
                + " 未能生成当次 WUA；拒绝用过期快照/空 WUA 发送登录请求");
        return new ClientLoginRequest.Wua(value, ts);
    }

    /** 登录页前置探测：App 在发码前调用 prelogininfo；失败不阻断短信发送。 */
    public LoginResult prelogin(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        long now = System.currentTimeMillis();
        String trace = "pre_" + now;
        ClientLoginRequest.Wua w;
        ClientLoginRequest.Wua rp;
        try { w = wua(now); rp = wua(System.currentTimeMillis()); }
        catch (Exception e) { return localError(API_PRELOGIN, e); }
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.preloginData(dev, now, trace, w, rp);
        LoginResult r = call(API_PRELOGIN, data, false, false, null, null);
        r.wuaLen = w.value.length();
        return r;
    }

    public LoginResult sendCode(String phone) {
        return sendCode(phone, "86");
    }

    public LoginResult sendCode(String phone, String phoneCode) {
        return sendCode(phone, phoneCode, null);
    }

    public LoginResult sendCode(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        session.clearSmsChallenge();
        long now = System.currentTimeMillis();
        String trace = "sms_" + now;
        ClientLoginRequest.Wua w;
        try { w = wua(now); }
        catch (Exception e) { return localError(API_SEND, e); }
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.sendData(dev, target.number, target.countryCode, target.phoneCode, now, trace, w, false);
        LoginResult r = call(API_SEND, data, false, null, null);
        r.wuaLen = w.value.length();
        if (r.success) session.captureSmsChallenge(target.international(), r.smsSid);
        return r;
    }

    public LoginResult confirm(String phone, String smsCode, String smsSid) {
        return confirm(phone, "86", smsCode, smsSid);
    }

    public LoginResult confirm(String phone, String phoneCode, String smsCode, String smsSid) {
        return confirm(phone, phoneCode, null, smsCode, smsSid);
    }

    public LoginResult confirm(String phone, String phoneCode, String countryCode, String smsCode, String smsSid) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        if (smsCode == null || !smsCode.matches("\\d{4,8}"))
            throw new IllegalArgumentException("验证码格式不正确（4-8 位数字）");
        smsSid = session.resolveSmsSid(target.international(), smsSid);
        long now = System.currentTimeMillis();
        String trace = "sms_" + now;
        ClientLoginRequest.Wua w;
        ClientLoginRequest.Wua rp;
        try { w = wua(now); rp = wua(System.currentTimeMillis()); }
        catch (Exception e) { return localError(API_LOGIN, e); }
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.loginData(dev, target.number, target.countryCode, target.phoneCode, smsCode, smsSid,
                now, trace, w, rp, false);
        LoginResult r = call(API_LOGIN, data, true, target.international(), smsSid);
        r.wuaLen = w.value.length();
        return r;
    }

    /** 对应 BeforeLogoutBiz → LogoutBusiness；先预检，成功后再请求注销。 */
    public LogoutResult logout() {
        LogoutResult out = new LogoutResult();
        if (!session.isLoggedIn()) {
            session.clear();
            out.localCleared = true;
            out.success = true;
            return out;
        }
        long now = System.currentTimeMillis();
        ClientLoginRequest.Wua w;
        try { w = wua(now); }
        catch (Exception e) {
            out.error = e.getMessage();
            return out;
        }
        LoginResult pre = call(API_LOGOUT_PRECHECK,
                ClientLoginRequest.logoutPrecheckData(device(), now, "logout_" + now, w),
                false, false, null, null);
        out.precheck = pre;
        if (!pre.success) {
            out.error = "logout precheck 未成功";
            return out;
        }
        LoginResult bye = call(API_LOGOUT,
                ClientLoginRequest.logoutData(device(), session.mtopSid(), session.mtopUid(),
                        session.subSid(), session.autoLoginToken()), false, false, null, null);
        out.logout = bye;
        out.success = bye.success;
        if (bye.success) {
            session.clear();
            out.localCleared = true;
        } else {
            out.error = "logout 未成功";
        }
        return out;
    }

    /**
     * 登录后的附属 token.get。App 在会话注册后调用；失败不回滚已建立的短信登录。
     * 当前只保存 accessToken/refreshToken 供后续业务注入。
     */
    public LoginResult requestLoginTokens() {
        LoginResult r = call(API_TOKEN_GET, "{}", false, false, null, null);
        if (r.success) {
            if (!r.setCookies.isEmpty()) session.absorb(r.setCookies);
            if (r.loginData != null) {
                JSONObject result = r.loginData.getJSONObject("result");
                if (result != null) session.setAccessTokens(result.getString("accessToken"),
                        result.getString("refreshToken"));
            }
        }
        return r;
    }

    /** App 的自动登录会话恢复；成功时按同一登录成功链更新会话。 */
    public LoginResult autoLogin() {
        if (!session.isLoggedIn() || !notEmpty(session.autoLoginToken())) {
            LoginResult r = new LoginResult();
            r.api = API_AUTOLOGIN;
            r.ret = "LOCAL_ERROR::缺少本地会话或 autoLoginToken";
            return r;
        }
        long now = System.currentTimeMillis();
        ClientLoginRequest.Wua w;
        try { w = wua(now); }
        catch (Exception e) { return localError(API_AUTOLOGIN, e); }
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, true, now);
        String data = ClientLoginRequest.autoLoginData(dev, session.mtopUid(),
                session.autoLoginToken(), now, "auto_" + now, w);
        return call(API_AUTOLOGIN, data, true, false, session.phone(), null);
    }

    private LoginResult localError(String api, Exception e) {
        LoginResult r = new LoginResult();
        r.api = api;
        r.signBackend = signerRouter.backendName(signBackend);
        r.ret = "SIGN_ERROR::" + e.getMessage();
        log.warn("[LOGIN] 拒绝发送 {}: {}", api, e.getMessage());
        return r;
    }

    private LoginResult call(String api, String data, boolean isLogin,
                             String phone, String smsSid) {
        return call(api, data, isLogin, !isLogin, phone, smsSid);
    }

    private LoginResult call(String api, String data, boolean isLogin, boolean requireSmsSid,
                             String phone, String smsSid) {
        LoginResult r = new LoginResult();
        r.api = api;
        long t = System.currentTimeMillis() / 1000;

        RealDeviceProfile prof = profile();
        String effAppKey = prof != null && notEmpty(prof.appKey) ? prof.appKey : appKey;
        String effUtdid = prof != null && notEmpty(prof.utdid) ? prof.utdid : utdid;
        String effDeviceId = prof != null && notEmpty(prof.deviceId) ? prof.deviceId : deviceId;
        String effUmt = prof != null && notEmpty(prof.umt) ? prof.umt : umt;
        String effTtid = prof != null && notEmpty(prof.ttid) ? prof.ttid : ttid;
        String effAppVersion = prof != null && notEmpty(prof.appVersion) ? prof.appVersion : appVersion;
        String effExtdata = prof != null && notEmpty(prof.extdata) ? prof.extdata : "openappkey=DEFAULT_AUTH";
        String effXFeatures = prof != null && notEmpty(prof.xFeatures) ? prof.xFeatures : "27";
        String effAppConfV = prof != null && notEmpty(prof.appConfV) ? prof.appConfV : "0";
        String effPageUrl = prof != null && notEmpty(prof.pageUrl) ? prof.pageUrl : pageUrl;
        String effPageName = prof != null && notEmpty(prof.pageName) ? prof.pageName : pageName;
        String effNetType = prof != null && notEmpty(prof.netType) ? prof.netType : "HSPA";
        String effNq = prof != null && notEmpty(prof.nq) ? prof.nq : "3G";
        String effPv = prof != null && notEmpty(prof.pv) ? prof.pv : "8.1.0";

        String sessionSid = session.mtopSid();
        String sessionUid = session.mtopUid();
        String sessionCookie = session.cookieHeader();
        SignContext ctx = new SignContext(effUtdid, effDeviceId, sessionSid, sessionUid, effTtid,
                effExtdata, effXFeatures, loginLat, loginLng);
        Map<String, String> sign;
        try {
            sign = signerRouter.sign(api, V, effAppKey, t, data, signBackend,
                    null, sessionCookie, ctx);
            // 登录不允许 SignerRouter 的全局 mock 降级：否则会把占位签名发往生产网关。
            String backend = signerRouter.backendName(signBackend);
            if (!("rpc".equals(backend) || "unidbg".equals(backend))
                    || sign == null || sign.containsKey("_fallback_from") || !notEmpty(sign.get("x-sign"))) {
                throw new IllegalStateException("登录签名不可用/已降级；拒绝发送未签名请求");
            }
        } catch (Exception e) {
            r.success = false;
            r.ret = "SIGN_ERROR::" + e.getMessage();
            return r;
        }
        // 真机 sign_by_mtop 是在 App 现场 buildParams 时生成 t；
        // 服务端必须用签名返回的同一个 t，否则网关按 t 重算签名会判 ILEGEL_SIGN。
        String signedT = pick(sign, "t", "");
        if (notEmpty(signedT)) {
            try {
                t = Long.parseLong(signedT.trim());
            } catch (NumberFormatException ignore) {
                // 非数字 t 时保留本地值，避免把明显异常值发给网关
            }
        }
        // A/B 开关：native 用 SG 产出值；config 用真机快照统一四处 umt
        if ("config".equalsIgnoreCase(xUmtSource) && effUmt != null && !effUmt.isEmpty()) {
            if (sign.containsKey("x-umt")) sign.put("x-umt", effUmt);
        }
        String xSign = pick(sign, "x-sign", "sign");
        r.signBackend = signerRouter.backendName(signBackend);
        r.xUmtSource = xUmtSource;
        r.xSignPreview = preview(xSign);
        r.xUmtFromSign = sign.get("x-umt") == null ? "" : sign.get("x-umt");

        // 按真机 InnerProtocolParamBuilderImpl.buildParams 的完整 form 字段集对齐
        // （2026-11-26 /debug/buildParamsOut 实证，28 个字段；wua 只在 riskControlInfo.data 内，
        // 不作为独立 form 字段）。缺 deviceId/umt/pv/nq/x-page-* 会让网关按 x-sign
        // 校验时判定为不同请求形态 → ILEGEL_SIGN。
        String formTraceId = traceId();
        Map<String, String> p = new LinkedHashMap<String, String>();
        p.put("data", data);
        p.put("deviceId", effDeviceId);
        p.put("sid", sessionSid);
        p.put("uid", sessionUid);
        if (prof != null && notEmpty(prof.xsc)) p.put("x-s-c", prof.xsc);
        p.put("x-features", effXFeatures);
        p.put("x-app-conf-v", effAppConfV);
        p.put("appKey", effAppKey);
        p.put("api", api);
        p.put("umt", effUmt == null ? "" : effUmt);
        p.put("f-refer", "mtop");
        p.put("utdid", effUtdid);
        p.put("netType", effNetType);
        p.put("x-app-ver", effAppVersion);
        p.put("extdata", effExtdata);
        p.put("x-c-traceid", formTraceId);
        p.put("ttid", effTtid);
        p.put("t", String.valueOf(t));
        p.put("v", V);
        p.put("x-falco-id", formTraceId);
        p.put("x-page-url", effPageUrl);
        p.put("x-page-name", effPageName);
        p.put("nq", effNq);
        p.put("pv", effPv);
        p.put("sign", xSign);
        // x-gst / x-mini-wua / x-sgext 是 buildParams 返回的 form 字段，与 x-sign 同源。
        String formMiniWua = sign.get("x-mini-wua");
        if (notEmpty(formMiniWua)) p.put("x-mini-wua", formMiniWua);
        String formSgext = sign.get("x-sgext");
        if (notEmpty(formSgext)) p.put("x-sgext", formSgext);
        String formGst = sign.get("x-gst");
        if (notEmpty(formGst)) p.put("x-gst", formGst);

        // header：协议门槛 m-* + app 四头 + 设备指纹，同样对齐搜索请求的已验证形态
        String traceId = formTraceId;
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", userAgent());
        h.put("Accept", "application/json");
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        // 网关协议门槛要求 m-pv/m-appkey/m-sign/m-t 四个头，缺一即 PROTOVER/PROTOPARAM_MISSED。
        h.put("m-pv", effPv);
        h.put("m-appkey", effAppKey);
        h.put("m-sign", xSign);
        h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t));
        h.put("x-app-ver", effAppVersion);
        h.put("x-features", effXFeatures);
        h.put("x-app-conf-v", effAppConfV);
        h.put("x-c-traceid", traceId);
        h.put("x-falco-id", traceId);
        h.put("x-page-url", effPageUrl);
        h.put("x-page-name", effPageName);
        h.put("x-ttid", effTtid);
        h.put("x-utdid", effUtdid);
        h.put("x-devid", effDeviceId);
        h.put("umt", effUmt == null ? "" : effUmt);
        // MTOPWrapper.post(): additionalHeaders.put("login_sdk_version",
        // AppInfo.getSdkVersion().replace("android_", ""))
        String effSdkVersion = prof != null && notEmpty(prof.sdkVersion) ? prof.sdkVersion : sdkVersion;
        h.put("login_sdk_version", effSdkVersion.replace("android_", ""));
        h.put("f-refer", "mtop");
        h.put("netType", effNetType);
        h.put("nq", effNq);
        for (Map.Entry<String, String> e : sign.entrySet()) {
            if (e.getKey().startsWith("x-")) h.put(e.getKey(), e.getValue());
        }
        // header 的 x-gst 用真机快照（独立命令，不参与 70102 哈希）；
        // x-mini-wua / x-sgext 保持 sign map 原值，与 x-sign 和 form 同源。
        if (prof != null && notEmpty(prof.xgst)) h.put("x-gst", prof.xgst);
        // unidbg 全零 x-umt 用配置真机值兜底（真实客户端不会是全零）
        if (h.containsKey("x-umt") && h.get("x-umt").matches("0+") && effUmt != null && !effUmt.isEmpty()) {
            h.put("x-umt", effUmt);
        }
        // 真机同源：x-umt 头与 form umt 必须一致（config 模式）
        if ("config".equalsIgnoreCase(xUmtSource) && effUmt != null && !effUmt.isEmpty()) {
            h.put("x-umt", effUmt);
        }
        // 复用登录态：Cookie/sid 必须同时进入签名上下文和实际请求。
        if (notEmpty(sessionCookie)) h.put("Cookie", sessionCookie);
        if (notEmpty(sessionSid)) h.put("x-sid", sessionSid);

        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            conn = (HttpURLConnection) new URL(gateway + api + "/" + V + "/").openConnection();
            conn.setRequestMethod("POST"); conn.setDoOutput(true);
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(timeoutMs); conn.setReadTimeout(timeoutMs);
            for (Map.Entry<String, String> e : h.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            OutputStream os = conn.getOutputStream();
            os.write(body.getBytes("UTF-8")); os.flush(); os.close();

            int code = conn.getResponseCode();
            r.http = code;
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String resp = readAll(is);
            r.raw = resp;

            // 收集 Set-Cookie 与风控响应头（bx-* / Location 等）用于诊断
            for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
                if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                String k = e.getKey().toLowerCase(Locale.ROOT);
                if ("set-cookie".equals(k)) r.setCookies.addAll(e.getValue());
                if (k.startsWith("bx") || k.startsWith("x-") || "location".equals(k)
                        || "set-cookie".equals(k) || "www-authenticate".equals(k)) {
                    r.respHeaders.put(e.getKey(), e.getValue().get(0));
                }
            }

            parseResponse(r, resp, isLogin, requireSmsSid);
            r.success = r.success && code >= 200 && code < 300;

            // App 的 LoginDataHelper.onLoginSuccess 会解析 returnValue.data，随后
            // registerSessionInfo(sid, ..., uid, ...)。短信登录不一定依赖 HTTP Set-Cookie。
            if (isLogin && r.success) {
                List<String> cookies = new ArrayList<String>(r.sessionCookies);
                cookies.addAll(r.setCookies);
                r.loggedIn = session.acceptLogin(phone, r.mtopSid, r.mtopUid, r.subSid,
                        r.displayNick, r.mobile, r.site, r.autoLoginToken, r.ssoToken,
                        r.deviceTokenKey, r.deviceTokenSalt, cookies);
                r.cookieKeys = session.cookieKeys();
                if (r.loggedIn && API_LOGIN.equals(api)) requestLoginTokens();
            }
        } catch (Exception e) {
            r.success = false;
            r.ret = "NETWORK_ERROR::" + e.getMessage();
            log.warn("[LOGIN] {} 请求异常: {}", api, e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
        log.info("[LOGIN] api={} backend={} http={} ret={} cookies={}",
                api, r.signBackend, r.http, r.ret, r.setCookies.size());
        return r;
    }

    private static String pick(Map<String, String> m, String... keys) {
        for (String k : keys) { String v = m.get(k); if (v != null && !v.isEmpty()) return v; }
        return "";
    }

    static void parseResponse(LoginResult r, String raw, boolean login) {
        parseResponse(r, raw, login, !login);
    }

    static void parseResponse(LoginResult r, String raw, boolean login, boolean requireSmsSid) {
        r.success = false;
        r.smsSid = null;
        r.ret = null;
        r.businessCode = null;
        r.businessMessage = null;
        r.actionType = null;
        r.loginData = null;
        r.mtopSid = null;
        r.mtopUid = null;
        r.loginPostUrl = null;
        r.transparent = null;
        r.needLogout = null;
        r.preCheckVerify = null;
        r.verify = null;
        r.sessionCookies.clear();
        JSONObject root;
        try { root = JSON.parseObject(raw); } catch (Exception e) { return; }
        if (root == null) return;
        com.alibaba.fastjson.JSONArray rets = root.getJSONArray("ret");
        if (rets != null && !rets.isEmpty()) r.ret = rets.getString(0);
        JSONObject data = root.getJSONObject("data");
        if (data == null) return;
        r.businessCode = data.getString("code");
        r.businessMessage = data.getString("message");
        r.actionType = data.getString("actionType");
        JSONObject value = data.getJSONObject("returnValue");
        if (value != null) {
            r.loginPostUrl = value.getString("loginPostUrl");
            r.transparent = value.getString("transparent");
            r.needLogout = value.getString("needLogout");
            JSONObject validators = value.getJSONObject("loginValidators");
            if (validators != null) {
                r.preCheckVerify = validators.getString("preCheckVerify");
                r.verify = validators.getString("verify");
            }
        }
        r.smsSid = data.getString("smsSid");
        if (!notEmpty(r.smsSid) && value != null) r.smsSid = value.getString("smsSid");
        if (!notEmpty(r.smsSid) && value != null) {
            JSONObject extMap = value.getJSONObject("extMap");
            if (extMap != null) r.smsSid = extMap.getString("smsSid");
        }
        r.loginData = data;
        if (login) {
            JSONObject sessionData = value;
            // 登录响应 LoginReturnData.data 是 JSON 字符串；App 将其反序列化为
            // AliUserResponseData，再取 sid/userId 调用 registerSessionInfo。
            if (value != null && value.get("data") instanceof String) {
                try {
                    JSONObject nested = JSON.parseObject(value.getString("data"));
                    if (nested != null) sessionData = nested;
                } catch (Exception ignored) { }
            } else if (value != null && value.get("data") instanceof JSONObject) {
                sessionData = value.getJSONObject("data");
            }
            if (sessionData != null) {
                r.mtopSid = firstNonEmpty(sessionData.getString("sid"), value == null ? null : value.getString("sid"));
                r.mtopUid = firstNonEmpty(sessionData.getString("userId"), sessionData.getString("uid"),
                        value == null ? null : value.getString("userId"));
                r.subSid = firstNonEmpty(sessionData.getString("subSid"), value == null ? null : value.getString("subSid"));
                r.displayNick = firstNonEmpty(sessionData.getString("nick"), sessionData.getString("displayNick"),
                        value == null ? null : value.getString("displayNick"));
                r.mobile = firstNonEmpty(sessionData.getString("mobile"), sessionData.getString("loginPhone"),
                        value == null ? null : value.getString("mobile"));
                r.site = firstNonEmpty(sessionData.getString("site"), value == null ? null : value.getString("site"));
                r.autoLoginToken = firstNonEmpty(sessionData.getString("autoLoginToken"),
                        value == null ? null : value.getString("autoLoginToken"));
                r.ssoToken = firstNonEmpty(sessionData.getString("ssoToken"), sessionData.getString("havanaSsoToken"),
                        value == null ? null : value.getString("ssoToken"));
                addStringArray(r.sessionCookies, sessionData.get("cookies"));
                addStringArray(r.sessionCookies, sessionData.get("externalCookies"));
                addStringArray(r.sessionCookies, value == null ? null : value.get("cookies"));
                JSONObject token = value == null ? null : value.getJSONObject("deviceToken");
                if (token != null) {
                    r.deviceTokenKey = token.getString("key");
                    r.deviceTokenSalt = token.getString("salt");
                }
                JSONObject extMap = sessionData.getJSONObject("extMap");
                if (extMap != null) {
                    r.autoLoginToken = firstNonEmpty(r.autoLoginToken, extMap.getString("userToken"));
                }
            }
        }
        // BaseLoginTask$LoginRpcRequestCallback 只在 actionType 精确为 SUCCESS 时进入成功处理。
        r.success = r.ret != null && ("SUCCESS".equals(r.ret) || r.ret.startsWith("SUCCESS::"))
                && "3000".equals(r.businessCode)
                && (!(login || requireSmsSid) || "SUCCESS".equals(r.actionType))
                && (!requireSmsSid || notEmpty(r.smsSid));
    }

    private static void addStringArray(List<String> target, Object value) {
        if (!(value instanceof com.alibaba.fastjson.JSONArray)) return;
        for (Object item : (com.alibaba.fastjson.JSONArray) value)
            if (item instanceof String && notEmpty((String) item)) target.add((String) item);
    }
    private static String firstNonEmpty(String... values) {
        for (String value : values) if (notEmpty(value)) return value;
        return null;
    }
    private static String preview(String s) {
        if (s == null) return "";
        return s.length() > 24 ? s.substring(0, 24) + "..." : s;
    }
    private static String traceId() {
        byte[] b = new byte[6];
        new Random().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
    private static String encode(Map<String, String> p) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : p.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(e.getKey()).append('=').append(URLEncoder.encode(e.getValue(), "UTF-8"));
        }
        return sb.toString();
    }
    private static String readAll(InputStream is) throws Exception {
        if (is == null) return "";
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096]; int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return new String(bos.toByteArray(), "UTF-8");
    }

    /** 退出登录结果：预检与正式注销分开，便于判断是否只是本地清理。 */
    public static class LogoutResult {
        public boolean success;
        public boolean localCleared;
        public String error;
        public LoginResult precheck;
        public LoginResult logout;
    }

    /** 登录结果 */
    public static class LoginResult {
        public boolean success;
        public boolean loggedIn;
        public String api;
        public String ret;
        public String businessCode;
        public String businessMessage;
        public String actionType;
        public int http;
        public String signBackend;
        public String xSignPreview;
        /** 本次 70102 产出的 x-umt，用于核对 form/header 是否同源。 */
        public String xUmtFromSign;
        public String xUmtSource;
        /** 本次请求 SG 20102 产出的 WUA 长度（诊断用，真机非空）。 */
        public int wuaLen;
        public String smsSid;
        public String raw;
        public JSONObject loginData;
        /** Parsed App LoginReturnData.data identity; sensitive values are not returned by controller. */
        public String mtopSid;
        public String mtopUid;
        public String subSid;
        public String displayNick;
        public String mobile;
        public String site;
        public String autoLoginToken;
        public String ssoToken;
        public String deviceTokenKey;
        public String deviceTokenSalt;
        public String loginPostUrl;
        public String transparent;
        public String needLogout;
        public String preCheckVerify;
        public String verify;
        public final List<String> sessionCookies = new ArrayList<String>();
        public final List<String> setCookies = new ArrayList<String>();
        public final Map<String, String> respHeaders = new LinkedHashMap<String, String>();
        public List<String> cookieKeys = new ArrayList<String>();
    }
}

package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.config.DeviceProfileService;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.login.ClientLoginRequest;
import com.taobao.search.login.LoginChainTrace;
import com.taobao.search.login.LoginDiagnostics;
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
 *   0) prelogininfo: 登录页前置探测；未明确成功或要求验证时不继续发码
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
    static final String API_PRELOGIN = "mtop.com.taobao.mloginService.prelogininfo";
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

    @Autowired(required = false)
    private HumanBehaviorSimulator human;

    @Autowired
    private MtopHttpClient mtop;

    @Autowired(required = false)
    private NativeSearchClient nativeClient;

    /** 默认使用 HTTP，只有显式选择 native/auto 才检查桥接。 */
    @Value("${login.transport:http}")
    private String loginTransport;

    @Value("${image.transport:http}")
    private String imageTransport;

    /** H3 纯服务端重登桥：过期后复用与 smslogin 已验签通过的 H3 通道。 */
    @Autowired(required = false)
    private H3LoginReloginClient h3Relogin;

    @Value("${login.login-utdid:}")
    private String loginUtdid;
    @Value("${login.login-device-id:}")
    private String loginDeviceId;
    @Value("${login.login-umid:}")
    private String loginUmid;
    @Value("${login.apd-id:}")
    private String apdId;

    @Value("${login.app-key:21646297}")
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

    @Value("${login.sign-backend:unidbg}")
    private String signBackend;

    /**
     * 仅用于固定时间 PROG 资产的可复现验收：把登录链路的 t / riskControlInfo.t / WUA 时间
     * 钉在同一秒；0 表示使用真实墙钟。生产环境保持 0。
     */
    @Value("${login.fixed-time-sec:0}")
    private long fixedTimeSec;

    /**
     * 设备绑定的 x-mini-wua 指纹常量（与 x-sgext 一起构成 c434 的 APPENDED）。
     * 看雪 292631 的离线四神方案把这两个指纹头作为同一次 trace 提取的设备常量；
     * 本项目 unidbg 的 native BSG 采集项偏少，默认仅产 101B。配置同源设备采集的
     * mini-wua 后，经 70102 第 8 参透传，可产出与设备指纹长度/熵一致的 x-mini-wua，
     * 且 x-sign 摘要随之同源重算。留空则保持 native 生成。
     */
    @Value("${login.mini-wua:}")
    private String configuredMiniWua;

    private String effectiveMiniWua() {
        String v = configuredMiniWua;
        if (v == null || v.trim().isEmpty()) v = System.getProperty("sg.mini-wua", "");
        return (v == null || v.trim().isEmpty()) ? null : v.trim();
    }

    @Value("${login.app-version:10.69.10}")
    private String appVersion;

    @Value("${login.timeout-ms:30000}")
    private int timeoutMs;

    /** 默认用 profile 真机身份；true 时改用搜索会话身份（实验开关）。 */
    @Value("${login.use-session-identity:false}")
    private boolean useSessionIdentity;

    /** all=带 x-mini-wua/x-sgext/wua 等；sign-only=只发 form.sign/x-sign，用于分层排查。 */
    @Value("${login.security-headers:all}")
    private String securityHeaders;

    @Value("${login.sdk-version:android_5.3.15}")
    private String sdkVersion;

    @Value("${login.device-model:Pixel 4 XL}")
    private String deviceModel;

    @Value("${login.device-brand:google}")
    private String deviceBrand;

    @Value("${login.login-device-brand:}")
    private String loginDeviceBrand;

    @Value("${login.screen-size:1080x1920}")
    private String screenSize;

    @Value("${login.site:0}")
    private int site;

    @Value("${login.hid:0}")
    private String hid;

    @Value("${login.wua-env:0}")
    private int wuaEnv;

    /** 仅允许 live：每次请求现场生成 SG 20102 WUA，禁止过期快照。 */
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

    /** 仅记录兼容配置标签；在线请求不允许用画像值覆盖 SG 当次 x-umt。 */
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

    @Autowired(required = false)
    private DeviceProfileService deviceProfile;

    /** 测试可直接注入；生产由 DeviceProfileService 统一加载。 */
    private volatile RealDeviceProfile profile;

    private RealDeviceProfile profile() {
        if (profile != null) return profile;
        return deviceProfile == null ? null : deviceProfile.get();
    }

    /** 只读本地配置，不签名、不探测网关、不发送短信。 */
    private boolean usesLocalUnidbg() {
        return "unidbg".equals(signerRouter.backendName(signBackend));
    }

    private long clockMillis() {
        return fixedTimeSec > 0 ? fixedTimeSec * 1000L : System.currentTimeMillis();
    }

    public Map<String, Object> diagnostics() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        String backend = signerRouter.backendName(signBackend);
        m.put("transport", loginTransport);
        m.put("signBackend", backend);
        m.put("wuaSource", wuaSource);
        // 是否装配了本地签名组件与网关是否接受请求是两项独立的判断。
        m.put("localSignerPresent", signerRouter.availableBackends().contains("unidbg"));
        m.put("strictServerOnly", "http".equalsIgnoreCase(loginTransport)
                && "unidbg".equals(backend)
                && "live".equalsIgnoreCase(wuaSource));
        m.put("fixedTimeSec", fixedTimeSec);
        m.put("miniWuaConfigured", effectiveMiniWua() != null);
        m.put("profileLoaded", profile() != null);
        m.put("sessionPresent", session.isLoggedIn());
        m.put("sessionPersistence", "DISABLED_MEMORY_ONLY");
        m.put("startupSessionRestore", false);
        m.put("realDeviceRootfsEnabled", Boolean.getBoolean("sg.rootfs"));
        m.put("historicalMiniWuaInjection", false);
        m.put("dynamicProfileFallback", false);
        m.put("gateway", gateway);
        m.put("chainTraceEndpoint", "/api/login/trace");
        m.put("device", deviceProfile == null ? Collections.emptyMap() : deviceProfile.status());
        m.put("smsSuccessCriteria", "2xx + SUCCESS + code=3000 + actionType=SUCCESS + smsSid；手机收件另行确认");
        return m;
    }

    /** Runs SG UMID initialization and a local signer probe; no MTOP, bridge, RPC, or SMS call. */
    public Map<String, Object> probeNativeUmid() {
        prepareSigner();
        return signerRouter.nativeUmidStatus(signBackend);
    }

    /** 纯本地 smssend 出签自检：用与 sendCode 完全相同的 data 构造链路，不发 MTOP/SMS。 */
    public Map<String, Object> probeSmssendSign(String phone) throws Exception {
        prepareSigner();
        LoginPhone target = LoginPhone.parse(phone, "86", null);
        long now = clockMillis();
        String trace = "sms_" + now;
        ClientLoginRequest.Wua w = wua(now);
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.sendData(dev, target.number, target.countryCode,
                target.phoneCode, now, trace, w);
        long t = now / 1000;
        RealDeviceProfile p = profile();
        String u = p != null && notEmpty(p.utdid) ? p.utdid : utdid;
        String id = p != null && notEmpty(p.deviceId) ? p.deviceId : deviceId;
        String token = p != null && notEmpty(p.umt) ? p.umt
                : p != null && notEmpty(p.umidToken) ? p.umidToken : umt;
        String tid = p != null && notEmpty(p.ttid) ? p.ttid : ttid;
        String extdata = p != null && notEmpty(p.extdata) ? p.extdata : "openappkey=DEFAULT_AUTH";
        String xFeatures = p != null && notEmpty(p.xFeatures) ? p.xFeatures : "27";
        SignContext ctx = new SignContext(u, id, session.mtopSid(), session.mtopUid(), tid,
                extdata, xFeatures, loginLat, loginLng).withUmt(token)
                .withMiniWua(effectiveMiniWua()).withRequestId(traceId());
        Map<String, String> sign = signerRouter.sign(API_SEND, V, appKey, t, data,
                signBackend, null, session.cookieHeader(), ctx);
        String a1 = ctx.buildInput(appKey, md5Hex(data), t, API_SEND, V);
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("api", API_SEND);
        out.put("t", t);
        out.put("data", data);
        out.put("a1", a1);
        out.put("appended", "&" + nvl(sign.get("x-mini-wua")) + "&&" + nvl(sign.get("x-sgext")));
        out.put("x-mini-wua", sign.get("x-mini-wua"));
        out.put("x-sgext", sign.get("x-sgext"));
        out.put("x-sign", sign.get("x-sign"));
        out.put("signSource", sign.get("_xsign_source"));
        out.put("fallback", sign.get("_fallback_from"));
        out.put("noNetwork", true);
        return out;
    }

    private static String nvl(String s) { return s == null ? "" : s; }

    private static String md5Hex(String s) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("MD5")
                    .digest((s == null ? "" : s).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte x : d) sb.append(String.format("%02x", x & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("MD5 不可用", e);
        }
    }

    /** 移动端 UA：模拟量产 Xiaomi 10.69.10，避免暴露模拟器/PC 形态 */
    /** unidbg 必须使用与签名引擎同一组会话设备身份；profile 保留给 rpc 真机。 */
    private boolean useSessionIdentity() {
        return useSessionIdentity && human != null
                && usesLocalUnidbg();
    }

    private String userAgent() {
        if (useSessionIdentity()) return human.appUa();
        RealDeviceProfile p = profile();
        if (p != null && notEmpty(p.appUa)) return p.appUa;
        String brand = p != null && notEmpty(p.deviceBrand) ? p.deviceBrand : deviceBrand;
        String model = p != null && notEmpty(p.deviceModel) ? p.deviceModel : deviceModel;
        String os = p != null && notEmpty(p.osVersion) ? p.osVersion : "8.1.0";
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
            if (notEmpty(p.umt)) d.umidToken = p.umt;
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
            if (notEmpty(p.locale)) d.locale = p.locale;
            if (notEmpty(p.apdId)) d.apdId = p.apdId;
            if (notEmpty(p.hid)) d.hid = p.hid;
            d.site = p.site;
            if (notEmpty(p.sdkSessionTraceID)) d.sdkSessionTraceID = p.sdkSessionTraceID;
            if (notEmpty(p.aFrom)) d.aFrom = p.aFrom;
            if (notEmpty(p.apiReferer)) d.apiReferer = p.apiReferer;
            if (notEmpty(p.supportNewWebBridge)) d.supportNewWebBridge = p.supportNewWebBridge;
            if (notEmpty(p.firstLogin)) d.firstLogin = p.firstLogin;
        }
        if (useSessionIdentity()) {
            d.utdid = human.sessionUtdid();
            d.deviceId = human.sessionDeviceId();
            d.umidToken = human.sessionUmt();
            d.ttid = human.effectiveTtid(ttid);
            d.appVersion = p != null && notEmpty(p.appVersion) ? p.appVersion : TaobaoConstants.APP_VERSION;
            d.osVersion = p != null && notEmpty(p.osVersion) ? p.osVersion : "8.1.0";
        }
        // 可选的登录 SDK 独立身份；默认与集中设备画像同源，不混入另一设备的 ID。
        if (p != null) {
            if (notEmpty(p.loginUtdid)) d.utdid = p.loginUtdid;
            if (notEmpty(p.loginDeviceId)) d.deviceId = p.loginDeviceId;
            if (notEmpty(p.loginUmid)) d.umidToken = p.loginUmid;
        }
        String nativeUmt = signerRouter.nativeUmt(signBackend);
        if (notEmpty(nativeUmt)) d.umidToken = nativeUmt;
        if (notEmpty(loginUtdid)) d.utdid = loginUtdid;
        if (notEmpty(loginDeviceId)) d.deviceId = loginDeviceId;
        if (notEmpty(loginUmid)) d.umidToken = loginUmid;
        if (notEmpty(apdId)) d.apdId = apdId;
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

    /** 与登录请求同一次调用的 SG 20102 WUA；失败时拒绝发送，不编造 token。 */
    /**
     * WUA(20102) 在部分 unidbg 初始化顺序下会先于 70102 执行；先按本次请求
     * 设备身份配置 JNI，否则 20102 以空身份初始化，x-umt 全零且 x-sign 与之不一致。
     */
    private void prepareSigner() {
        if (!usesLocalUnidbg()) return;
        // 20102 先于 70102 执行，必须在首次 WUA 前配置 Mtop 身份（不是可选的 SDK 独立身份）。
        RealDeviceProfile p = profile();
        String u = p != null && notEmpty(p.utdid) ? p.utdid : utdid;
        String id = p != null && notEmpty(p.deviceId) ? p.deviceId : deviceId;
        String token = p != null && notEmpty(p.umt) ? p.umt
                : p != null && notEmpty(p.umidToken) ? p.umidToken : umt;
        String tid = p != null && notEmpty(p.ttid) ? p.ttid : ttid;
        if (useSessionIdentity()) {
            u = human.sessionUtdid(); id = human.sessionDeviceId();
            token = human.sessionUmt(); tid = human.effectiveTtid(ttid);
        }
        SignContext ctx = new SignContext(u, id, session.mtopSid(), session.mtopUid(), tid,
                p != null && notEmpty(p.extdata) ? p.extdata : "openappkey=DEFAULT_AUTH",
                p != null && notEmpty(p.xFeatures) ? p.xFeatures : "27", loginLat, loginLng)
                .withUmt(token).withMiniWua(effectiveMiniWua());
        signerRouter.prepare(signBackend, ctx);
    }

    private final ThreadLocal<String> lastWua = new ThreadLocal<String>();

    private ClientLoginRequest.Wua wua(long nowMs) {
        prepareSigner();
        String ts = String.valueOf(nowMs);
        RealDeviceProfile p = profile();
        if (!"live".equalsIgnoreCase(wuaSource)) throw new IllegalArgumentException("未知 login.wua-source: " + wuaSource);
        String effectiveAppKey = p != null && notEmpty(p.appKey) ? p.appKey : appKey;
        String value = signerRouter.wua(ts, effectiveAppKey, wuaEnv, signBackend);
        if (!notEmpty(value)) throw new IllegalStateException("签名后端 " + signBackend
                + " 未能生成当次 WUA；拒绝用过期快照/空 WUA 发送登录请求");
        lastWua.set(value);
        return new ClientLoginRequest.Wua(value, ts);
    }

    /** RPSDK.getDeviceInfo 的 scanfaceWua；非 unidbg 后端回退为普通 WUA。 */
    private ClientLoginRequest.Wua rpWua(long now, ClientLoginRequest.Device dev) {
        String json = dev == null ? null : signerRouter.rpDeviceInfo(
                signBackend, dev.deviceModel, dev.deviceBrand,
                dev.osVersion == null || dev.osVersion.isEmpty() ? "8.1.0" : dev.osVersion);
        return notEmpty(json) ? new ClientLoginRequest.Wua(json, String.valueOf(now)) : wua(now);
    }

    /** 登录页前置探测：只有明确 SUCCESS 且没有待处理验证时才允许继续发码。 */
    public LoginResult prelogin(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        long now = clockMillis();
        String trace = "pre_" + now;
        LoginChainTrace.begin(API_PRELOGIN);
        ClientLoginRequest.Device dev = device();
        ClientLoginRequest.Wua w;
        ClientLoginRequest.Wua rp;
        try { w = wua(now); rp = rpWua(clockMillis(), dev); }
        catch (Exception e) {
            LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                    "status", "FAILED", "reason", e.getMessage() == null ? "" : e.getMessage()));
            LoginChainTrace.end("LOCAL_ERROR", 0);
            return localError(API_PRELOGIN, e);
        }
        LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                "status", "OK", "wuaLen", LoginChainTrace.length(w.value),
                "rpDeviceInfoLen", LoginChainTrace.length(rp.value)));
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.preloginData(dev, now, trace, w, rp);
        LoginResult r = call(API_PRELOGIN, data, false, false, null, null);
        r.wuaLen = w.value.length();
        return r;
    }

    /** 诊断：同一 data 改走 MtopHttpClient 的 App 传输，用于区分 data/sign 与登录 HTTP 组装。 */
    public com.taobao.search.model.ApiResponse preloginViaMtop(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        long now = clockMillis();
        String trace = "pre_" + now;
        try {
            ClientLoginRequest.Device dev = device();
            ClientLoginRequest.Wua w = wua(now);
            ClientLoginRequest.Wua rp = rpWua(clockMillis(), dev);
            signDeviceToken(dev, false, now);
            String data = ClientLoginRequest.preloginData(dev, now, trace, w, rp);
            JSONObject probe = JSON.parseObject(data);
            probe.remove("riskControlInfo");
            return mtop.callRaw(API_PRELOGIN, V, probe.toJSONString(), signBackend, false, null, null);
        } catch (Exception e) {
            return com.taobao.search.model.ApiResponse.fail(API_PRELOGIN, signBackend, e.toString());
        }
    }

    public LoginResult sendCode(String phone) {
        return sendCode(phone, "86");
    }

    public LoginResult sendCode(String phone, String phoneCode) {
        return sendCode(phone, phoneCode, null);
    }

    /** 网页登录是否启用纯服务端 H3 通道（HTTP/1.1 的 prelogininfo/smslogin 已验签被拒）。 */
    public boolean h3LoginEnabled() {
        return h3Relogin != null
                && ("h3".equalsIgnoreCase(loginTransport) || "h3".equalsIgnoreCase(imageTransport));
    }

    /**
     * 网页登录发码走已验签通过的 H3 纯服务端链路：
     * 在线 repTg/dt + 1620B SG_INNER_DATA_AVMP + key20 keyswap → 209B 原生 AVMP 长 wua。
     * 跳过会返回 SIGNATURE_REJECTED 的 HTTP/1.1 prelogininfo，并把 smsSid 注册到会话供 confirm 使用。
     */
    public LoginResult sendCodeViaH3(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        session.clearSmsChallenge();
        H3LoginReloginClient.Result hr = h3Relogin.sendCode(target.number);
        LoginResult r = new LoginResult();
        r.api = API_SEND;
        r.signBackend = "h3-pure-server";
        r.transport = "h3";
        r.success = hr.success;
        r.ret = hr.success ? "SUCCESS" : hr.ret;
        r.http = "200".equals(hr.status) ? 200 : 0;
        r.smsSid = hr.smsSid;
        r.businessMessage = hr.success ? "" : hr.error;
        r.wuaLen = 209;
        if (hr.success && notEmpty(hr.smsSid)) {
            session.setPhone(target.number);
            session.captureSmsChallenge(target.international(), hr.smsSid);
        }
        log.info("[LOGIN] H3 网页发码 phone={} success={} ret={} smsSid={}",
                target.number, r.success, r.ret, r.smsSid == null ? "-" : r.smsSid);
        return r;
    }

    public LoginResult sendCode(String phone, String phoneCode, String countryCode) {
        LoginPhone target = LoginPhone.parse(phone, phoneCode, countryCode);
        session.clearSmsChallenge();
        long now = clockMillis();
        String trace = "sms_" + now;
        LoginChainTrace.begin(API_SEND);
        ClientLoginRequest.Wua w;
        try { w = wua(now); }
        catch (Exception e) {
            LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                    "status", "FAILED", "reason", e.getMessage() == null ? "" : e.getMessage()));
            LoginChainTrace.end("LOCAL_ERROR", 0);
            return localError(API_SEND, e);
        }
        LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                "status", "OK", "wuaLen", LoginChainTrace.length(w.value)));
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.sendData(dev, target.number, target.countryCode, target.phoneCode, now, trace, w);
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
        if (h3Relogin != null && h3Relogin.hasChallenge()) {
            return confirmViaH3(target.number, smsCode, smsSid);
        }
        long now = clockMillis();
        String trace = "sms_" + now;
        LoginChainTrace.begin(API_LOGIN);
        ClientLoginRequest.Device dev = device();
        ClientLoginRequest.Wua w;
        ClientLoginRequest.Wua rp;
        try { w = wua(now); rp = rpWua(clockMillis(), dev); }
        catch (Exception e) {
            LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                    "status", "FAILED", "reason", e.getMessage() == null ? "" : e.getMessage()));
            LoginChainTrace.end("LOCAL_ERROR", 0);
            return localError(API_LOGIN, e);
        }
        LoginChainTrace.step("wua", LoginChainTrace.fieldsOf(
                "status", "OK", "wuaLen", LoginChainTrace.length(w.value),
                "rpDeviceInfoLen", LoginChainTrace.length(rp.value)));
        signDeviceToken(dev, false, now);
        String data = ClientLoginRequest.loginData(dev, target.number, target.countryCode, target.phoneCode, smsCode, smsSid,
                now, trace, w, rp);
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
        long now = clockMillis();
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
        if (!notEmpty(session.mtopUid()) || !notEmpty(session.autoLoginToken())) {
            LoginResult r = new LoginResult();
            r.api = API_AUTOLOGIN;
            r.ret = "LOCAL_ERROR::缺少本地会话或 autoLoginToken";
            return r;
        }
        long now = clockMillis();
        ClientLoginRequest.Wua w;
        try { w = wua(now); }
        catch (Exception e) { return localError(API_AUTOLOGIN, e); }
        ClientLoginRequest.Device dev = device();
        signDeviceToken(dev, true, now);
        String data = ClientLoginRequest.autoLoginData(dev, session.mtopUid(),
                session.autoLoginToken(), now, "auto_" + now, w);
        return call(API_AUTOLOGIN, data, true, false, session.phone(), null);
    }

    /** H3 纯服务端重登：提交验证码并把 H3 smslogin 下发的 Cookie 写回持久化缓存。 */
    private LoginResult confirmViaH3(String phone, String smsCode, String smsSid) {
        H3LoginReloginClient.Result hr = h3Relogin.confirm(phone, smsCode, smsSid);
        LoginResult r = new LoginResult();
        r.api = API_LOGIN;
        r.signBackend = "h3-pure-server";
        r.transport = "h3";
        r.smsSid = smsSid;
        r.success = hr.success;
        r.loggedIn = hr.success;
        r.ret = hr.success ? "SUCCESS" : hr.ret;
        r.http = "200".equals(hr.status) ? 200 : 0;
        if (!hr.success) {
            r.businessMessage = hr.error;
            return r;
        }
        List<String> cookies = new ArrayList<String>();
        for (String kv : hr.cookieHeader.split("; ")) {
            cookies.add(kv + "; Domain=.taobao.com; Path=/");
        }
        String sid = notEmpty(hr.sid) ? hr.sid : cookieValue(cookies, "cookie2");
        String uid = notEmpty(hr.uid) ? hr.uid : cookieValue(cookies, "unb");
        boolean accepted = session.acceptLogin(phone, sid, uid, null, null, null, null,
                hr.autoLoginToken, null, null, null, cookies);
        r.sessionIncomplete = !accepted;
        r.loggedIn = accepted;
        r.mtopSid = sid;
        r.mtopUid = uid;
        r.autoLoginToken = hr.autoLoginToken;
        r.cookieKeys = session.cookieKeys();
        if (notEmpty(hr.expires)) {
            try { session.setAuthExpiresAt(Long.parseLong(hr.expires)); } catch (Exception ignored) { }
        }
        return r;
    }

    private static String cookieValue(List<String> cookies, String name) {
        for (String sc : cookies) {
            String kv = sc.split(";", 2)[0].trim();
            int eq = kv.indexOf('=');
            if (eq > 0 && name.equals(kv.substring(0, eq).trim())) return kv.substring(eq + 1).trim();
        }
        return "";
    }

    /**
     * 缓存登录授权过期后的自动重登：
     *   1) 先用缓存的 autoLoginToken 走 mtop.alibaba.havana.login.autologin 静默刷新；
     *   2) 自动登录不可用时对缓存手机号重发短信验证码，等待 /api/login/confirm 提交验证码。
     *
     * 返回结果的 smsSent=true 表示已发码、需用户提供验证码后再次调用 /api/login/confirm；
     * 绝不伪造登录成功。
     */
    public LoginResult reloginIfExpired(String reason, String overridePhone) {
        if (session.isAuthExpired()) {
            log.info("[LOGIN] 缓存授权过期({})，触发重新登录", reason);
        } else {
            session.markExpired(reason);
        }
        if (notEmpty(session.autoLoginToken())) {
            LoginResult auto = autoLogin();
            if (auto.loggedIn) {
                auto.refreshed = true;
                log.info("[LOGIN] 授权过期后 autoLogin 静默恢复成功 api={} ret={}", auto.api, auto.ret);
                return auto;
            }
            log.warn("[LOGIN] 授权过期后 autoLogin 失败 ret={}，转为短信验证码重登", auto.ret);
        }
        String targetPhone = notEmpty(overridePhone) ? overridePhone : session.phone();
        if (!notEmpty(targetPhone)) {
            LoginResult r = new LoginResult();
            r.api = API_AUTOLOGIN;
            r.ret = "LOCAL_ERROR::缓存授权缺少手机号，无法自动重新登录";
            return r;
        }
        boolean h3Mode = h3LoginEnabled();
        if (h3Mode) {
            H3LoginReloginClient.Result hr = h3Relogin.sendCode(targetPhone);
            LoginResult r = new LoginResult();
            r.api = API_SEND;
            r.signBackend = "h3-pure-server";
            r.transport = "h3";
            r.success = hr.success;
            r.ret = hr.success ? "SUCCESS" : hr.ret;
            r.businessMessage = hr.success ? "" : hr.error;
            r.http = "200".equals(hr.status) ? 200 : 0;
            r.smsSid = hr.smsSid;
            r.smsSent = hr.success && notEmpty(hr.smsSid);
            if (r.smsSent) {
                session.setPhone(targetPhone);
                session.captureSmsChallenge("+86" + targetPhone, hr.smsSid);
            }
            log.info("[LOGIN] H3 授权过期后已重发短信验证码 phone={} smsSent={} smsSid={}",
                    targetPhone, r.smsSent, r.smsSid);
            return r;
        }
        LoginResult pre = prelogin(targetPhone, "+86", "CN");
        if (pre.success && "true".equalsIgnoreCase(pre.needLogout)) {
            logout();
            pre = prelogin(targetPhone, "+86", "CN");
        }
        if (!pre.success) {
            LoginResult r = new LoginResult();
            r.api = API_PRELOGIN;
            r.ret = pre.ret;
            r.businessCode = pre.businessCode;
            r.businessMessage = pre.businessMessage;
            r.smsSent = false;
            return r;
        }
        LoginResult sent = sendCode(targetPhone, "+86", "CN");
        sent.smsSent = sent.success && notEmpty(sent.smsSid);
        log.info("[LOGIN] 授权过期后已重发短信验证码 phone={} smsSent={} smsSid={}",
                targetPhone, sent.smsSent, sent.smsSid == null ? "-" : sent.smsSid);
        return sent;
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
        String chainId = LoginChainTrace.beginIfAbsent(api);
        LoginChainTrace.step("entry", LoginChainTrace.fieldsOf(
                "traceId", chainId, "api", api, "isLogin", isLogin,
                "dataBytes", data == null ? 0 : data.getBytes(java.nio.charset.StandardCharsets.UTF_8).length));
        r.api = api;
        r.transport = "http";
        r.signBackend = signerRouter.backendName(signBackend);
        r.serverOnly = "http".equalsIgnoreCase(loginTransport)
                && "unidbg".equals(r.signBackend)
                && "live".equalsIgnoreCase(wuaSource);
        if (!"http".equalsIgnoreCase(loginTransport) && nativeClient != null && nativeClient.isConfigured()
                && ("native".equalsIgnoreCase(loginTransport)
                    || ("auto".equalsIgnoreCase(loginTransport) && nativeClient.isAvailable()))) {
            LoginChainTrace.step("transport", LoginChainTrace.fieldsOf(
                    "backend", "native", "chain", "delegated-to-app-stack"));
            LoginChainTrace.end("NATIVE_PATH", 0);
            return callNative(api, data, isLogin, requireSmsSid, phone);
        }
        long t = clockMillis() / 1000;

        RealDeviceProfile prof = profile();
        String effAppKey = prof != null && notEmpty(prof.appKey) ? prof.appKey : appKey;
        String effUtdid = prof != null && notEmpty(prof.utdid) ? prof.utdid : utdid;
        String effDeviceId = prof != null && notEmpty(prof.deviceId) ? prof.deviceId : deviceId;
        String effUmt = prof != null && notEmpty(prof.umt) ? prof.umt
                : prof != null && notEmpty(prof.umidToken) ? prof.umidToken : umt;
        String nativeUmt = signerRouter.nativeUmt(signBackend);
        if (notEmpty(nativeUmt)) effUmt = nativeUmt;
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
        if (useSessionIdentity()) {
            effUtdid = human.sessionUtdid();
            effDeviceId = human.sessionDeviceId();
            effUmt = human.sessionUmt();
            effTtid = human.effectiveTtid(ttid);
            effAppVersion = TaobaoConstants.APP_VERSION;
        }
        LoginChainTrace.step("identity", LoginChainTrace.fieldsOf(
                "backend", signerRouter.backendName(signBackend),
                "appKey", effAppKey, "appVersion", effAppVersion, "ttid", effTtid,
                "utdidLen", LoginChainTrace.length(effUtdid),
                "deviceIdLen", LoginChainTrace.length(effDeviceId),
                "umtLen", LoginChainTrace.length(effUmt),
                "profileLoaded", profile() != null, "useSessionIdentity", useSessionIdentity()));

        String sessionSid = session.mtopSid();
        String sessionUid = session.mtopUid();
        // 登录身份只来自当前内存会话，画像内的历史 sid/uid 不参与未登录请求。
        String sessionCookie = session.cookieHeader();
        String formTraceId = traceId();
        SignContext ctx = new SignContext(effUtdid, effDeviceId, sessionSid, sessionUid, effTtid,
                effExtdata, effXFeatures, loginLat, loginLng).withUmt(effUmt)
                .withMiniWua(effectiveMiniWua()).withRequestId(formTraceId);
        Map<String, String> sign;
        try {
            sign = signerRouter.sign(api, V, effAppKey, t, data, signBackend,
                    null, sessionCookie, ctx);
            // 登录不允许 SignerRouter 的全局 mock 降级：否则会把占位签名发往生产网关。
            String backend = signerRouter.backendName(signBackend);
            if (!("rpc".equals(backend) || usesLocalUnidbg())
                    || sign == null || sign.containsKey("_fallback_from")
                    || !(notEmpty(sign.get("x-sign")) || notEmpty(sign.get("sign")))) {
                throw new IllegalStateException("登录签名不可用/已降级；拒绝发送未签名请求");
            }
            if (usesLocalUnidbg()) {
                String signedUmt = sign.get("x-umt");
                String signedNativeUmt = sign.get("umt");
                if (!notEmpty(signedNativeUmt) || !signedNativeUmt.equals(signedUmt)) {
                    throw new IllegalStateException("本地 SG native UMID 未就绪或 70102 的 x-umt 与 UMID 不一致；"
                            + "拒绝覆盖签名结果或向网关发送无法验证的签名。需先完成 native UMID 初始化。");
                }
            }
        } catch (Exception e) {
            LoginChainTrace.step("sign", LoginChainTrace.fieldsOf(
                    "backend", signerRouter.backendName(signBackend), "status", "FAILED",
                    "reason", e.getMessage() == null ? "" : e.getMessage()));
            LoginChainTrace.end("SIGN_ERROR", 0);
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
                if (t <= 0) throw new NumberFormatException();
            } catch (NumberFormatException e) {
                LoginChainTrace.step("sign", LoginChainTrace.fieldsOf(
                        "backend", r.signBackend, "status", "FAILED", "reason", "invalid-signed-timestamp"));
                LoginChainTrace.end("SIGN_ERROR", 0);
                r.ret = "SIGN_ERROR::签名后端返回无效时间戳；拒绝更换 t 后发送请求";
                return r;
            }
        }
        // 真机 buildParams 会在响应里回传本次实际 umt/sid/uid；优先使用，保证 form/header 与签名同源。
        String rpcUmt = sign.get("umt");
        if (notEmpty(rpcUmt)) effUmt = rpcUmt;
        String signedNativeUmt = sign.get("umt");
        if (usesLocalUnidbg() && notEmpty(signedNativeUmt)) {
            // For unidbg this is only accepted after the native UMID/signature consistency guard.
            effUmt = signedNativeUmt;
        }
        if (!notEmpty(sessionSid) && notEmpty(sign.get("sid"))) sessionSid = sign.get("sid");
        if (!notEmpty(sessionUid) && notEmpty(sign.get("uid"))) sessionUid = sign.get("uid");
        String xSign = pick(sign, "x-sign", "sign");
        r.signBackend = signerRouter.backendName(signBackend);
        r.xUmtSource = notEmpty(sign.get("_umt_source")) ? sign.get("_umt_source") : xUmtSource;
        r.xSignPreview = preview(xSign);
        r.xUmtFromSign = sign.get("x-umt") == null ? "" : sign.get("x-umt");
        log.info("[LOGIN-SIGN] len={} healthy={} umtSource={} xSign={}",
                len(xSign), sign.get("_sign_health"), sign.get("_umt_source"), xSign);
        LoginChainTrace.step("sign", LoginChainTrace.fieldsOf(
                "backend", r.signBackend, "status", "OK",
                "xSignLen", LoginChainTrace.length(xSign),
                "sgextLen", LoginChainTrace.length(sign.get("x-sgext")),
                "miniWuaLen", LoginChainTrace.length(sign.get("x-mini-wua")),
                "wuaLen", LoginChainTrace.length(sign.get("wua")),
                "gstLen", LoginChainTrace.length(sign.get("x-gst")),
                "xUmtLen", LoginChainTrace.length(sign.get("x-umt")),
                "umtLen", LoginChainTrace.length(sign.get("umt")),
                "health", String.valueOf(sign.get("_sign_health")),
                "umtSource", String.valueOf(sign.get("_umt_source"))));

        // 按真机 InnerProtocolParamBuilderImpl.buildParams 的完整 form 字段集对齐
        // （2026-11-26 /debug/buildParamsOut 实证，28 个字段；wua 只在 riskControlInfo.data 内，
        // 不作为独立 form 字段）。缺 deviceId/umt/pv/nq/x-page-* 会让网关按 x-sign
        // 校验时判定为不同请求形态 → ILEGEL_SIGN。
        boolean rpcBackend = "rpc".equals(signerRouter.backendName(signBackend));
        Map<String, String> p = new LinkedHashMap<String, String>();
        if (rpcBackend) {
            // 真机 buildParams 已经产出与签名同源的完整 form，直接原样使用。
            for (Map.Entry<String, String> e : sign.entrySet()) {
                String k = e.getKey();
                if (k.startsWith("_") || "data".equals(k) || "api".equals(k)
                        || "v".equals(k) || "appKey".equals(k) || "t".equals(k)) continue;
                p.put(k, e.getValue());
            }
        } else {
            p.put("jsv", "2.7.2");
            p.put("type", TaobaoConstants.API_TYPE_JSON);
            p.put("dataType", TaobaoConstants.API_TYPE_JSON);
            p.put("x-features", effXFeatures);
            p.put("x-app-conf-v", effAppConfV);
            p.put("x-page-url", effPageUrl);
            p.put("x-page-name", effPageName);
            p.put("x-c-traceid", formTraceId);
            p.put("x-falco-id", formTraceId);
            p.put("f-refer", "mtop");
            if (prof != null && notEmpty(prof.xsc)) p.put("x-s-c", prof.xsc);
        }
        p.put("appKey", effAppKey);
        p.put("t", String.valueOf(t));
        p.put("sign", xSign);
        p.put("api", api);
        p.put("v", V);
        p.put("ttid", rpcBackend && notEmpty(sign.get("ttid")) ? sign.get("ttid") : effTtid);
        p.put("data", data);
        p.put("utdid", rpcBackend && notEmpty(sign.get("utdid")) ? sign.get("utdid") : effUtdid);
        p.put("deviceId", rpcBackend && notEmpty(sign.get("deviceId")) ? sign.get("deviceId") : effDeviceId);
        p.put("sid", rpcBackend && notEmpty(sign.get("sid")) ? sign.get("sid") : sessionSid);
        p.put("uid", rpcBackend && notEmpty(sign.get("uid")) ? sign.get("uid") : sessionUid);
        p.put("umt", rpcBackend && notEmpty(sign.get("umt")) ? sign.get("umt")
                : effUmt == null ? "" : effUmt);
        p.put("x-app-ver", rpcBackend && notEmpty(sign.get("x-app-ver"))
                ? sign.get("x-app-ver") : effAppVersion);

        p.put("extdata", rpcBackend && notEmpty(sign.get("extdata"))
                ? sign.get("extdata") : effExtdata);
        p.put("netType", rpcBackend && notEmpty(sign.get("netType"))
                ? sign.get("netType") : effNetType);
        p.put("nq", rpcBackend && notEmpty(sign.get("nq")) ? sign.get("nq") : effNq);
        p.put("pv", rpcBackend && notEmpty(sign.get("pv")) ? sign.get("pv") : effPv);
        boolean allSec = !"sign-only".equalsIgnoreCase(securityHeaders);
        // rpc/native 后端返回的是当次签名实际覆盖的指纹，必须优先于 profile 快照；
        // 否则头部被旧 sgext/mini-wua 覆盖，x-sign 必判 ILLEGAL。
        String formMiniWua = sign.get("x-mini-wua");
        if (allSec && notEmpty(formMiniWua)) p.put("x-mini-wua", formMiniWua);
        String formSgext = sign.get("x-sgext");
        if (allSec && notEmpty(formSgext)) p.put("x-sgext", formSgext);
        String formWua = sign.get("wua");
        String formGst = sign.get("x-gst");
        if (!notEmpty(formWua)) formWua = lastWua.get();
        log.debug("sign keys={} wuaLen={} gstLen={}", sign.keySet(),
                formWua == null ? 0 : formWua.length(), formGst == null ? 0 : formGst.length());
        // GST 与 WUA 不是同一字段；缺 GST 时省略，不能用 WUA 或旧快照代替。
        if (allSec && notEmpty(formGst)) p.put("x-gst", formGst);
        if (allSec && notEmpty(formWua)) p.put("wua", formWua);

        // header：协议门槛 m-* + app 四头 + 设备指纹，同样对齐搜索请求的已验证形态
        String traceId = formTraceId;
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", rpcBackend && notEmpty(sign.get("user-agent"))
                ? sign.get("user-agent") : userAgent());
        h.put("Accept", "application/json");
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        // 网关协议门槛要求 m-pv/m-appkey/m-sign/m-t 四个头，缺一即 PROTOVER/PROTOPARAM_MISSED。
        h.put("m-pv", notEmpty(p.get("pv")) ? p.get("pv") : "8.1.0");
        h.put("m-appkey", effAppKey);
        h.put("m-sign", xSign);
        h.put("m-t", String.valueOf(t));
        h.put("x-t", String.valueOf(t));
        h.put("x-app-ver", p.get("x-app-ver"));
        h.put("x-features", effXFeatures);
        h.put("x-app-conf-v", effAppConfV);
        h.put("x-c-traceid", traceId);
        h.put("x-falco-id", traceId);
        h.put("x-page-url", effPageUrl);
        h.put("x-page-name", effPageName);
        h.put("x-ttid", p.get("ttid"));
        h.put("x-utdid", p.get("utdid"));
        h.put("x-devid", p.get("deviceId"));
        h.put("x-appkey", effAppKey);
        // x-pv header 实测会触发 ILEGAL_SIGN；form pv 照常发送。
        h.put("x-nettype", effNetType);
        h.put("x-uid", p.get("uid"));
        h.put("x-extdata", effExtdata);
        h.put("umt", p.get("umt"));
        // MTOPWrapper.post(): additionalHeaders.put("login_sdk_version",
        // AppInfo.getSdkVersion().replace("android_", ""))
        String effSdkVersion = prof != null && notEmpty(prof.sdkVersion) ? prof.sdkVersion : sdkVersion;
        h.put("login_sdk_version", effSdkVersion.replace("android_", ""));
        h.put("f-refer", "mtop");
        h.put("netType", effNetType);
        h.put("nq", effNq);
        // 真机 sign_by_mtop 返回的是 form 语义 `sign`，网络层再映射为 x-sign 头。
        if (notEmpty(xSign)) h.put("x-sign", xSign);
        for (Map.Entry<String, String> e : sign.entrySet()) {
            String k = e.getKey();
            boolean async = k.startsWith("x-gst") || k.startsWith("x-sgext") || k.startsWith("x-mini-wua");
            if (!k.startsWith("x-") || (!allSec && async)) continue;
            if ("x-gst".equals(k)) continue;
            String v = e.getValue();
            if (notEmpty(v)) h.put(k, v);
        }
        // 动态安全字段只使用当次签名结果；历史 profile 不覆盖 header，避免与 form 不一致。
        // x-umt is SG output. Never manufacture/replace it after signature calculation.
        if (notEmpty(sign.get("x-umt"))) h.put("x-umt", sign.get("x-umt"));
        // 复用登录态：Cookie/sid 必须同时进入签名上下文和实际请求。
        if (notEmpty(sessionCookie)) h.put("Cookie", sessionCookie);
        h.put("x-sid", sessionSid == null ? "" : sessionSid);

        if (log.isInfoEnabled()) {
            log.info("[LOGIN-DBG] t={} dataLen={} signSrc={} signKeys={} sgextSign={} sgextForm={} sgextHdr={}"
                            + " miniSign={} miniForm={} miniHdr={} umtSign={} umtForm={} umtHdr={}",
                    t, data == null ? -1 : data.length(), sign.get("_source"), sign.keySet(),
                    len(sign.get("x-sgext")), len(p.get("x-sgext")), len(h.get("x-sgext")),
                    len(sign.get("x-mini-wua")), len(p.get("x-mini-wua")), len(h.get("x-mini-wua")),
                    len(sign.get("x-umt")), len(p.get("umt")), len(h.get("x-umt")));
        }

        HttpURLConnection conn = null;
        try {
            String body = encode(p);
            r.requestSummary = LoginDiagnostics.requestSummary(p, h, body);
            LoginChainTrace.step("serialize", LoginChainTrace.fieldsOf(
                    "requestId", formTraceId, "formFields", p.size(), "headerFields", h.size(),
                    "summary", r.requestSummary));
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
            if (isLogin && r.success) finishLogin(r, phone);
            LoginChainTrace.step("http", LoginChainTrace.fieldsOf(
                    "status", r.http, "ret", r.ret,
                    "category", LoginDiagnostics.category(r),
                    "challengeAvailable", LoginDiagnostics.hasChallenge(r),
                    "setCookieCount", r.setCookies.size()));
        } catch (Exception e) {
            r.success = false;
            r.ret = "NETWORK_ERROR::" + e.getMessage();
            log.warn("[LOGIN] {} 请求异常: {}", api, e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
        log.info("[LOGIN] api={} backend={} http={} ret={} cookies={}",
                api, r.signBackend, r.http, r.ret, r.setCookies.size());
        LoginChainTrace.end(r.ret, r.http);
        if (r.loggedIn) fetchOptionalLoginTokens();
        return r;
    }

    /** 走真机 App 自己的 Mtop 原生栈，签名/请求形态/会话均由 App 负责。 */
    private LoginResult callNative(String api, String data, boolean isLogin, boolean requireSmsSid, String phone) {
        LoginResult r = new LoginResult();
        r.api = api;
        r.signBackend = "native";
        r.transport = "native";
        try {
            JSONObject jo = nativeClient.rawCall(api, V, data, "POST");
            String error = jo.getString("error");
            String ret = firstNonEmpty(jo.getString("ret"), jo.getString("retCode"));
            if (notEmpty(error)) ret = "APP_BRIDGE_ERROR::" + error;
            JSONObject root = new JSONObject(true);
            com.alibaba.fastjson.JSONArray rets = new com.alibaba.fastjson.JSONArray();
            rets.add(ret == null ? "" : ret);
            root.put("ret", rets);
            String dataStr = jo.getString("data");
            JSONObject d = null;
            if (notEmpty(dataStr)) {
                try { d = JSON.parseObject(dataStr); } catch (Exception ignored) { }
            }
            root.put("data", d == null ? new JSONObject(true) : d);
            // Bridge 成功返回不等于已知上游 HTTP 200；桥接未提供实际状态时记为未知。
            r.http = 0;
            parseResponse(r, root.toJSONString(), isLogin, requireSmsSid);
            r.success = r.success && notEmpty(error) == false;
            if (isLogin && r.success) finishLogin(r, phone);
        } catch (Exception e) {
            r.success = false;
            r.ret = "APP_BRIDGE_ERROR::" + e.getMessage();
        }
        log.info("[LOGIN-NATIVE] api={} ret={}", api, r.ret);
        if (r.loggedIn) fetchOptionalLoginTokens();
        return r;
    }

    // 完成登录追踪之后单独请求附属令牌，避免它的结果或解析错误覆盖本次登录结果。
    private void fetchOptionalLoginTokens() {
        try {
            requestLoginTokens();
        } catch (RuntimeException e) {
            log.warn("[LOGIN] 附属令牌获取失败，保留已注册的会话 ({})", e.getClass().getSimpleName());
        }
    }

    private void finishLogin(LoginResult r, String phone) {
        List<String> cookies = new ArrayList<String>(r.sessionCookies);
        cookies.addAll(r.setCookies);
        r.loggedIn = session.acceptLogin(phone, r.mtopSid, r.mtopUid, r.subSid,
                r.displayNick, r.mobile, r.site, r.autoLoginToken, r.ssoToken,
                r.deviceTokenKey, r.deviceTokenSalt, cookies);
        if (!r.loggedIn) {
            r.success = false;
            r.sessionIncomplete = true;
            return;
        }
        session.setAuthExpiresAt(r.authExpiresAt);
        r.cookieKeys = session.cookieKeys();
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
        r.loggedIn = false;
        r.sessionIncomplete = false;
        r.smsSid = null;
        r.ret = null;
        r.businessCode = null;
        r.businessMessage = null;
        r.actionType = null;
        r.loginData = null;
        r.mtopSid = null;
        r.mtopUid = null;
        r.loginPostUrl = null;
        r.h5Url = null;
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
            r.h5Url = value.getString("h5Url");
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
                if (sessionData.get("expires") != null) {
                    try { r.authExpiresAt = sessionData.getLongValue("expires"); }
                    catch (Exception ignored) { r.authExpiresAt = 0; }
                }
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
        boolean requiresExplicitSuccess = login || requireSmsSid || API_PRELOGIN.equals(r.api);
        r.success = r.ret != null && ("SUCCESS".equals(r.ret) || r.ret.startsWith("SUCCESS::"))
                && "3000".equals(r.businessCode)
                && !LoginDiagnostics.requiresVerification(r)
                && (!requiresExplicitSuccess || "SUCCESS".equals(r.actionType))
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
    private static int len(String s) { return s == null ? -1 : s.length(); }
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
        public String requestId = UUID.randomUUID().toString();
        public String transport = "none";
        /** 强制 HTTP + unidbg + live WUA；不表示远端已接受或设备态已完整复现。 */
        public boolean serverOnly;
        public Map<String, Object> requestSummary = new LinkedHashMap<String, Object>();
        public boolean success;
        public boolean loggedIn;
        public boolean sessionIncomplete;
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
        public long authExpiresAt;
        public boolean refreshed;
        public boolean smsSent;
        public String ssoToken;
        public String deviceTokenKey;
        public String deviceTokenSalt;
        public String loginPostUrl;
        public String h5Url;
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

package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.taobao.search.controller.LoginController;
import com.taobao.search.login.RealDeviceProfile;
import com.taobao.search.sign.SignContext;
import com.taobao.search.sign.SignerRouter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

/** 用本地假网关串起 prelogin → 发码 → 登录 → token.get → autologin → logout。 */
class LoginServiceFlowTest {

    private HttpServer server;
    private LoginService service;
    private LoginSession session;
    private final List<Request> requests = new ArrayList<Request>();
    private boolean failLogout;
    private boolean requireValidation;
    private volatile String preloginResponse;
    private volatile String smsLoginResponse;
    private volatile String tokenResponse;
    private int qrCode = 14030;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();

        service = new LoginService();
        session = new LoginSession();
        set(service, "session", session);
        set(service, "signerRouter", new FakeSigner());
        set(service, "gateway", "http://127.0.0.1:" + server.getAddress().getPort() + "/gw/");
        set(service, "signBackend", "rpc");
        set(service, "appKey", "21646297");
        set(service, "ttid", "231200@taobao_android_10.69.10");
        set(service, "utdid", "utdid");
        set(service, "deviceId", "device-id");
        set(service, "appVersion", "10.69.10");
        set(service, "sdkVersion", "android_5.3.15");
        set(service, "deviceModel", "22081212C");
        set(service, "deviceBrand", "Xiaomi");
        set(service, "screenSize", "1080x2400");
        set(service, "timeoutMs", 5000);
        set(service, "wuaSource", "live");
        set(service, "xUmtSource", "native");
        set(service, "site", 0);
        set(service, "deviceTokenSignEnabled", true);
        set(service, "pageUrl", "taobao://login");
        set(service, "pageName", "com.ali.user.mobile.login.ui.MobileLoginActivity");
        set(service, "loginLat", "");
        set(service, "loginLng", "");
        set(service, "hid", "0");
    }

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void httpLoginUsesOnlyLocalTestGatewayAndConsumesChallengeOnce() throws Exception {
        NativeSearchClient bridge = mock(NativeSearchClient.class);
        set(service, "nativeClient", bridge);
        set(service, "loginTransport", "http");
        set(service, "signBackend", "unidbg");
        set(service, "umt", "fixture-only");
        LoginController controller = new LoginController();
        set(controller, "loginService", service);
        set(controller, "session", session);
        Map<String, Object> body = new HashMap<>();
        body.put("phone", "13800000000");
        preloginResponse = okData("{\"code\":3000,\"actionType\":\"H5\",\"returnValue\":{\"h5Url\":\"https://example.invalid/check\"}}");
        Map<?, ?> blocked = (Map<?, ?>) controller.sendCode(body).get("data");
        assertEquals(false, blocked.get("success"));
        assertEquals("VERIFICATION_REQUIRED", ((Map<?, ?>) blocked.get("diagnostics")).get("category"));
        assertEquals(1, requests.size());
        assertTrue(requests.get(0).path.contains("prelogininfo"));

        preloginResponse = null;
        Map<?, ?> sent = (Map<?, ?>) controller.sendCode(body).get("data");
        assertEquals(true, sent.get("success"));
        assertEquals("http", ((Map<?, ?>) sent.get("diagnostics")).get("transport"));
        body.put("smsSid", sent.get("smsSid"));
        body.put("code", "1234");
        Map<?, ?> login = (Map<?, ?>) controller.confirm(body).get("data");
        assertEquals(true, login.get("loggedIn"));
        assertEquals(false, login.get("sessionVerified"));
        assertEquals(false, controller.confirm(body).get("ok"));
        assertEquals(5, requests.size());
        verifyNoInteractions(bridge);
    }

    @Test
    void incompleteLoginPreservesOldIdentityAndSkipsTokenRequest() {
        session.registerMtopSession("old-sid", "old-uid");
        session.captureSmsChallenge("+8613800000000", "challenge");
        smsLoginResponse = okData("{\"code\":3000,\"actionType\":\"SUCCESS\",\"returnValue\":{\"sid\":\"partial\"}}");
        LoginService.LoginResult r = service.confirm("13800000000", "1234", "challenge");
        assertFalse(r.success);
        assertFalse(r.loggedIn);
        assertEquals("SESSION_INCOMPLETE", com.taobao.search.login.LoginDiagnostics.category(r));
        assertEquals("old-sid", session.mtopSid());
        assertEquals(1, requests.size());
    }

    @Test
    void malformedOptionalResponseCannotLeakPreviousTokenOrFailNewLogin() {
        session.registerMtopSession("old-sid", "old-uid");
        session.setAccessTokens("old-access", "old-refresh");
        session.captureSmsChallenge("+8613800000000", "challenge");
        tokenResponse = okData("{\"code\":3000,\"result\":\"invalid-json\"}");
        LoginService.LoginResult r = service.confirm("13800000000", "1234", "challenge");
        assertTrue(r.success);
        assertTrue(r.loggedIn);
        assertEquals("uid-new", session.mtopUid());
        assertEquals(false, session.status().get("hasAccessToken"));
        assertEquals(2, requests.size());
    }

    @Test
    void fullFlowCarriesSessionIntoTokenAndAutologinAndKeepsItOnLogoutFailure() throws Exception {
        LoginService.LoginResult pre = service.prelogin("13800000000", "86", "CN");
        assertTrue(pre.success, pre.ret);
        JSONObject preData = JSON.parseObject(form(lastFor("prelogininfo").body).get("data"));
        JSONObject preLogin = nested(preData, "loginInfo");
        assertEquals("true", preLogin.getJSONObject("ext").getString("expandRecommendPage"));

        LoginService.LoginResult sent = service.sendCode("13800000000", "86", "CN");
        assertTrue(sent.success, sent.ret);
        assertFalse(sent.smsSid.isEmpty());

        LoginService.LoginResult login = service.confirm("13800000000", "86", "CN", "1234", sent.smsSid);
        assertTrue(login.success, login.ret);
        assertTrue(login.loggedIn);
        assertEquals("sid-new", session.mtopSid());
        assertEquals("uid-new", session.mtopUid());
        assertTrue(Boolean.TRUE.equals(session.status().get("hasAccessToken")));

        Request token = lastFor("token.get");
        Map<String, String> tokenForm = form(token.body);
        assertEquals("sid-new", tokenForm.get("sid"));
        assertEquals("uid-new", tokenForm.get("uid"));
        assertTrue(token.cookie.contains("cookie2=c2"));

        LoginService.LoginResult auto = service.autoLogin();
        assertTrue(auto.success, auto.ret);
        Request autoReq = lastFor("autologin");
        JSONObject autoData = JSON.parseObject(form(autoReq.body).get("data"));
        JSONObject tokenInfo = nested(autoData, "tokenInfo");
        assertEquals("auto-token", tokenInfo.getString("token"));
        assertEquals("dev-sign", tokenInfo.getString("deviceTokenSign"));
        Map<String, String> autoForm = form(autoReq.body);
        assertEquals("sid-new", autoForm.get("sid"));
        assertEquals("uid-new", autoForm.get("uid"));
        assertTrue(autoReq.cookie.contains("cookie2=c2"));
        assertEquals("sid-new", ((FakeSigner) get(service, "signerRouter")).lastContext.getSid());
        assertEquals("uid-new", ((FakeSigner) get(service, "signerRouter")).lastContext.getUid());
        assertTrue(((FakeSigner) get(service, "signerRouter")).lastCookie.contains("cookie2=c2"));

        LoginService.LogoutResult bye = service.logout();
        assertTrue(bye.success);
        assertTrue(bye.localCleared);
        assertFalse(session.isLoggedIn());
        Request logout = lastFor("logout/1.0");
        JSONObject logoutData = JSON.parseObject(form(logout.body).get("data"));
        assertTrue(nested(logoutData, "request").getString("sid").equals("sid-new"));
        assertTrue(logout.cookie.contains("cookie2=c2"));
    }

    @Test
    void logoutFailureKeepsLocalSession() throws Exception {
        LoginService.LoginResult sent = service.sendCode("13800000000", "86", "CN");
        service.confirm("13800000000", "86", "CN", "1234", sent.smsSid);
        assertTrue(session.isLoggedIn());
        failLogout = true;
        LoginService.LogoutResult bye = service.logout();
        assertFalse(bye.success);
        assertFalse(bye.localCleared);
        assertTrue(session.isLoggedIn());
    }

    @Test
    void profileFieldsReachPayloadSigningContextFormAndHeaders() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.appKey = "test-app-key";
        profile.utdid = "profile-utdid";
        profile.deviceId = "profile-device-id";
        profile.ttid = "profile-ttid";
        profile.appVersion = "10.69.0";
        profile.sdkVersion = "android_test-sdk";
        profile.umt = "profile-umt";
        profile.deviceBrand = "test-brand";
        profile.deviceModel = "test-model";
        profile.sid = "stale-profile-sid";
        profile.uid = "stale-profile-uid";
        profile.osVersion = "12";
        profile.locale = "en_GB";
        set(service, "profile", profile);

        LoginService.LoginResult sent = service.sendCode("7700900123", "44", "GB");
        assertTrue(sent.success, sent.ret);
        Request req = lastFor("smssend");
        Map<String, String> fields = form(req.body);
        JSONObject payload = JSON.parseObject(fields.get("data"));
        JSONObject login = nested(payload, "loginInfo");
        JSONObject risk = nested(payload, "riskControlInfo");
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        assertEquals(profile.appKey, fields.get("appKey"));
        assertEquals(profile.appKey, signer.lastAppKey);
        assertEquals(profile.appKey, login.getString("appName"));
        assertEquals(profile.utdid, signer.lastContext.getUtdid());
        assertEquals(profile.utdid, fields.get("utdid"));
        assertEquals(profile.utdid, login.getString("utdid"));
        assertEquals(profile.deviceId, signer.lastContext.getDeviceId());
        assertEquals(profile.deviceId, fields.get("deviceId"));
        assertEquals("", signer.lastContext.getSid());
        assertEquals("", signer.lastContext.getUid());
        assertEquals("", fields.get("sid"));
        assertEquals("", fields.get("uid"));
        assertFalse(signer.lastContext.getRequestId().isEmpty());
        assertEquals(profile.deviceId, login.getString("deviceId"));
        assertEquals(profile.ttid, signer.lastContext.getTtid());
        assertEquals(profile.ttid, fields.get("ttid"));
        assertEquals(profile.ttid, login.getString("ttid"));
        assertEquals("en_GB", login.getString("locale"));
        assertEquals("44", login.getString("phoneCode"));
        assertEquals("GB", login.getString("countryCode"));
        assertEquals(profile.umt, risk.getString("umidToken"));
        assertEquals(profile.umt, fields.get("umt"));
        assertEquals(profile.umt, req.umt);
        assertEquals("test-sdk", req.sdkVersion);
        assertTrue(req.userAgent.contains("Android;12;test-brand;test-model"));
    }

    @Test
    void profileWithOnlyUmidTokenAlsoSuppliesTransportUmt() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.umidToken = "profile-token";
        set(service, "umt", "configuration-token");
        set(service, "profile", profile);
        LoginService.LoginResult sent = service.sendCode("13800000000", "86", "CN");
        assertTrue(sent.success, sent.ret);
        Request req = lastFor("smssend");
        Map<String, String> fields = form(req.body);
        assertEquals(profile.umidToken, fields.get("umt"));
        assertEquals(profile.umidToken, req.umt);
        assertEquals(profile.umidToken,
                nested(JSON.parseObject(fields.get("data")), "riskControlInfo").getString("umidToken"));
    }

    @Test
    void staleProfileGstCannotOverrideCurrentSignature() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.xgst = "old-gst";
        set(service, "profile", profile);
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        signer.gst = "current-gst";
        assertTrue(service.sendCode("13800000000", "86", "CN").success);
        Request req = lastFor("smssend");
        assertEquals("current-gst", form(req.body).get("x-gst"));
        assertNull(req.gst); // 当前传输策略只将 GST 放 form。
    }

    @Test
    void profileSecuritySnapshotsAreNotUsedWhenSignerHasNone() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.xgst = "old-gst";
        profile.sgext = "old-sgext";
        profile.miniWua = "old-mini";
        profile.wua = "old-wua";
        set(service, "profile", profile);
        assertTrue(service.sendCode("13800000000", "86", "CN").success);
        Request req = lastFor("smssend");
        assertFalse(form(req.body).containsKey("x-gst"));
        assertFalse(form(req.body).containsKey("x-sgext"));
        assertFalse(form(req.body).containsKey("x-mini-wua"));
        assertEquals("wua", form(req.body).get("wua"));
        assertNull(req.gst);
    }

    @Test
    void wuaIsPreparedWithMtopProfileBeforeFirstCallWithoutSessionIdentitySwitch() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.utdid = "mtop-profile-utdid";
        profile.deviceId = "mtop-profile-device";
        profile.umt = "mtop-profile-umt";
        profile.loginUtdid = "sdk-utdid";
        profile.loginDeviceId = "sdk-device";
        set(service, "profile", profile);
        set(service, "signBackend", "unidbg");
        set(service, "loginTransport", "http");
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");
        assertTrue(result.success, result.ret);
        assertTrue(result.serverOnly);
        assertTrue(signer.preparedBeforeWua);
        assertEquals(profile.utdid, signer.preparedContext.getUtdid());
        assertEquals(profile.deviceId, signer.preparedContext.getDeviceId());
        assertEquals(profile.utdid, signer.lastContext.getUtdid());
        JSONObject login = nested(JSON.parseObject(form(lastFor("smssend").body).get("data")), "loginInfo");
        assertEquals(profile.loginUtdid, login.getString("utdid"));
        assertEquals(profile.loginDeviceId, login.getString("deviceId"));
        Request sms = lastFor("smssend");
        assertEquals(profile.umt, form(sms.body).get("umt"));
        assertEquals(profile.umt, sms.umt);
    }

    @Test
    void unidbgDoesNotSendWhenNativeUmtDoesNotMatchSigningContext() throws Exception {
        RealDeviceProfile profile = new RealDeviceProfile();
        profile.utdid = "device-utdid";
        profile.deviceId = "device-id";
        profile.umt = "configured-umt";
        set(service, "profile", profile);
        set(service, "signBackend", "unidbg");
        set(service, "loginTransport", "http");
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        signer.signedUmt = "native-different-umt";

        LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");

        assertFalse(result.success);
        assertTrue(result.ret.startsWith("SIGN_ERROR::"));
        assertTrue(requests.isEmpty(), "must fail before HTTP, not merely report a bad response");
    }

    @Test
    void sms419IsFailureAndDiagnosticDoesNotClaimSignatureOrDelivery() throws Exception {
        requireValidation = true;
        set(service, "signBackend", "unidbg");
        set(service, "loginTransport", "http");
        set(service, "umt", "configured-umt");
        LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");
        assertFalse(result.success);
        assertEquals(419, result.http);
        assertEquals(1, requests.size()); // 不自动重试、不隐式切换原生栈
        Map<String, Object> diag = com.taobao.search.login.LoginDiagnostics.result(result);
        assertEquals("GATEWAY_REJECTED_OR_CHALLENGE", diag.get("category"));
        assertEquals("UNKNOWN", diag.get("signatureAccepted"));
        assertEquals(false, diag.get("smsAccepted"));
        assertEquals(false, diag.get("deliveryConfirmed"));
        assertFalse(session.isLoggedIn());
        assertThrows(IllegalArgumentException.class, () -> session.resolveSmsSid("+8613800000000", null));
    }

    @Test
    void invalidSignedTimestampIsRejectedBeforeNetworkRequest() throws Exception {
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        for (String invalid : Arrays.asList("invalid", "0", "-1", "999999999999999999999")) {
            signer.signedTime = invalid;
            LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");
            assertFalse(result.success);
            assertTrue(result.ret.startsWith("SIGN_ERROR::"), result.ret);
            assertEquals(0, result.http);
        }
        assertTrue(requests.isEmpty());
    }

    @Test
    void signedTimestampIsUsedWithoutRewriting() throws Exception {
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        signer.signedTime = "1800000001";
        assertTrue(service.sendCode("13800000000", "86", "CN").success);
        Request req = lastFor("smssend");
        assertEquals(signer.signedTime, form(req.body).get("t"));
        assertEquals(signer.signedTime, req.timestamp);
    }

    @Test
    void missingLiveWuaStopsBeforeGateway() throws Exception {
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        signer.wuaValue = "";
        LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");
        assertFalse(result.success);
        assertTrue(result.ret.startsWith("SIGN_ERROR::"), result.ret);
        assertTrue(requests.isEmpty());
        assertFalse(session.isLoggedIn());
    }

    @Test
    void mockFallbackStopsBeforeGateway() throws Exception {
        FakeSigner signer = (FakeSigner) get(service, "signerRouter");
        signer.fallback = true;
        LoginService.LoginResult result = service.sendCode("13800000000", "86", "CN");
        assertFalse(result.success);
        assertTrue(result.ret.startsWith("SIGN_ERROR::"), result.ret);
        assertTrue(requests.isEmpty());
    }

    @Test
    void gatewayValidationDoesNotCreateSessionOrRequestLoginTokens() throws Exception {
        LoginService.LoginResult sent = service.sendCode("13800000000", "86", "CN");
        assertTrue(sent.success);
        requireValidation = true;
        LoginService.LoginResult result = service.confirm("13800000000", "86", "CN", "1234", sent.smsSid);
        assertFalse(result.success);
        assertFalse(result.loggedIn);
        assertTrue(result.ret.contains("USER_VALIDATE"));
        assertFalse(session.isLoggedIn());
        assertEquals(2, requests.size());
        assertFalse(requests.stream().anyMatch(req -> req.path.contains("token.get")));
    }

    @Test
    void passwordLoginSendsEncryptedPasswordAndScanfaceRisk() throws Exception {
        LoginService.LoginResult r = service.passwordLogin("alice@example.com", "p@ss中文");
        assertTrue(r.success, r.ret);
        assertTrue(r.loggedIn);
        Request req = lastFor("passwordlogin");
        assertTrue(req.path.endsWith("/1.0/"), req.path);
        JSONObject data = JSON.parseObject(form(req.body).get("data"));
        JSONObject login = nested(data, "loginInfo");
        assertEquals("alice@example.com", login.getString("loginId"));
        assertEquals("mtop:com.taobao.mtop.mloginService.login/1.0",
                login.getJSONObject("ext").getString("aFrom"));
        assertTrue(login.getBooleanValue("pwdEncrypted"));
        byte[] cipher = Base64.getDecoder().decode(login.getString("password"));
        assertEquals(128, cipher.length);
        assertNotEquals("p@ss中文", login.getString("password"));
        assertTrue(nested(data, "riskControlInfo").getJSONObject("extRiskData")
                .getString("scanfaceWua").length() > 0);
        assertEquals("sid-new", session.mtopSid());
        assertTrue(requests.stream().anyMatch(x -> x.path.contains("token.get")));
    }

    @Test
    void qrPollingFollowsAppCodesAndOnlyRegistersOn3000() throws Exception {
        LoginService.LoginResult start = service.startQrLogin();
        assertTrue(start.success, start.ret);
        assertEquals("qr-token", start.qrToken);
        assertEquals(2000, start.qrPollMs);

        qrCode = 14030;
        LoginService.LoginResult waiting = service.pollQrLogin();
        assertEquals("WAITING", waiting.qrState);
        assertFalse(session.isLoggedIn());

        qrCode = 14031;
        LoginService.LoginResult scanned = service.pollQrLogin();
        assertEquals("SCANNED", scanned.qrState);
        assertFalse(session.isLoggedIn());

        qrCode = 3000;
        LoginService.LoginResult success = service.pollQrLogin();
        assertEquals("SUCCESS", success.qrState);
        assertTrue(success.loggedIn);
        assertTrue(session.isLoggedIn());

        JSONObject pollData = JSON.parseObject(form(lastFor("qrcodelogin").body).get("data"));
        JSONObject tokenInfo = nested(pollData, "tokenInfo");
        assertEquals("qr-token", tokenInfo.getString("token"));
        assertEquals("newQRCode", tokenInfo.getString("tokenType"));
        assertEquals("wua", nested(pollData, "riskControlInfo").getString("wua"));
    }

    @Test
    void qrH5BranchReturnsUrlWithoutSession() throws Exception {
        assertTrue(service.startQrLogin().success);
        qrCode = 3001;
        LoginService.LoginResult r = service.pollQrLogin();
        assertEquals("H5", r.qrState);
        assertEquals("https://login.example/h5", r.h5Url);
        assertFalse(r.loggedIn);
        assertFalse(session.isLoggedIn());
        assertFalse(session.qrActive());
        int before = requests.size();
        assertFalse(service.pollQrLogin().success);
        assertEquals(before, requests.size());
    }

    @Test
    void expiredQrStopsBeforeGateway() throws Exception {
        assertTrue(service.startQrLogin().success);
        set(session, "qrStartedAt", System.currentTimeMillis() - 16 * 60 * 1000L);
        int before = requests.size();
        LoginService.LoginResult r = service.pollQrLogin();
        assertEquals("EXPIRED", r.qrState);
        assertTrue(r.ret.startsWith("LOCAL_ERROR::"));
        assertEquals(before, requests.size());
    }

    @Test
    void faceStartThenConfirmUsesMloginTokenContract() throws Exception {
        LoginService.LoginResult start = service.startFaceLogin();
        assertTrue(start.success, start.ret);
        assertEquals("face-token", start.faceToken);
        assertEquals("rp-token", start.rpToken);
        assertEquals("face-scene", start.scene);
        assertTrue(nested(JSON.parseObject(form(lastFor("prescanfacelogin").body).get("data")),
                "riskControlInfo").getJSONObject("extRiskData").getString("scanfaceWua").length() > 0);

        LoginService.LoginResult confirm = service.confirmFaceLogin(start.faceToken, start.scene);
        assertTrue(confirm.success, confirm.ret);
        assertTrue(confirm.loggedIn);
        JSONObject info = nested(JSON.parseObject(form(lastFor("mloginTokenLogin").body).get("data")),
                "tokenInfo");
        assertEquals("face-token", info.getString("token"));
        assertEquals("mloginToken", info.getString("tokenType"));
        assertEquals("face-scene", info.getString("scene"));
    }

    @Test
    void h5CallbackTokenIsContinuedThroughUnifySso() throws Exception {
        String url = "com.ali.user.sdk.webview.result?action=quit&actionType=testAccountSso"
                + "&token=h5-token&scene=h5-scene";
        LoginService.LoginResult r = service.continueH5(url, null, null, null);
        assertTrue(r.success, r.ret);
        assertTrue(r.loggedIn);
        assertEquals("SUCCESS", r.actionType);
        JSONObject h5Data = JSON.parseObject(form(lastFor("unifyssotokenlogin").body).get("data"));
        JSONObject info = nested(h5Data, "tokenInfo");
        assertEquals("h5-token", info.getString("token"));
        assertFalse(info.containsKey("tokenType"));
        assertEquals("wua", nested(h5Data, "riskControlInfo").getString("wua"));
    }

    @Test
    void h5WithoutTokenReportsActionWithoutNetwork() throws Exception {
        int before = requests.size();
        LoginService.LoginResult r = service.continueH5("x?actionType=passIVToken", null, null, null);
        assertFalse(r.success);
        assertEquals("passIVToken", r.actionType);
        assertTrue(r.ret.startsWith("LOCAL_ERROR::"));
        assertEquals(before, requests.size());
    }

    private void handle(HttpExchange exchange) {
        try {
            String path = exchange.getRequestURI().getPath();
            String body = read(exchange.getRequestBody());
            String cookie = exchange.getRequestHeaders().getFirst("Cookie");
            Request request = new Request(path, body, cookie == null ? "" : cookie);
            request.umt = exchange.getRequestHeaders().getFirst("umt");
            request.gst = exchange.getRequestHeaders().getFirst("x-gst");
            request.timestamp = exchange.getRequestHeaders().getFirst("m-t");
            request.sdkVersion = exchange.getRequestHeaders().getFirst("login_sdk_version");
            request.userAgent = exchange.getRequestHeaders().getFirst("User-Agent");
            requests.add(request);

            String json;
            if (path.contains("prelogininfo")) {
                json = preloginResponse != null ? preloginResponse : okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"needLogout\":\"false\",\"loginValidators\":{}}}");
            } else if (requireValidation && path.contains("smssend")) {
                json = "{\"ret\":[\"FAIL_SYS_USER_VALIDATE::validation required\"],\"data\":{}}";
            } else if (path.contains("smssend")) {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"extMap\":{\"smsSid\":\"challenge\"}}}");
            } else if (requireValidation && path.contains("smslogin")) {
                json = "{\"ret\":[\"FAIL_SYS_USER_VALIDATE::validation required\"],\"data\":{}}";
            } else if (smsLoginResponse != null && path.contains("smslogin")) {
                json = smsLoginResponse;
            } else if (path.contains("passwordlogin") || path.contains("mloginTokenLogin")
                    || path.contains("unifyssotokenlogin") || path.contains("smslogin") || path.contains("autologin")) {
                json = loginResponse();
            } else if (path.contains("genQrCode")) {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\",\"returnValue\":{"
                        + "\"token\":\"qr-token\",\"qrCodeUrl\":\"https://qr.example/short\","
                        + "\"qrCodeImgUrl\":\"https://qr.example/img.png\",\"pollMilliseconds\":1500}}");
            } else if (path.contains("qrcodelogin")) {
                if (qrCode == 3001) {
                    json = okData("{\"code\":\"3000\",\"actionType\":\"H5\",\"returnValue\":{"
                            + "\"h5Url\":\"https://login.example/h5\"}}");
                } else if (qrCode == 3000) {
                    json = loginResponse();
                } else {
                    json = okData("{\"code\":\"" + qrCode + "\",\"actionType\":\"\"}");
                }
            } else if (path.contains("prescanfacelogin")) {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\",\"returnValue\":{"
                        + "\"token\":\"face-token\",\"scene\":\"face-scene\","
                        + "\"extMap\":{\"scanFaceLoginRPToken\":\"rp-token\"}}}");
            } else if (path.contains("token.get")) {
                json = tokenResponse != null ? tokenResponse : okData("{\"code\":\"3000\",\"result\":{\"accessToken\":\"a\",\"refreshToken\":\"r\"}}");
            } else if (path.contains("logout")) {
                json = failLogout
                        ? "{\"ret\":[\"FAIL_BIZ_TEST::logout\"],\"data\":{\"code\":\"500\",\"actionType\":\"TOAST\"}}"
                        : okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\"}");
            } else {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\"}");
            }
            byte[] raw = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().put("Set-Cookie", Collections.singletonList("x5sec=ok; Path=/"));
            exchange.sendResponseHeaders(requireValidation && path.contains("smssend") ? 419 : 200, raw.length);
            try (OutputStream out = exchange.getResponseBody()) { out.write(raw); }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String loginResponse() {
        JSONObject nested = new JSONObject(true);
        nested.put("sid", "sid-new");
        nested.put("userId", "uid-new");
        nested.put("autoLoginToken", "auto-token");
        nested.put("cookies", Collections.singletonList("cookie2=c2; Path=/"));
        JSONObject deviceToken = new JSONObject(true);
        deviceToken.put("key", "dev-key");
        deviceToken.put("salt", "dev-salt");
        JSONObject returnValue = new JSONObject(true);
        returnValue.put("data", nested.toJSONString());
        returnValue.put("deviceToken", deviceToken);
        JSONObject payload = new JSONObject(true);
        payload.put("code", "3000");
        payload.put("actionType", "SUCCESS");
        payload.put("returnValue", returnValue);
        return okData(payload.toJSONString());
    }

    private static String okData(String data) {
        return "{\"ret\":[\"SUCCESS::ok\"],\"data\":" + data + "}";
    }

    private static JSONObject data(String raw) {
        return JSON.parseObject(raw).getJSONObject("data");
    }

    private static JSONObject nested(JSONObject data, String key) {
        return JSON.parseObject(data.getString(key));
    }

    private Request lastFor(String suffix) {
        for (int i = requests.size() - 1; i >= 0; i--)
            if (requests.get(i).path.contains(suffix)) return requests.get(i);
        fail("missing request " + suffix);
        return null;
    }

    private static Map<String, String> form(String body) throws Exception {
        Map<String, String> values = new LinkedHashMap<String, String>();
        for (String part : body.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0) values.put(part.substring(0, eq),
                    URLDecoder.decode(part.substring(eq + 1), "UTF-8"));
        }
        return values;
    }

    private static String read(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[2048];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void set(Object target, String field, Object value) throws Exception {
        java.lang.reflect.Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    private static Object get(Object target, String field) throws Exception {
        java.lang.reflect.Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        return f.get(target);
    }

    private static class FakeSigner extends SignerRouter {
        SignContext lastContext;
        String lastCookie;
        String lastAppKey;
        String signedTime;
        String gst;
        String wuaValue = "wua";
        String signedUmt;
        boolean fallback;
        SignContext preparedContext;
        boolean preparedBeforeWua;

        @Override
        public void prepare(String backend, SignContext ctx) { preparedContext = ctx; }

        @Override
        public String wua(String timestamp, String appKey, int env, String requestedBackend) {
            preparedBeforeWua = preparedContext != null;
            return wuaValue;
        }

        @Override
        public Map<String, String> sign(String api, String version, String appKey, long t,
                                         String data, String requestedBackend, String token,
                                         String cookie, SignContext ctx) {
            lastContext = ctx;
            lastCookie = cookie;
            lastAppKey = appKey;
            Map<String, String> map = new LinkedHashMap<String, String>();
            map.put("x-sign", "sign-" + api);
            map.put("t", signedTime == null ? String.valueOf(t) : signedTime);
            if (gst != null) map.put("x-gst", gst);
            map.put("x-umt", signedUmt == null ? ctx.getUmt() : signedUmt);
            map.put("umt", ctx.getUmt());
            if (fallback) map.put("_fallback_from", "rpc");
            return map;
        }

        @Override
        public String deviceTokenSign(String key, Map<String, String> params, String requestedBackend) {
            return "dev-sign";
        }
    }

    private static class Request {
        final String path;
        final String body;
        final String cookie;
        String umt;
        String gst;
        String timestamp;
        String sdkVersion;
        String userAgent;
        Request(String path, String body, String cookie) {
            this.path = path; this.body = body; this.cookie = cookie;
        }
    }
}

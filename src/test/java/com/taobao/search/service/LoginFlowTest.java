package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.login.ClientLoginRequest;
import com.taobao.search.login.LoginDiagnostics;
import com.taobao.search.login.LoginPhone;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class LoginFlowTest {
    @Test
    void overseasPhoneRequiresExplicitRegionAndSeparateNumber() {
        LoginPhone p = LoginPhone.parse("7700900123", "+44", "gb");
        assertEquals("+447700900123", p.international());
        assertEquals("GB", p.countryCode);
        assertThrows(IllegalArgumentException.class, () -> LoginPhone.parse("7700900123", "44"));
        assertThrows(IllegalArgumentException.class, () -> LoginPhone.parse("7700900123", "86", "GB"));
        assertThrows(IllegalArgumentException.class, () -> LoginPhone.parse("+447700900123", "44", "GB"));
        assertEquals("CN", LoginPhone.parse(("138" + "00000000"), null).countryCode);
    }

    @Test
    void sendAndConfirmCarryRegionWithoutLosingChallenge() {
        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        JSONObject send = info(ClientLoginRequest.sendData(d, "7700900123", "GB", "44", 1L, "trace", null));
        JSONObject login = info(ClientLoginRequest.loginData(d, "7700900123", "GB", "44", "1234", "challenge", 1L, "trace", null, null));
        for (JSONObject p : Arrays.asList(send, login)) {
            assertEquals("GB", p.getString("countryCode"));
            assertEquals("44", p.getString("phoneCode"));
            assertEquals("7700900123", p.getString("loginId"));
        }
        assertEquals("challenge", login.getString("smsSid"));
        assertEquals("1234", login.getString("smsCode"));
    }

    @Test
    void gatewaySuccessDoesNotOverrideBusinessFailureOrInventSmsSid() {
        LoginService.LoginResult r = new LoginService.LoginResult();
        LoginService.parseResponse(r, "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":14100,\"message\":\"failed\"}}", false);
        assertFalse(r.success);
        assertEquals("14100", r.businessCode);
        LoginService.parseResponse(r, "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":3000,\"traceId\":\"not-a-challenge\"}}", false);
        assertFalse(r.success);
        assertNull(r.smsSid);
        LoginService.parseResponse(r, "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":3000,"
                + "\"actionType\":\"SUCCESS\",\"returnValue\":{\"smsSid\":\"challenge\"}}}", false);
        assertTrue(r.success);
        assertEquals("challenge", r.smsSid);
        LoginService.parseResponse(r, "{\"ret\":[\"FAIL_SYS_USER_VALIDATE::verify\"],\"data\":{\"code\":3000,\"smsSid\":\"challenge\"}}", false);
        assertFalse(r.success);
    }

    @Test
    void mainlandSendReadsObservedExtMapChallenge() {
        LoginService.LoginResult result = new LoginService.LoginResult();
        LoginService.parseResponse(result, "{\"api\":\"mtop.alibaba.havana.login.smssend\","
                + "\"ret\":[\"SUCCESS::验证码已发送成功，如有延时，请耐心等待\"],"
                + "\"data\":{\"actionType\":\"SUCCESS\",\"code\":\"3000\",\"returnValue\":{"
                + "\"extMap\":{\"sendType\":\"sms\",\"codeLength\":\"4\",\"smsSid\":\"test-challenge\"},"
                + "\"site\":\"0\",\"transparent\":\"false\"}}}", false);
        assertTrue(result.success);
        assertEquals("3000", result.businessCode);
        LoginPhone phone = LoginPhone.parse(("138" + "00000000"), null);
        assertEquals("86", phone.phoneCode);
        LoginSession session = new LoginSession();
        session.captureSmsChallenge(phone.international(), result.smsSid);
        assertEquals("test-challenge", session.resolveSmsSid(phone.international(), null));
        assertFalse(session.isLoggedIn());
    }

    @Test
    void challengeCannotBeReusedForAnotherNumberOrAnotherSend() {
        LoginSession session = new LoginSession();
        session.captureSmsChallenge("+447700900123", "first");
        assertEquals("first", session.resolveSmsSid("+447700900123", null));
        assertThrows(IllegalArgumentException.class, () -> session.resolveSmsSid("+<手机号>", "first"));
        session.captureSmsChallenge("+447700900123", "second");
        assertThrows(IllegalArgumentException.class, () -> session.resolveSmsSid("+447700900123", "first"));
        session.clearSmsChallenge();
        assertThrows(IllegalArgumentException.class, () -> session.resolveSmsSid("+447700900123", "second"));
    }

    @Test
    void identityCookieAloneDoesNotProveLoginAndDeletionIsHonored() {
        LoginSession session = new LoginSession();
        session.absorb(Arrays.asList("unb=123; Path=/"));
        assertFalse(session.isLoggedIn());
        session.absorb(Arrays.asList("cookie2=token; Path=/"));
        assertTrue(session.isLoggedIn());
        assertEquals(false, session.status().get("sessionVerified"));
        session.absorb(Arrays.asList("cookie2=deleted; Max-Age=0; Path=/"));
        assertFalse(session.isLoggedIn());
        assertFalse(session.cookieKeys().contains("cookie2"));
    }

    @Test
    void loginResponseParsesAppNestedIdentityForMtopSessionRegistration() {
        LoginService.LoginResult result = new LoginService.LoginResult();
        LoginService.parseResponse(result,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"data\":\"{\\\"sid\\\":\\\"sid-value\\\","
                        + "\\\"userId\\\":\\\"uid-value\\\"}\",\"sid\":\"fallback-sid\"}}}", true);

        assertTrue(result.success);
        assertEquals("sid-value", result.mtopSid);
        assertEquals("uid-value", result.mtopUid);
        LoginSession session = new LoginSession();
        session.registerMtopSession(result.mtopSid, result.mtopUid);
        assertTrue(session.isLoggedIn());
        assertEquals("sid-value", session.mtopSid());
        assertEquals("uid-value", session.mtopUid());
        assertEquals(false, session.status().get("sessionVerified"));
        session.clear();
        assertFalse(session.isLoggedIn());
    }

    @Test
    void loginResponseRequiresSuccessActionWhenActionTypeIsPresent() {
        LoginService.LoginResult result = new LoginService.LoginResult();
        LoginService.parseResponse(result,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\","
                        + "\"actionType\":\"TOAST\",\"returnValue\":{\"data\":"
                        + "\"{\\\"sid\\\":\\\"sid-value\\\",\\\"userId\\\":\\\"uid-value\\\"}\"}}}", true);
        assertFalse(result.success);
    }

    @Test
    void preloginAndSmsResponsesCannotTreatVerificationAsSuccess() {
        LoginService.LoginResult prelogin = new LoginService.LoginResult();
        prelogin.api = "mtop.com.taobao.mloginService.prelogininfo";
        LoginService.parseResponse(prelogin,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\","
                        + "\"actionType\":\"SUCCESS\",\"returnValue\":{"
                        + "\"loginValidators\":{\"verify\":\"true\"}}}}", false, false);
        assertFalse(prelogin.success);
        assertTrue(LoginDiagnostics.requiresVerification(prelogin));

        LoginService.LoginResult sent = new LoginService.LoginResult();
        sent.api = "mtop.alibaba.havana.login.smssend";
        LoginService.parseResponse(sent,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\","
                        + "\"actionType\":\"SUCCESS\",\"smsSid\":\"challenge\","
                        + "\"returnValue\":{\"loginValidators\":{\"verify\":\"slider\"}}}}", false, true);
        assertFalse(sent.success);
        assertEquals("VERIFICATION_REQUIRED", LoginDiagnostics.category(sent));
    }

    @Test
    void successfulLoginReplacesOldCredentialsOnlyWithCompleteLocalSession() {
        LoginSession session = new LoginSession();
        session.registerMtopSession("old-sid", "old-uid");
        assertFalse(session.acceptLogin(("+86" + "138" + "00000000"), "new-sid", null,
                null, null, null, null, null, null, null, null,
                java.util.Collections.<String>emptyList()));
        assertEquals("old-sid", session.mtopSid());
        assertTrue(session.acceptLogin(("+86" + "138" + "00000000"), "new-sid", "new-uid",
                null, "nick", null, null, null, null, null, null,
                java.util.Collections.<String>emptyList()));
        assertEquals("new-sid", session.mtopSid());
        assertEquals("new-uid", session.mtopUid());
    }

    @Test
    void rejectedLoginResponseDoesNotMutateExistingInMemorySession() {
        LoginSession session = new LoginSession();
        session.registerMtopSession("old-sid", "old-uid");
        assertFalse(session.acceptLogin(("+86" + "138" + "00000000"), "new-sid", null,
                null, null, null, null, null, null, null, null,
                java.util.Collections.<String>emptyList()));
        assertEquals("old-sid", session.mtopSid());
        assertEquals("old-uid", session.mtopUid());
    }

    @Test
    void requestCarriesOuterTraceOptionalDeviceStateAndApiSpecificAFrom() {
        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        d.supportBiometricType = "fingerprint";
        d.biometricState = "available";
        d.maskMobile = "138****0000";
        JSONObject root = JSON.parseObject(ClientLoginRequest.loginData(
                d, ("138" + "00000000"), "CN", "86", "1234", "challenge", 1L, "trace",
                new ClientLoginRequest.Wua("wua", "1"), new ClientLoginRequest.Wua("rp", "2")));
        assertEquals("trace", JSON.parseObject(root.getString("ext")).getString("sdkTraceId"));
        JSONObject login = JSON.parseObject(root.getString("loginInfo"));
        assertEquals("mtop:mtop.taobao.mloginService.smsLogin/1.0",
                login.getJSONObject("ext").getString("aFrom"));
        assertEquals("fingerprint", login.getString("supportBiometricType"));
        assertEquals("available", login.getString("biometricState"));
        assertEquals("138****0000", login.getString("maskMobile"));
        assertTrue(root.getString("riskControlInfo").contains("scanfaceWua"));
    }

    @Test
    void loginResponseCollectsExternalCookiesAndDeviceToken() {
        LoginService.LoginResult result = new LoginService.LoginResult();
        LoginService.parseResponse(result,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"data\":\"{\\\"sid\\\":\\\"sid\\\",\\\"userId\\\":\\\"uid\\\","
                        + "\\\"externalCookies\\\":[\\\"unb=1; Path=/\\\"],"
                        + "\\\"cookies\\\":[\\\"cookie2=c2; Path=/\\\"]}\","
                        + "\"deviceToken\":{\"key\":\"dev-key\",\"salt\":\"dev-salt\"}}}}", true);
        assertTrue(result.success);
        assertEquals("dev-key", result.deviceTokenKey);
        assertEquals("dev-salt", result.deviceTokenSalt);
        assertEquals(2, result.sessionCookies.size());
    }

    @Test
    void preloginAndLogoutCarryAppShapedRequests() {
        ClientLoginRequest.Device d = new ClientLoginRequest.Device();
        JSONObject pre = JSON.parseObject(ClientLoginRequest.preloginData(
                d, 1L, "trace", null, null));
        JSONObject preLogin = JSON.parseObject(pre.getString("loginInfo"));
        assertEquals("true", preLogin.getJSONObject("ext").getString("expandRecommendPage"));
        assertEquals(true, preLogin.getBoolean("firstLogin"));
        assertEquals("mtop:mtop.com.taobao.mloginService.prelogininfo/1.0",
                preLogin.getJSONObject("ext").getString("aFrom"));

        JSONObject out = JSON.parseObject(ClientLoginRequest.logoutData(
                d, "sid", "uid", "sub", "auto"));
        JSONObject request = JSON.parseObject(out.getString("request"));
        assertEquals("sid", request.getString("sid"));
        assertEquals("uid", request.getString("userId"));
        assertEquals("sub", request.getJSONObject("attributes").getString("subSid"));
        assertEquals("uid", out.getString("userId"));

        JSONObject auto = JSON.parseObject(ClientLoginRequest.autoLoginData(
                d, "42", "auto-token", 1L, "trace", null));
        assertEquals(42L, auto.getLongValue("userId"));
        assertEquals("auto-token",
                JSON.parseObject(auto.getString("tokenInfo")).getString("token"));
    }

    @Test
    void missingActionTypeDoesNotEmitSession() {
        LoginService.LoginResult result = new LoginService.LoginResult();
        LoginService.parseResponse(result,
                "{\"ret\":[\"SUCCESS::ok\"],\"data\":{\"code\":\"3000\","
                        + "\"returnValue\":{\"data\":\"{\\\"sid\\\":\\\"sid\\\",\\\"userId\\\":\\\"uid\\\"}\"}}}", true);
        assertFalse(result.success);
        assertEquals("sid", result.mtopSid);
    }

    @Test
    void restartAlwaysStartsCleanAndLegacySessionFileIsNeverReadOrChanged() throws Exception {
        java.nio.file.Path file = java.nio.file.Files.createTempFile("login-session-legacy", ".json");
        byte[] legacy = "{\"mtopSid\":\"old-sid\",\"mtopUid\":\"old-uid\",\"cookies\":{\"cookie2\":\"old\"}}"
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        try {
            java.nio.file.Files.write(file, legacy);
            LoginSession current = new LoginSession();
            assertFalse(current.isLoggedIn());
            assertTrue(current.cookieKeys().isEmpty());
            assertEquals("", current.mtopSid());
            current.registerMtopSession("new-sid", "new-uid");
            current.absorb(java.util.Collections.singletonList("cookie2=new-cookie; Path=/"));

            LoginSession restarted = new LoginSession();
            assertFalse(restarted.isLoggedIn());
            assertTrue(restarted.cookieKeys().isEmpty());
            assertEquals("", restarted.mtopSid());
            assertArrayEquals(legacy, java.nio.file.Files.readAllBytes(file));
        } finally {
            java.nio.file.Files.deleteIfExists(file);
        }
    }

    private JSONObject info(String data) {
        return JSON.parseObject(JSON.parseObject(data).getString("loginInfo"));
    }
}

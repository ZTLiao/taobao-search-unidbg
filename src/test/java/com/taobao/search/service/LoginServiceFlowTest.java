package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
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

/** 用本地假网关串起 prelogin → 发码 → 登录 → token.get → autologin → logout。 */
class LoginServiceFlowTest {

    private HttpServer server;
    private LoginService service;
    private LoginSession session;
    private final List<Request> requests = new ArrayList<Request>();
    private boolean failLogout;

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

    private void handle(HttpExchange exchange) {
        try {
            String path = exchange.getRequestURI().getPath();
            String body = read(exchange.getRequestBody());
            String cookie = exchange.getRequestHeaders().getFirst("Cookie");
            requests.add(new Request(path, body, cookie == null ? "" : cookie));

            String json;
            if (path.contains("prelogininfo")) {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"needLogout\":\"false\",\"loginValidators\":{}}}");
            } else if (path.contains("smssend")) {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\","
                        + "\"returnValue\":{\"extMap\":{\"smsSid\":\"challenge\"}}}");
            } else if (path.contains("smslogin") || path.contains("autologin")) {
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
                json = okData(payload.toJSONString());
            } else if (path.contains("token.get")) {
                json = okData("{\"code\":\"3000\",\"result\":{\"accessToken\":\"a\",\"refreshToken\":\"r\"}}");
            } else if (path.contains("logout")) {
                json = failLogout
                        ? "{\"ret\":[\"FAIL_BIZ_TEST::logout\"],\"data\":{\"code\":\"500\",\"actionType\":\"TOAST\"}}"
                        : okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\"}");
            } else {
                json = okData("{\"code\":\"3000\",\"actionType\":\"SUCCESS\"}");
            }
            byte[] raw = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().put("Set-Cookie", Collections.singletonList("x5sec=ok; Path=/"));
            exchange.sendResponseHeaders(200, raw.length);
            try (OutputStream out = exchange.getResponseBody()) { out.write(raw); }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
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

        @Override
        public String wua(String timestamp, String appKey, int env, String requestedBackend) { return "wua"; }

        @Override
        public Map<String, String> sign(String api, String version, String appKey, long t,
                                         String data, String requestedBackend, String token,
                                         String cookie, SignContext ctx) {
            lastContext = ctx;
            lastCookie = cookie;
            Map<String, String> map = new LinkedHashMap<String, String>();
            map.put("x-sign", "sign-" + api);
            map.put("t", String.valueOf(t));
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
        Request(String path, String body, String cookie) {
            this.path = path; this.body = body; this.cookie = cookie;
        }
    }
}

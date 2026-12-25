package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import org.springframework.stereotype.Component;

import java.util.*;

/**
 * 短信登录态会话：保存网关 Cookie，以及 App registerSessionInfo 注册的 sid/uid，
 * 供后续 MTOP 请求携带登录身份。Cookie 本地存在或 sid/uid 注册均不等于远端验证成功。
 *
 * Spring 单例：一个进程一个临时登录会话。Cookie/token 仅驻留内存，
 * 不从磁盘恢复，也不写入文件；进程重启后必须从未登录状态开始。
 */
@Component
public class LoginSession {

    private final Object lock = new Object();
    private final Map<String, String> jar = new LinkedHashMap<String, String>();
    private volatile String phone;
    /** MTOP 登录成功后由 registerSessionInfo 注册的会话字段。 */
    private volatile String mtopSid;
    private volatile String mtopUid;
    private volatile String subSid;
    private volatile String displayNick;
    private volatile String mobile;
    private volatile String site;
    private volatile String autoLoginToken;
    private volatile String ssoToken;
    private volatile String deviceTokenKey;
    private volatile String deviceTokenSalt;
    private volatile String accessToken;
    private volatile String refreshToken;
    private volatile long loggedInAt;
    private volatile String smsSid;
    private String smsPhone;
    private long smsSentAt;

    /** 二维码挑战只保存在服务端，浏览器轮询时不需要回传 token。 */
    private volatile String qrToken;
    private volatile String qrCodeUrl;
    private volatile String qrCodeImgUrl;
    private volatile String qrState;
    private volatile String qrH5Url;
    private volatile int qrPollMs;
    private volatile long qrStartedAt;
    private static final long QR_TTL_MS = 15 * 60 * 1000L;

    /** Cookie 名称提示；是否存在本地登录凭据由 isLoggedIn 单独判定。 */
    private static final String[] AUTH_KEYS = {"cookie2", "unb", "_nk_", "sgcookie", "sid", "uid"};

    public void absorb(List<String> setCookies) {
        if (setCookies == null) return;
        synchronized (lock) {
            for (String sc : setCookies) {
                if (sc == null) continue;
                String first = sc.split(";", 2)[0].trim();
                int eq = first.indexOf('=');
                if (eq <= 0) continue;
                String k = first.substring(0, eq).trim();
                String v = first.substring(eq + 1).trim();
                if (k.isEmpty()) continue;
                if (v.isEmpty() || "delete".equalsIgnoreCase(v)
                        || sc.toLowerCase(Locale.ROOT).matches(".*;\\s*max-age\\s*=\\s*0(?:;.*)?")) {
                    jar.remove(k);
                    continue;
                }
                jar.put(k, v);
            }
            loggedInAt = System.currentTimeMillis();
        }
    }

    /** Only the most recent successful send may be used by confirm. */
    public void captureSmsChallenge(String phone, String sid) {
        synchronized (lock) {
            smsPhone = phone;
            smsSid = sid;
            smsSentAt = System.currentTimeMillis();
        }
    }

    public void clearSmsChallenge() {
        synchronized (lock) { smsPhone = null; smsSid = null; smsSentAt = 0; }
    }

    public String resolveSmsSid(String phone, String suppliedSid) {
        synchronized (lock) {
            if (!Objects.equals(phone, smsPhone) || smsSid == null || smsSid.isEmpty()
                    || System.currentTimeMillis() - smsSentAt > 15 * 60 * 1000L)
                throw new IllegalArgumentException("请先为该区号和手机号成功获取验证码");
            if (suppliedSid != null && !suppliedSid.isEmpty() && !smsSid.equals(suppliedSid))
                throw new IllegalArgumentException("smsSid 与该号码最近一次发码不匹配");
            return smsSid;
        }
    }

    /** 保存新二维码挑战；覆盖上一个未完成挑战。 */
    public void startQr(String token, String codeUrl, String imgUrl, int pollMs) {
        synchronized (lock) {
            qrToken = token == null ? "" : token;
            qrCodeUrl = codeUrl == null ? "" : codeUrl;
            qrCodeImgUrl = imgUrl == null ? "" : imgUrl;
            qrState = "WAITING";
            qrH5Url = "";
            qrPollMs = pollMs <= 0 ? 2000 : pollMs;
            qrStartedAt = System.currentTimeMillis();
        }
    }

    public void markQr(String state, String h5Url) {
        synchronized (lock) {
            qrState = state == null ? "FAILURE" : state;
            qrH5Url = h5Url == null ? "" : h5Url;
            if (!"WAITING".equals(qrState) && !"SCANNED".equals(qrState)) qrToken = null;
        }
    }

    public void clearQr() {
        synchronized (lock) { clearQrLocked(); }
    }

    private void clearQrLocked() {
        qrToken = null; qrCodeUrl = null; qrCodeImgUrl = null;
        qrState = null; qrH5Url = null; qrPollMs = 0; qrStartedAt = 0;
    }

    public boolean qrActive() {
        synchronized (lock) {
            return qrToken != null && !qrToken.isEmpty()
                    && System.currentTimeMillis() - qrStartedAt <= QR_TTL_MS;
        }
    }

    public String qrToken() { return qrToken == null ? "" : qrToken; }
    public String qrCodeUrl() { return qrCodeUrl == null ? "" : qrCodeUrl; }
    public String qrCodeImgUrl() { return qrCodeImgUrl == null ? "" : qrCodeImgUrl; }
    public String qrState() { return qrState == null ? "" : qrState; }
    public String qrH5Url() { return qrH5Url == null ? "" : qrH5Url; }
    public int qrPollMs() { return qrPollMs <= 0 ? 2000 : qrPollMs; }

    public void setPhone(String phone) { this.phone = phone; }
    public String phone() { return phone; }
    public String mtopSid() { return mtopSid == null ? "" : mtopSid; }
    public String mtopUid() { return mtopUid == null ? "" : mtopUid; }
    public String subSid() { return subSid == null ? "" : subSid; }
    public String displayNick() { return displayNick == null ? "" : displayNick; }
    public String mobile() { return mobile == null ? "" : mobile; }
    public String site() { return site == null ? "" : site; }
    public String autoLoginToken() { return autoLoginToken == null ? "" : autoLoginToken; }
    public String ssoToken() { return ssoToken == null ? "" : ssoToken; }
    public String deviceTokenKey() { return deviceTokenKey == null ? "" : deviceTokenKey; }
    public String deviceTokenSalt() { return deviceTokenSalt == null ? "" : deviceTokenSalt; }

    public void setAccessTokens(String access, String refresh) {
        synchronized (lock) {
            accessToken = access == null ? "" : access;
            refreshToken = refresh == null ? "" : refresh;
        }
    }

    /** 对应 App LoginDataHelper.registerSessionInfo(sid, ..., uid, ...)。 */
    public void registerMtopSession(String sid, String uid) {
        synchronized (lock) {
            mtopSid = sid == null ? "" : sid.trim();
            mtopUid = uid == null ? "" : uid.trim();
            loggedInAt = System.currentTimeMillis();
        }
    }

    /** Atomically replace credentials only when this response supplies a complete identity. */
    public boolean acceptLogin(String phone, String sid, String uid, String subSid,
                               String displayNick, String mobile, String site,
                               String autoLoginToken, String ssoToken,
                               String deviceTokenKey, String deviceTokenSalt,
                               List<String> cookies) {
        // Stage locally so incomplete responses cannot replace the active in-memory session.
        Map<String, String> nextJar = new LinkedHashMap<String, String>();
        if (cookies != null) {
            for (String sc : cookies) {
                if (sc == null) continue;
                String first = sc.split(";", 2)[0].trim();
                int eq = first.indexOf('=');
                if (eq <= 0) continue;
                String key = first.substring(0, eq).trim();
                String value = first.substring(eq + 1).trim();
                if (key.isEmpty()) continue;
                if (value.isEmpty() || "delete".equalsIgnoreCase(value)
                        || sc.toLowerCase(Locale.ROOT).matches(".*;\\s*max-age\\s*=\\s*0(?:;.*)?")) {
                    nextJar.remove(key);
                } else {
                    nextJar.put(key, value);
                }
            }
        }
        boolean cookieSession = nextJar.containsKey("cookie2") && !nextJar.get("cookie2").isEmpty()
                && nextJar.containsKey("unb") && !nextJar.get("unb").isEmpty();
        boolean mtopSession = sid != null && !sid.trim().isEmpty()
                && uid != null && !uid.trim().isEmpty();
        if (!cookieSession && !mtopSession) return false;
        synchronized (lock) {
            jar.clear();
            jar.putAll(nextJar);
            mtopSid = sid == null ? "" : sid.trim();
            mtopUid = uid == null ? "" : uid.trim();
            this.subSid = subSid;
            this.displayNick = displayNick;
            this.mobile = mobile;
            this.site = site;
            this.autoLoginToken = autoLoginToken;
            this.ssoToken = ssoToken;
            this.deviceTokenKey = deviceTokenKey;
            this.deviceTokenSalt = deviceTokenSalt;
            // 新身份不能继承上次登录的附属凭据，即使本次 token.get 失败。
            accessToken = null;
            refreshToken = null;
            this.phone = phone;
            loggedInAt = System.currentTimeMillis();
            clearSmsChallenge();
            clearQrLocked();
            return true;
        }
    }

    public boolean hasCookie() {
        synchronized (lock) {
            for (String k : AUTH_KEYS) if (jar.containsKey(k) && !jar.get(k).isEmpty()) return true;
            return !jar.isEmpty();
        }
    }

    /** Local credential presence only; does not prove remote session validity. */
    public boolean isLoggedIn() {
        synchronized (lock) {
            boolean cookieSession = jar.containsKey("cookie2") && !jar.get("cookie2").isEmpty()
                    && jar.containsKey("unb") && !jar.get("unb").isEmpty();
            boolean mtopSession = mtopSid != null && !mtopSid.isEmpty()
                    && mtopUid != null && !mtopUid.isEmpty();
            return cookieSession || mtopSession;
        }
    }

    public String cookieHeader() {
        synchronized (lock) {
            if (jar.isEmpty()) return null;
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, String> e : jar.entrySet()) {
                if (sb.length() > 0) sb.append("; ");
                sb.append(e.getKey()).append('=').append(e.getValue());
            }
            return sb.toString();
        }
    }

    public List<String> cookieKeys() {
        synchronized (lock) { return new ArrayList<String>(jar.keySet()); }
    }

    public long ageSeconds() { return loggedInAt == 0 ? -1 : (System.currentTimeMillis() - loggedInAt) / 1000; }

    /** 直接注入用户自持的完整 Cookie（BYO 登录态） */
    public void injectCookie(String ck) {
        if (ck == null || ck.trim().isEmpty()) return;
        synchronized (lock) {
            for (String part : ck.split(";")) {
                String p = part.trim();
                int eq = p.indexOf('=');
                if (eq > 0) jar.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim());
            }
            loggedInAt = System.currentTimeMillis();
        }
    }

    public void clear() {
        synchronized (lock) {
            jar.clear(); phone = null; mtopSid = null; mtopUid = null;
            subSid = null; displayNick = null; mobile = null; site = null;
            autoLoginToken = null; ssoToken = null; deviceTokenKey = null;
            deviceTokenSalt = null; accessToken = null; refreshToken = null;
            clearSmsChallenge(); clearQrLocked(); loggedInAt = 0;
        }
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        synchronized (lock) {
            m.put("loggedIn", isLoggedIn());
            m.put("sessionVerified", false);
            m.put("hasCookie", hasCookie());
            m.put("phone", maskPhone(phone));
            m.put("displayNick", displayNick == null ? "" : displayNick);
            m.put("hasDeviceToken", deviceTokenKey != null && !deviceTokenKey.isEmpty());
            m.put("hasAccessToken", accessToken != null && !accessToken.isEmpty());
            m.put("cookieKeys", new ArrayList<String>(jar.keySet()));
            m.put("mtopSessionRegistered", mtopSid != null && !mtopSid.isEmpty()
                    && mtopUid != null && !mtopUid.isEmpty());
            m.put("ageSeconds", ageSeconds());
        }
        return m;
    }

    private static String maskPhone(String p) {
        if (p == null || p.length() < 7) return p;
        return p.substring(0, 3) + "****" + p.substring(p.length() - 4);
    }
}

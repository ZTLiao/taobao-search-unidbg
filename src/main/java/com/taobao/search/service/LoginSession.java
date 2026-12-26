package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.*;

/**
 * 短信登录态会话：保存网关 Cookie，以及 App registerSessionInfo 注册的 sid/uid，
 * 供后续 MTOP 请求携带登录身份。Cookie 本地存在或 sid/uid 注册均不等于远端验证成功。
 *
 * 登录成功后把完整授权（Cookie + sid/uid + autoLoginToken + 过期时间）持久化到
 * {@code login.cookie-file} / {@code login.auth-file}；启动时自动恢复缓存，
 * 网关报告授权过期或显式失效时清空缓存并触发重新登录。
 */
@Component
public class LoginSession {

    private static final Logger log = LoggerFactory.getLogger(LoginSession.class);

    /** 登录授权 Cookie 缓存文件；独立于 target/，mvn clean 与服务重启均不丢失。 */
    @Value("${login.cookie-file:config/login-auth/cookies.txt}")
    private String cookieFile;

    /** 登录授权元数据缓存（autoLoginToken / sid / uid / expiresAt 等）；空值由 cookieFile 派生。 */
    @Value("${login.auth-file:config/login-auth/auth.json}")
    private String authFile;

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
    /** 授权元数据缓存（来自 smslogin 的 returnValue.data.expires / autoLoginToken_expire_in）。 */
    private volatile long authExpiresAt;
    private volatile long cacheWrittenAt;
    private volatile boolean authExpired;
    private volatile String expireReason;

    /** Cookie 名称提示；是否存在本地登录凭据由 isLoggedIn 单独判定。 */
    private static final String[] AUTH_KEYS = {"cookie2", "unb", "_nk_", "sgcookie", "sid", "uid"};

    /** 风控挑战下发的短时效 Cookie 不得写入长期登录态，否则后续请求会持续携带惩罚态。 */
    private static final Set<String> TRANSIENT_PUNISH_COOKIES =
            new HashSet<String>(Arrays.asList("x5secdata", "x5step", "bx-uuid", "bxuuid"));

    private String authFilePath() {
        if (authFile != null && !authFile.trim().isEmpty()) return authFile.trim();
        String cf = cookieFile == null ? "" : cookieFile.trim();
        if (cf.isEmpty()) return "";
        return cf.endsWith(".txt") ? cf.substring(0, cf.length() - 4) + "-auth.json" : cf + ".auth.json";
    }

    @javax.annotation.PostConstruct
    public void restoreCachedCookie() {
        String af = authFilePath();
        JSONObject meta = null;
        if (!af.isEmpty()) {
            try {
                Path ap = Paths.get(af);
                if (Files.isRegularFile(ap)) {
                    meta = JSON.parseObject(new String(Files.readAllBytes(ap), StandardCharsets.UTF_8));
                }
            } catch (Exception e) {
                log.warn("读取登录授权元数据失败 {}: {}", af, e.toString());
            }
        }
        String ck = null;
        if (meta != null && meta.getString("cookieHeader") != null && !meta.getString("cookieHeader").isEmpty()) {
            ck = meta.getString("cookieHeader");
        } else if (cookieFile != null && !cookieFile.trim().isEmpty()) {
            try {
                Path p = Paths.get(cookieFile.trim());
                if (Files.isRegularFile(p)) {
                    ck = new String(Files.readAllBytes(p), StandardCharsets.UTF_8).trim();
                }
            } catch (Exception e) {
                log.warn("读取缓存登录 Cookie 失败 {}: {}", cookieFile, e.toString());
            }
        }
        boolean legacyMigration = false;
        boolean persistenceEnabled = cookieFile != null && !cookieFile.trim().isEmpty();
        if (persistenceEnabled && (ck == null || ck.isEmpty())) {
            // 兼容历史 target/smslogin-cookies.txt：仅在启用持久缓存时首次启动自动迁入。
            // 若显式关闭持久化（如冷启动测试 login.cookie-file=），绝不读取历史文件。
            try {
                Path legacy = Paths.get("target/smslogin-cookies.txt");
                if (Files.isRegularFile(legacy)) {
                    ck = new String(Files.readAllBytes(legacy), StandardCharsets.UTF_8).trim();
                    legacyMigration = ck != null && !ck.isEmpty();
                }
            } catch (Exception e) {
                log.warn("读取历史登录 Cookie 失败: {}", e.toString());
            }
        }
        if (ck == null || ck.isEmpty()) return;
        Map<String, String> parsed = parseCookieHeader(ck);
        String sid = parsed.get("cookie2");
        String uid = parsed.get("unb");
        if ((sid == null || sid.isEmpty()) || (uid == null || uid.isEmpty())) {
            log.warn("缓存登录 Cookie 不完整（缺少 cookie2/unb），不恢复登录态: {}", cookieFile);
            return;
        }
        synchronized (lock) {
            jar.clear();
            for (Map.Entry<String, String> e : parsed.entrySet()) {
                if (isTransientPunish(e.getKey())) continue;
                jar.put(e.getKey(), e.getValue());
            }
            mtopSid = meta != null && meta.getString("mtopSid") != null ? meta.getString("mtopSid") : sid.trim();
            mtopUid = meta != null && meta.getString("mtopUid") != null ? meta.getString("mtopUid") : uid.trim();
            if (meta != null) {
                phone = meta.getString("phone");
                autoLoginToken = meta.getString("autoLoginToken");
                ssoToken = meta.getString("ssoToken");
                displayNick = meta.getString("displayNick");
                mobile = meta.getString("mobile");
                site = meta.getString("site");
                deviceTokenKey = meta.getString("deviceTokenKey");
                deviceTokenSalt = meta.getString("deviceTokenSalt");
                authExpiresAt = meta.getLongValue("authExpiresAt");
                cacheWrittenAt = meta.getLongValue("savedAt");
            }
            loggedInAt = System.currentTimeMillis();
            authExpired = authExpiresAt > 0 && authExpiresAt * 1000L < System.currentTimeMillis();
            expireReason = authExpired ? "缓存授权已超过 expires 时间，需重新登录" : null;
            if (legacyMigration) persistCacheLocked();
        }
        log.info("已从本地缓存恢复登录态 phone={} cookieKeys={} sidLen={} uid={} expiresAt={} expired={} migrated={}",
                phone == null ? "-" : phone, jar.size(), sid.length(), uid, authExpiresAt, authExpired, legacyMigration);
    }

    /** 原子写入 Cookie + 授权元数据缓存；仅完整登录态才落盘。 */
    private void persistCacheLocked() {
        if (!hasCompleteLogin()) return;
        String cf = cookieFile == null ? "" : cookieFile.trim();
        String af = authFilePath();
        if (cf.isEmpty() && af.isEmpty()) return;
        try {
            String ck = cookieHeader();
            if (cf.isEmpty()) cf = af.replaceAll("\\.auth\\.json$", "-cookies.txt");
            Path cp = Paths.get(cf);
            if (cp.getParent() != null) Files.createDirectories(cp.getParent());
            writeAtomic(cp, ck.getBytes(StandardCharsets.UTF_8));

            if (!af.isEmpty()) {
                JSONObject m = new JSONObject(true);
                m.put("phone", phone);
                m.put("cookieHeader", ck);
                m.put("cookieKeys", new ArrayList<String>(jar.keySet()));
                m.put("mtopSid", mtopSid);
                m.put("mtopUid", mtopUid);
                m.put("autoLoginToken", autoLoginToken);
                m.put("ssoToken", ssoToken);
                m.put("displayNick", displayNick);
                m.put("mobile", mobile);
                m.put("site", site);
                m.put("deviceTokenKey", deviceTokenKey);
                m.put("deviceTokenSalt", deviceTokenSalt);
                m.put("authExpiresAt", authExpiresAt);
                m.put("savedAt", System.currentTimeMillis());
                Path ap = Paths.get(af);
                if (ap.getParent() != null) Files.createDirectories(ap.getParent());
                writeAtomic(ap, m.toJSONString().getBytes(StandardCharsets.UTF_8));
            }
            cacheWrittenAt = System.currentTimeMillis();
            authExpired = false;
            expireReason = null;
            log.info("登录授权已缓存 phone={} cookieKeys={} expiresAt={} file={}",
                    phone == null ? "-" : phone, jar.size(), authExpiresAt, cf);
        } catch (Exception e) {
            log.warn("写入登录授权缓存失败: {}", e.toString());
        }
    }

    private static void writeAtomic(Path target, byte[] bytes) throws java.io.IOException {
        Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        Files.write(tmp, bytes);
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** 网关确认授权过期后：清空内存会话并删除缓存文件，使后续请求必须重新登录。 */
    public boolean invalidateAuth(String reason) {
        boolean had = false;
        synchronized (lock) {
            had = !jar.isEmpty() || (autoLoginToken != null && !autoLoginToken.isEmpty());
            jar.clear();
            // 保留 phone/mtopUid 供 autoLogin 静默刷新与过期后发码；logout()/clear() 才彻底清除。
            mtopSid = null;
            subSid = null; displayNick = null; mobile = null; site = null;
            autoLoginToken = null; ssoToken = null; deviceTokenKey = null;
            deviceTokenSalt = null; accessToken = null; refreshToken = null;
            authExpiresAt = 0; cacheWrittenAt = 0; loggedInAt = 0;
            authExpired = true;
            expireReason = reason == null || reason.isEmpty() ? "登录授权已过期" : reason;
            deleteCacheFiles();
        }
        if (had) log.info("登录授权缓存已失效：{}", expireReason);
        return had;
    }

    /**
     * 模拟「Cookie 授权过期但 autoLoginToken 仍有效」：清空 Cookie 与磁盘缓存，
     * 保留 phone/mtopUid/autoLoginToken，供 /api/login/relogin 优先走 autoLogin 静默刷新。
     */
    public boolean expireAuthKeepingAutoLogin(String reason) {
        boolean had = false;
        synchronized (lock) {
            had = !jar.isEmpty() || (autoLoginToken != null && !autoLoginToken.isEmpty());
            jar.clear();
            mtopSid = null;
            subSid = null; displayNick = null; mobile = null; site = null;
            ssoToken = null; deviceTokenKey = null; deviceTokenSalt = null;
            accessToken = null; refreshToken = null;
            authExpiresAt = 0; cacheWrittenAt = 0; loggedInAt = 0;
            authExpired = true;
            expireReason = reason == null || reason.isEmpty() ? "Cookie 授权已过期" : reason;
            deleteCacheFiles();
        }
        if (had) log.info("登录 Cookie 授权已过期（保留 autoLoginToken）：{}", expireReason);
        return had;
    }

    private void deleteCacheFiles() {
        String cf = cookieFile == null ? "" : cookieFile.trim();
        String af = authFilePath();
        for (String f : new String[]{cf, af}) {
            if (f == null || f.trim().isEmpty()) continue;
            try {
                Path p = Paths.get(f.trim());
                if (Files.isRegularFile(p)) Files.delete(p);
            } catch (Exception e) {
                log.warn("删除登录缓存文件失败 {}: {}", f, e.toString());
            }
        }
    }

    /** 把缓存授权标记为过期（供配置 expires 或网关失败时调用）。 */
    public void markExpired(String reason) {
        synchronized (lock) {
            authExpired = true;
            expireReason = reason == null || reason.isEmpty() ? "登录授权已过期" : reason;
        }
    }

    public boolean isAuthExpired() { return authExpired; }
    public String expireReason() { return expireReason == null ? "" : expireReason; }
    public long authExpiresAt() { return authExpiresAt; }
    public long cacheWrittenAt() { return cacheWrittenAt; }

    private static boolean isTransientPunish(String key) {
        return key != null && TRANSIENT_PUNISH_COOKIES.contains(key.toLowerCase(Locale.ROOT));
    }

    private static boolean isExpiringSetCookie(String sc, String value) {
        String lower = sc.toLowerCase(Locale.ROOT);
        if (value.isEmpty() || "delete".equalsIgnoreCase(value)) return true;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile(";\\s*max-age\\s*=\\s*(\\d+)").matcher(lower);
        if (m.find()) {
            try {
                long maxAge = Long.parseLong(m.group(1));
                // 短时效（<=60s）几乎都是 bixi 惩罚/挑战票据，不是登录凭据。
                if (maxAge <= 60L) return true;
            } catch (NumberFormatException ignored) { }
        }
        return false;
    }

    private static Map<String, String> parseCookieHeader(String ck) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        for (String part : ck.split(";")) {
            String p = part.trim();
            int eq = p.indexOf('=');
            if (eq > 0) out.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim());
        }
        return out;
    }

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
                if (k.isEmpty() || isTransientPunish(k)) continue;
                if (isExpiringSetCookie(sc, v)) {
                    jar.remove(k);
                    continue;
                }
                jar.put(k, v);
            }
            loggedInAt = System.currentTimeMillis();
            if (hasCompleteLogin()) persistCacheLocked();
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
                if (key.isEmpty() || isTransientPunish(key)) continue;
                if (isExpiringSetCookie(sc, value)) {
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
            authExpiresAt = 0;
            authExpired = false;
            expireReason = null;
            clearSmsChallenge();
            persistCacheLocked();
            return true;
        }
    }

    /** 由登录响应 returnValue.data.expires 设置授权过期时间并刷新缓存。 */
    public void setAuthExpiresAt(long epochSeconds) {
        synchronized (lock) {
            authExpiresAt = epochSeconds > 0 ? epochSeconds : 0;
            authExpired = authExpiresAt > 0 && authExpiresAt * 1000L < System.currentTimeMillis();
            if (authExpired) expireReason = "缓存授权已超过 expires 时间，需重新登录";
            if (hasCompleteLogin()) persistCacheLocked();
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
        Map<String, String> parsed = parseCookieHeader(ck);
        synchronized (lock) {
            for (Map.Entry<String, String> e : parsed.entrySet()) {
                if (!isTransientPunish(e.getKey())) jar.put(e.getKey(), e.getValue());
            }
            loggedInAt = System.currentTimeMillis();
            // 短信登录响应的 sid == cookie2、userId == unb；注入 Cookie 时同步注册
            // registerSessionInfo 对应的 MTOP 会话身份，供后续 App 协议请求携带 sid/uid。
            String sid = jar.get("cookie2");
            String uid = jar.get("unb");
            if (sid != null && !sid.isEmpty() && uid != null && !uid.isEmpty()) {
                mtopSid = sid.trim();
                mtopUid = uid.trim();
            }
            authExpired = false;
            expireReason = null;
            if (hasCompleteLogin()) persistCacheLocked();
        }
    }

    /** 严格登录态：未过期，且 cookie2 与 unb 同时存在或已注册 sid/uid 会话。 */
    public boolean hasCompleteLogin() {
        synchronized (lock) {
            if (authExpired) return false;
            String sid = jar.get("cookie2");
            String uid = jar.get("unb");
            boolean cookieSession = sid != null && !sid.isEmpty() && uid != null && !uid.isEmpty();
            boolean mtopSession = mtopSid != null && !mtopSid.isEmpty()
                    && mtopUid != null && !mtopUid.isEmpty();
            return cookieSession || mtopSession;
        }
    }

    public void clear() {
        synchronized (lock) {
            jar.clear(); phone = null; mtopSid = null; mtopUid = null;
            subSid = null; displayNick = null; mobile = null; site = null;
            autoLoginToken = null; ssoToken = null; deviceTokenKey = null;
            deviceTokenSalt = null; accessToken = null; refreshToken = null;
            authExpiresAt = 0; cacheWrittenAt = 0; authExpired = false; expireReason = null;
            clearSmsChallenge(); loggedInAt = 0;
            deleteCacheFiles();
        }
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        synchronized (lock) {
            m.put("loggedIn", isLoggedIn());
            m.put("hasCompleteLogin", hasCompleteLogin());
            m.put("sessionVerified", false);
            m.put("hasCookie", hasCookie());
            m.put("phone", maskPhone(phone));
            m.put("displayNick", displayNick == null ? "" : displayNick);
            m.put("hasDeviceToken", deviceTokenKey != null && !deviceTokenKey.isEmpty());
            m.put("hasAutoLoginToken", autoLoginToken != null && !autoLoginToken.isEmpty());
            m.put("hasAccessToken", accessToken != null && !accessToken.isEmpty());
            m.put("cookieKeys", new ArrayList<String>(jar.keySet()));
            m.put("mtopSessionRegistered", mtopSid != null && !mtopSid.isEmpty()
                    && mtopUid != null && !mtopUid.isEmpty());
            m.put("ageSeconds", ageSeconds());
            m.put("authExpired", authExpired);
            m.put("expireReason", expireReason == null ? "" : expireReason);
            m.put("authExpiresAt", authExpiresAt);
            m.put("cacheWrittenAt", cacheWrittenAt);
            m.put("cacheFile", cookieFile == null ? "" : cookieFile.trim());
            m.put("authFile", authFilePath());
        }
        return m;
    }

    private static String maskPhone(String p) {
        if (p == null || p.length() < 7) return p;
        return p.substring(0, 3) + "****" + p.substring(p.length() - 4);
    }
}

package com.taobao.search.controller;

import com.taobao.search.service.LoginService;
import com.taobao.search.service.LoginSession;
import com.taobao.search.login.LoginChainTrace;
import com.taobao.search.login.LoginDiagnostics;
import com.taobao.search.login.LoginPhone;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * 短信登录 API（供网页登录页调用）。
 * 只保留短信登录主链：prelogin → send-code → confirm → token.get → autologin/logout，
 * 全程走 app 网关 + 私有四头签名；其余登录方式已移除。
 */
@RestController
@RequestMapping("/api/login")
public class LoginController {

    @Autowired
    private LoginService loginService;

    @Autowired
    private LoginSession session;

    /** 查询登录态与持久化缓存信息（不回显 Cookie / token 原文） */
    @GetMapping("/status")
    public Map<String, Object> status() {
        return ok(session.status());
    }

    /** 仅查询持久化授权缓存状态，供重启后确认恢复结果。 */
    @GetMapping("/cache")
    public Map<String, Object> cacheStatus() {
        return ok(session.status());
    }

    /**
     * 模拟授权过期 / 手动清空缓存；后续图搜会触发重新登录。
     * body.mode=expire 时只让 Cookie 授权过期、保留 autoLoginToken，供 /api/login/relogin 走 autoLogin 静默刷新。
     */
    @PostMapping("/cache/clear")
    public Map<String, Object> clearCache(@RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null ? null : str(body, "reason");
        String mode = body == null ? null : str(body, "mode");
        boolean had = "expire".equalsIgnoreCase(mode)
                ? session.expireAuthKeepingAutoLogin(reason == null ? "Cookie 授权已过期" : reason)
                : session.invalidateAuth(reason == null ? "手动清空登录授权缓存" : reason);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("cleared", had);
        d.put("mode", "expire".equalsIgnoreCase(mode) ? "expire" : "clear");
        d.put("session", session.status());
        return ok(d);
    }

    /** 授权过期后重登：优先 autoLoginToken 静默恢复，否则发短信验证码等待 /api/login/confirm。 */
    @PostMapping("/relogin")
    public synchronized Map<String, Object> relogin(@RequestBody(required = false) Map<String, Object> body) {
        String phone = body == null ? null : str(body, "phone");
        String reason = body == null ? null : str(body, "reason");
        LoginService.LoginResult r = loginService.reloginIfExpired(
                reason == null ? "手动触发重新登录" : reason, phone);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("api", r.api);
        d.put("success", r.success);
        d.put("loggedIn", r.loggedIn);
        d.put("refreshed", r.refreshed);
        d.put("smsSent", r.smsSent);
        d.put("smsSid", r.smsSid == null ? "" : r.smsSid);
        d.put("ret", r.ret == null ? "" : r.ret);
        d.put("businessCode", r.businessCode == null ? "" : r.businessCode);
        d.put("businessMessage", r.businessMessage == null ? "" : r.businessMessage);
        d.put("hint", r.smsSent ? "已发送新短信验证码，请调用 /api/login/confirm 提交 code 完成重新登录。"
                : r.loggedIn ? "autoLogin 静默恢复成功，登录授权缓存已刷新。" : hint(r));
        d.put("session", session.status());
        return ok(d);
    }

    @GetMapping("/diagnostics")
    public Map<String, Object> diagnostics() {
        return ok(loginService.diagnostics());
    }

    /** 最近若干次登录请求的逐层脱敏轨迹；不发短信、不访问网关。 */
    @GetMapping("/trace")
    public Map<String, Object> trace(@RequestParam(defaultValue = "10") int limit) {
        return ok(LoginChainTrace.recent(limit));
    }

    /** SG UMID initialization may contact its native UMID service; never sends MTOP or SMS. */
    @PostMapping("/native-umid-probe")
    public Map<String, Object> nativeUmidProbe() {
        return ok(loginService.probeNativeUmid());
    }

    /** 本地 smssend 出签全输入自检；不发 MTOP/SMS。 */
    @PostMapping("/smssend-sign-probe")
    public synchronized Map<String, Object> smssendSignProbe(@RequestBody Map<String, Object> body) {
        try {
            return ok(loginService.probeSmssendSign(str(body, "phone")));
        } catch (Exception e) {
            return err(e.toString());
        }
    }

    /** 登录页前置探测；与 App 一样在发码前调用。 */
    @PostMapping("/prelogin")
    public synchronized Map<String, Object> prelogin(@RequestBody Map<String, Object> body) {
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        LoginService.LoginResult r = loginService.prelogin(phone.number, phone.phoneCode, phone.countryCode);
        Map<String, Object> d = diagnostic(r);
        d.put("success", r.success);
        d.put("ret", r.ret);
        d.put("actionType", r.actionType);
        d.put("needLogout", r.needLogout);
        d.put("verify", r.verify);
        d.put("preCheckVerify", r.preCheckVerify);
        return ok(d);
    }

    /** 诊断：同 data 改走 MtopHttpClient，不写会话。 */
    @PostMapping("/prelogin-probe")
    public synchronized Map<String, Object> preloginProbe(@RequestBody Map<String, Object> body) {
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        return ok(loginService.preloginViaMtop(phone.number, phone.phoneCode, phone.countryCode));
    }

    /**
     * 仅用于 PROG 资产按目标 API 抽取后的单次直发验收：跳过 prelogin（另一个 API 的 a1
     * 不匹配当前 PROG），直接对 smssend 发一次码。必须显式 -Dlogin.test.direct-send=true 开启。
     */
    @PostMapping("/send-code-direct")
    public synchronized Map<String, Object> sendCodeDirect(@RequestBody Map<String, Object> body) {
        if (!Boolean.getBoolean("login.test.direct-send")) {
            return err("send-code-direct 未启用（需 -Dlogin.test.direct-send=true）");
        }
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        LoginService.LoginResult r = loginService.sendCode(phone.number, phone.phoneCode, phone.countryCode);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("success", r.success);
        d.put("ret", r.ret);
        d.put("http", r.http);
        d.put("signBackend", r.signBackend);
        d.put("diagnostics", LoginDiagnostics.result(r));
        if (r.success) d.put("smsSid", r.smsSid);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
        return ok(d);
    }

    /** body: phone (national number), phoneCode (dialing prefix), countryCode (ISO region). */
    @PostMapping("/send-code")
    public synchronized Map<String, Object> sendCode(@RequestBody Map<String, Object> body) {
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        // 网页登录统一走已验签通过的纯服务端 H3 通道：HTTP/1.1 + unidbg 的
        // prelogininfo/smslogin 会被网关判 SIGNATURE_REJECTED（见截图 PRELOGIN_REJECTED）。
        if (loginService.h3LoginEnabled()) {
            LoginService.LoginResult r = loginService.sendCodeViaH3(
                    phone.number, phone.phoneCode, phone.countryCode);
            LoginService.LoginResult pre = new LoginService.LoginResult();
            pre.success = r.success;
            pre.api = r.api;
            pre.ret = r.ret;
            pre.signBackend = r.signBackend;
            pre.transport = r.transport;
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("success", r.success);
            d.put("ret", r.ret);
            d.put("http", r.http);
            d.put("signBackend", r.signBackend);
            d.put("wuaLen", r.wuaLen);
            if (r.success) d.put("smsSid", r.smsSid);
            d.put("businessCode", r.businessCode);
            d.put("businessMessage", r.businessMessage);
            d.put("prelogin", LoginDiagnostics.result(pre));
            d.put("diagnostics", LoginDiagnostics.result(r));
            d.put("hint", r.success
                    ? "纯服务端 H3 通道发码成功（209B 原生 AVMP 长 wua + 持久化设备态），请提交短信验证码完成登录。"
                    : "H3 发码未通过：" + r.businessMessage);
            return ok(d);
        }
        // The SMS side effect is gated server-side, not merely by browser JavaScript.
        // Do not continue when prelogin rejects/needs validation.
        LoginService.LoginResult pre = loginService.prelogin(phone.number, phone.phoneCode, phone.countryCode);
        if (pre.success && "true".equalsIgnoreCase(pre.needLogout)) {
            LoginService.LogoutResult logout = loginService.logout();
            if (logout.success) pre = loginService.prelogin(phone.number, phone.phoneCode, phone.countryCode);
        }
        if (!pre.success || "true".equalsIgnoreCase(pre.needLogout)) {
            Map<String, Object> blocked = diagnostic(pre);
            blocked.put("success", false);
            blocked.put("prelogin", LoginDiagnostics.result(pre));
            blocked.put("ret", pre.success ? "PRELOGIN_LOGOUT_REQUIRED::仍需退出登录，短信发送已阻止"
                    : "PRELOGIN_REJECTED::前置检查未成功，短信发送已阻止");
            blocked.put("hint", pre.success ? "请先完成官方退出登录。" : hint(pre));
            return ok(blocked);
        }
        LoginService.LoginResult r = loginService.sendCode(phone.number, phone.phoneCode, phone.countryCode);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("success", r.success);
        d.put("ret", r.ret);
        d.put("http", r.http);
        d.put("signBackend", r.signBackend);
        d.put("xSignPreview", r.xSignPreview);
        d.put("wuaLen", r.wuaLen);
        if (r.success) d.put("smsSid", r.smsSid);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
        d.put("prelogin", LoginDiagnostics.result(pre));
        d.put("diagnostics", LoginDiagnostics.result(r));
        // 诊断：把 ILEGEL_SIGN / 风控明确透传给网页，便于用户判断签名源是否有效
        d.put("hint", hint(r));
        return ok(d);
    }

    /** 提交验证码登录：body {"phone":"138...","code":"123456","smsSid":"..."} */
    @PostMapping("/confirm")
    public synchronized Map<String, Object> confirm(@RequestBody Map<String, Object> body) {
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        String code = str(body, "code");
        String smsSid = str(body, "smsSid");
        if (code == null || !code.matches("\\d{4,8}")) return err("验证码格式不正确（4-8 位数字）");
        try { smsSid = session.resolveSmsSid(phone.international(), smsSid); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        LoginService.LoginResult r = loginService.confirm(phone.number, phone.phoneCode, phone.countryCode, code, smsSid);
        if (r.loggedIn) session.clearSmsChallenge();
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("success", r.success);
        d.put("loggedIn", r.loggedIn);
        d.put("sessionIncomplete", r.sessionIncomplete);
        d.put("diagnostics", LoginDiagnostics.result(r));
        d.put("ret", r.ret);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
        d.put("actionType", r.actionType);
        d.put("loginPostUrl", r.loginPostUrl == null ? "" : r.loginPostUrl);
        d.put("h5Url", r.h5Url == null ? "" : r.h5Url);
        d.put("transparent", r.transparent == null ? "" : r.transparent);
        d.put("sessionVerified", false);
        d.put("http", r.http);
        d.put("signBackend", r.signBackend);
        d.put("xUmtSource", r.xUmtSource);
        // 登录响应可能包含 sid、userId、SSO token 和设备 token，不向浏览器回显原始 body。
        d.put("rawResponseIncluded", false);
        // 网关返回 bxpunish=1 时，Location 是 TMD/Baxia 人机挑战页。
        d.put("punishUrl", r.respHeaders.get("Location") == null ? "" : r.respHeaders.get("Location"));
        d.put("bxuuid", r.respHeaders.get("bxuuid") == null ? "" : r.respHeaders.get("bxuuid"));
        d.put("cookieKeys", r.cookieKeys);
        d.put("hint", hint(r));
        if (r.loggedIn) d.put("session", session.status());
        return ok(d);
    }

    /** 用已保存的 autoLoginToken 恢复会话；失败不清本地凭据。 */
    @PostMapping("/autologin")
    public synchronized Map<String, Object> autologin() {
        LoginService.LoginResult r = loginService.autoLogin();
        Map<String, Object> d = diagnostic(r);
        d.put("success", r.success);
        d.put("ret", r.ret);
        d.put("loggedIn", r.loggedIn);
        d.put("sessionIncomplete", r.sessionIncomplete);
        d.put("session", session.status());
        return ok(d);
    }

    /** BYO：直接注入自持登录 Cookie */
    @PostMapping("/cookie")
    public Map<String, Object> injectCookie(@RequestBody Map<String, Object> body) {
        String ck = str(body, "cookie");
        if (ck == null || ck.trim().isEmpty()) return err("cookie 不能为空");
        session.injectCookie(ck);
        return ok(session.status());
    }

    /** 与 App 一致：先 logout.precheck，再 logout；远端失败时保留本地会话。 */
    @PostMapping("/logout")
    public synchronized Map<String, Object> logout() {
        LoginService.LogoutResult r = loginService.logout();
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("success", r.success);
        d.put("localCleared", r.localCleared);
        d.put("error", r.error == null ? "" : r.error);
        if (r.precheck != null) d.put("precheck", diagnostic(r.precheck));
        if (r.logout != null) d.put("logout", diagnostic(r.logout));
        d.put("session", session.status());
        return ok(d);
    }

    private static Map<String, Object> diagnostic(LoginService.LoginResult r) {
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("signBackend", r.signBackend);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
        d.put("http", r.http);
        d.put("hint", hint(r));
        d.put("diagnostics", LoginDiagnostics.result(r));
        return d;
    }

    private static String hint(LoginService.LoginResult r) {
        String ret = r.ret == null ? "" : r.ret;
        if (r.sessionIncomplete) return "登录响应缺少完整会话，本次登录未完成。";
        if (r.success && "true".equalsIgnoreCase(r.needLogout)) return "请先完成官方退出登录。";
        if (ret.contains("ILEGEL_SIGN") || ret.contains("ILLEGAL_SIGN")) {
            return "签名未被网关认可；需核对签名输入、请求字段和设备态，不能仅凭该错误确定原因。签名源=" + r.signBackend;
        }
        if (r.http == 419 || ret.contains("USER_VALIDATE") || ret.contains("RGV587") || ret.contains("ANTI_ATTACK")) {
            return "请求被网关拦截或要求额外验证；419 不能证明签名通过，也不能单独判定为 IP 限流。"
                    + (LoginDiagnostics.hasChallenge(r)
                    ? "响应含后续验证入口，需由本人完成官方验证。" : "本次未取得可继续的验证入口，短信发送未确认成功。");
        }
        if (LoginDiagnostics.requiresVerification(r)) return "请由账号持有人完成官方验证。";
        if ("TOAST".equals(r.actionType) || "ALERT".equals(r.actionType))
            return "登录进入提示/验证动作：" + r.businessMessage;
        if (r.loggedIn) return "已取得本地登录凭据；远端会话有效性仍需业务请求验证";
        if (r.success) return "业务响应成功";
        if (r.businessCode != null) return "业务未成功：" + r.businessCode + " " + r.businessMessage;
        return "网关返回：" + ret + "（签名源=" + r.signBackend + "）";
    }

    private static String str(Map<String, Object> m, String k) {
        Object v = m.get(k);
        return v == null ? null : String.valueOf(v);
    }
    private static Map<String, Object> ok(Object data) {
        Map<String, Object> r = new LinkedHashMap<String, Object>();
        r.put("ok", true); r.put("data", data);
        return r;
    }
    private static Map<String, Object> err(String msg) {
        Map<String, Object> r = new LinkedHashMap<String, Object>();
        r.put("ok", false); r.put("error", msg);
        return r;
    }
}

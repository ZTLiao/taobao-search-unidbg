package com.taobao.search.controller;

import com.taobao.search.service.LoginService;
import com.taobao.search.service.LoginSession;
import com.taobao.search.login.LoginPhone;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * 纯客户端短信登录 API（供网页登录页调用）。
 * 全程 app 网关 + app 私有签名，不走 H5。
 */
@RestController
@RequestMapping("/api/login")
public class LoginController {

    @Autowired
    private LoginService loginService;

    @Autowired
    private LoginSession session;

    /** 查询登录态 */
    @GetMapping("/status")
    public Map<String, Object> status() {
        return ok(session.status());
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

    /** body: phone (national number), phoneCode (dialing prefix), countryCode (ISO region). */
    @PostMapping("/send-code")
    public synchronized Map<String, Object> sendCode(@RequestBody Map<String, Object> body) {
        LoginPhone phone;
        try { phone = LoginPhone.parse(str(body, "phone"), str(body, "phoneCode"), str(body, "countryCode")); }
        catch (IllegalArgumentException e) { return err(e.getMessage()); }
        LoginService.LoginResult r = loginService.sendCode(phone.number, phone.phoneCode, phone.countryCode);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("success", r.success);
        d.put("ret", r.ret);
        d.put("http", r.http);
        d.put("signBackend", r.signBackend);
        d.put("xSignPreview", r.xSignPreview);
        d.put("wuaLen", r.wuaLen);
        d.put("smsSid", r.smsSid);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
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
        d.put("ret", r.ret);
        d.put("businessCode", r.businessCode);
        d.put("businessMessage", r.businessMessage);
        d.put("actionType", r.actionType);
        d.put("loginPostUrl", r.loginPostUrl == null ? "" : r.loginPostUrl);
        d.put("transparent", r.transparent == null ? "" : r.transparent);
        d.put("sessionVerified", false);
        d.put("http", r.http);
        d.put("signBackend", r.signBackend);
        d.put("xUmtSource", r.xUmtSource);
        // 登录响应可能包含 sid、userId、SSO token 和设备 token，不向浏览器回显原始 body。
        d.put("rawResponseIncluded", false);
        // 网关返回 bxpunish=1 时，Location 是 TMD/Baxia 人机挑战页。
        // 由用户本人打开并完成验证，再把浏览器里的 Cookie 通过下方 BYO 注入框回填重试。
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
        return d;
    }

    private static String hint(LoginService.LoginResult r) {
        String ret = r.ret == null ? "" : r.ret;
        if (ret.contains("ILEGEL_SIGN") || ret.contains("ILLEGAL_SIGN")) {
            return "签名未被网关认可；需核对签名输入、请求字段和设备态，不能仅凭该错误确定原因。签名源=" + r.signBackend;
        }
        if (ret.contains("USER_VALIDATE") || ret.contains("RGV587")) {
            return "网关要求登录或验证；该返回不能证明签名已通过。请在 App 正常流程中完成提示的验证。";
        }
        if ("H5".equals(r.actionType) || "UCC_H5".equals(r.actionType))
            return "登录需继续 H5/UCC 验证；loginPostUrl=" + r.loginPostUrl;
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

package com.taobao.search.login;

import com.taobao.search.service.LoginService.LoginResult;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/** 不回显手机号、密码、验证码、Cookie、签名或响应 token 的诊断摘要。 */
public final class LoginDiagnostics {
    private LoginDiagnostics() { }

    public static Map<String, Object> result(LoginResult r) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("requestId", r.requestId);
        m.put("transport", r.transport);
        m.put("serverOnly", r.serverOnly);
        m.put("category", category(r));
        m.put("signatureAccepted", "SIGNATURE_REJECTED".equals(category(r)) ? "REJECTED" : "UNKNOWN");
        m.put("smsAccepted", r.api != null && r.api.endsWith(".smssend") && r.success
                && r.smsSid != null && !r.smsSid.trim().isEmpty());
        m.put("deliveryConfirmed", false); // 需号码持有人确认收件，或成功完成短信登录。
        m.put("challengeAvailable", hasChallenge(r));
        m.put("responseHeaderNames", new java.util.TreeSet<String>(r.respHeaders.keySet()));
        m.put("request", r.requestSummary);
        return m;
    }

    public static String category(LoginResult r) {
        String ret = r.ret == null ? "" : r.ret.toUpperCase(Locale.ROOT);
        if (r.http == 419 || ret.contains("USER_VALIDATE") || ret.contains("RGV587")
                || ret.contains("ANTI_ATTACK")) return "GATEWAY_REJECTED_OR_CHALLENGE";
        if (ret.contains("ILEGEL_SIGN") || ret.contains("ILLEGAL_SIGN")) return "SIGNATURE_REJECTED";
        if (ret.startsWith("SIGN_ERROR") || ret.startsWith("LOCAL_ERROR")) return "LOCAL_FAILURE";
        if (ret.startsWith("NETWORK_ERROR") || ret.startsWith("APP_BRIDGE_ERROR")) return "TRANSPORT_FAILURE";
        if (r.sessionIncomplete) return "SESSION_INCOMPLETE";
        if (!r.success && requiresVerification(r)) return "VERIFICATION_REQUIRED";
        if (r.success && "true".equalsIgnoreCase(r.needLogout)) return "LOGOUT_REQUIRED";
        if (r.success) return "BUSINESS_SUCCESS";
        if (r.businessCode != null) return "BUSINESS_REJECTED";
        return "UNCONFIRMED";
    }

    public static boolean requiresVerification(LoginResult r) {
        return "H5".equals(r.actionType) || "UCC_H5".equals(r.actionType) || hasChallenge(r)
                || pendingVerification(r.preCheckVerify) || pendingVerification(r.verify);
    }

    private static boolean pendingVerification(String value) {
        if (!nonempty(value)) return false;
        String normalized = value.trim();
        return !"false".equalsIgnoreCase(normalized) && !"0".equals(normalized)
                && !"none".equalsIgnoreCase(normalized);
    }

    public static boolean hasChallenge(LoginResult r) {
        if (nonempty(r.h5Url) || nonempty(r.loginPostUrl)) return true;
        for (Map.Entry<String, String> e : r.respHeaders.entrySet()) {
            if ("location".equalsIgnoreCase(e.getKey()) && nonempty(e.getValue())) return true;
        }
        return false;
    }

    public static Map<String, Object> requestSummary(Map<String, String> form,
                                                       Map<String, String> headers, String body) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("api", form.get("api"));
        m.put("appKey", form.get("appKey"));
        m.put("timestamp", form.get("t"));
        m.put("bodyBytes", body.getBytes(StandardCharsets.UTF_8).length);
        m.put("dataSha256", sha256(form.get("data")));
        m.put("formLengths", lengths(form));
        m.put("headerLengths", lengths(headers));
        Map<String, Boolean> matches = new LinkedHashMap<String, Boolean>();
        matches.put("sign", equal(form.get("sign"), headers.get("m-sign"))
                && equal(form.get("sign"), headers.get("x-sign")));
        matches.put("timestamp", equal(form.get("t"), headers.get("m-t")));
        matches.put("utdid", equal(form.get("utdid"), headers.get("x-utdid")));
        matches.put("deviceId", equal(form.get("deviceId"), headers.get("x-devid")));
        matches.put("pv", equal(form.get("pv"), headers.get("m-pv")));
        matches.put("umt", equal(form.get("umt"), headers.get("x-umt")));
        m.put("consistent", matches);
        return m;
    }

    private static Map<String, Integer> lengths(Map<String, String> values) {
        Map<String, Integer> out = new java.util.TreeMap<String, Integer>();
        for (Map.Entry<String, String> e : values.entrySet()) {
            out.put(e.getKey(), e.getValue() == null ? 0 : e.getValue().length());
        }
        return out;
    }

    private static boolean equal(String a, String b) { return a != null && a.equals(b); }
    private static boolean nonempty(String s) { return s != null && !s.trim().isEmpty(); }
    private static String sha256(String s) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest((s == null ? "" : s).getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) out.append(String.format("%02x", b & 0xff));
            return out.toString();
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}

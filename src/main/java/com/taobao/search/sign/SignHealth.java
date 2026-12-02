package com.taobao.search.sign;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Native 四头健康检测。
 *
 * 背景（见 HOOK_GUIDE.md §28.5 / §28.9 / §28.10）：
 * unidbg 补环境缺 UMID native 态，70102 产出的 x-sign 中间是大段周期填充垃圾
 * （解码后为 c8 66 c8 66 / 86 6c 8c 86 这类重复字节），x-umt 为全零 24 位。
 * 这类签名发给 acs.m.taobao.com 必被判 FAIL_SYS_ILEGEL_SIGN。
 *
 * 历史上 SignerRouter 在 search.sign-fallback=true 时静默降级 mock，
 * 让"垃圾签名"看起来像可用签名进入请求，掩盖了真实根因。本类把检测显式化：
 *   - isGarbageSign() : 识别周期填充垃圾 x-sign
 *   - isZeroUmt()     : 识别全零 x-umt
 *   - check()         : 给出结论 + 可直接展示给调用方的提示
 *
 * 这是纯 Java 检测，不依赖 SO / 真机，可在任何后端返回后调用。
 */
public final class SignHealth {

    private SignHealth() {}

    /** 连续重复字节段达到该长度即判定为填充垃圾（真机签名是高熵密文，不会有长周期段）。 */
    private static final int RUN_THRESHOLD = 12;

    public static boolean isZeroUmt(String umt) {
        return umt != null && umt.matches("0+");
    }

    /**
     * 检测 x-sign 是否为 native 未初始化产生的周期填充垃圾。
     * 真机 x-sign / H5 MD5 sign 均为高熵，无连续重复字节段。
     */
    public static boolean isGarbageSign(String xSign) {
        if (xSign == null || xSign.trim().isEmpty()) return true;
        byte[] b;
        try {
            b = Base64.getDecoder().decode(xSign.trim());
        } catch (IllegalArgumentException e) {
            try {
                // x-sign 也可能是 hex（H5 MD5）或非严格 base64，长度短且非 base64 时按非垃圾处理
                if (xSign.matches("[0-9a-fA-F]+")) return false;
                return false;
            } catch (Exception ignore) {
                return false;
            }
        }
        if (b.length < 16) return false;
        // 在 1..8 的每个周期上找最长连续匹配游程。
        // 真机/高熵签名：best <= 6；native 未初始化填充：best >= 20。
        int best = 0;
        for (int period = 1; period <= 8; period++) {
            int run = 0;
            for (int i = period; i < b.length; i++) {
                if (b[i] == b[i - period]) {
                    run++;
                    if (run > best) best = run;
                } else {
                    run = 0;
                }
            }
        }
        return best >= RUN_THRESHOLD;
    }

    /**
     * 对签名结果做综合健康检查。
     *
     * @return {healthy, reason, hint, garbageSign, zeroUmt}
     */
    public static Map<String, Object> check(Map<String, String> signHeaders) {
        Map<String, Object> r = new LinkedHashMap<String, Object>();
        String xSign = signHeaders == null ? null : first(signHeaders, "x-sign", "sign", "mtop_sign");
        String umt = signHeaders == null ? null : signHeaders.get("x-umt");

        boolean garbage = isGarbageSign(xSign);
        boolean zeroUmt = isZeroUmt(umt);
        boolean healthy = !garbage && !zeroUmt;

        r.put("healthy", healthy);
        r.put("garbageSign", garbage);
        r.put("zeroUmt", zeroUmt);

        if (healthy) {
            r.put("reason", "OK");
            r.put("hint", "");
        } else if (garbage) {
            r.put("reason", "GARBAGE_X_SIGN");
            r.put("hint", "x-sign 含 native 周期填充垃圾（UMID native 态未初始化）。"
                    + "unidbg 无法产出合法 app 签名；请启动真机 frida 桥接并将签名后端切到 rpc"
                    + "（--search.sign-backend=rpc --sign.rpc.url=http://127.0.0.1:9091/api/sign）。");
        } else {
            r.put("reason", "ZERO_X_UMT");
            r.put("hint", "x-umt 为全零，UMID token 未初始化；需真机 RPC 同步设备态，"
                    + "或确认 sign.rpc.sync-device=true 已生效。");
        }
        return r;
    }

    private static String first(Map<String, String> m, String... keys) {
        for (String k : keys) {
            String v = m.get(k);
            if (v != null && !v.isEmpty()) return v;
        }
        return null;
    }
}

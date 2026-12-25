package com.taobao.search.sign;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 签名后端路由：h5 / rpc / unidbg / mock。
 * 按配置或单次请求选择，任一后端异常可按 search.sign-fallback 降级到 mock。
 *
 *   h5      - 标准 H5 token 握手 + MD5 sign（自动获取有效 token，协议层可打通）
 *   rpc     - 转发到用户自建的 unidbg-server / 真机签名服务（app 私有 x-sign 来源）
 *   unidbg  - 本地补环境模拟 libsgmain（需 HOOK_GUIDE 补齐 JNI）
 *   umid    - 模拟 initUMID -> XState -> x-umt 链路（x-sign 仍为 mock 占位）
 *   mock    - 离线确定性占位，用于联调 / 降级
 */
@Component
public class SignerRouter {

    @Value("${search.sign-backend:h5}")
    private String defaultBackend;

    @Value("${search.sign-fallback:true}")
    private boolean fallback;

    /**
     * 拒绝垃圾 native 签名进入生产请求。
     * unidbg 缺 UMID native 态时 70102 产出周期填充垃圾 x-sign + 全零 x-umt，
     * 发到 acs 网关必被判 FAIL_SYS_ILEGEL_SIGN。开启后这类结果直接抛错并给出
     * 切真机 RPC 的 hint，而不是静默降级 mock 让问题被掩盖。
     */
    @Value("${sign.health.reject-garbage:true}")
    private boolean rejectGarbage;

    @Autowired
    private MockMtopSigner mockSigner;

    @Autowired
    private H5MtopSigner h5Signer;

    @Autowired
    private RpcMtopSigner rpcSigner;

    @Autowired(required = false)
    private UnidbgMtopSigner unidbgSigner;

    @Autowired(required = false)
    private UmidMtopSigner umidSigner;

    @Autowired(required = false)
    private XsignProgSigner progSigner;

    /**
     * 冻结 x-sgext 设备指纹常量（看雪 292631 离线模型：APPENDED 是同一次 trace 的常量）。
     * native 进程每次生成的 x-sgext body 含跨进程动态 TLV 残差，与 PROG 折叠时的
     * APPENDED 不一致会导致网关 FAIL_SYS_ILEGEL_SIGN。配置后 prog 后端发送并参与
     * 摘要计算的 x-sgext 与 PROG 提取时的现场常量逐字节一致。
     */
    @Value("${login.x-sgext:}")
    private String configuredSgext;

    public String effectiveSgext() {
        String v = configuredSgext;
        if (v == null || v.trim().isEmpty()) v = System.getProperty("sg.x-sgext", "");
        return (v == null || v.trim().isEmpty()) ? null : v.trim();
    }

    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String requestedBackend) {
        return sign(api, version, appKey, t, data, requestedBackend, null, null);
    }

    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String requestedBackend,
                                    String token, String cookie) {
        return sign(api, version, appKey, t, data, requestedBackend, token, cookie, null);
    }

    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String requestedBackend,
                                    String token, String cookie, SignContext ctx) {
        String b = normalize(requestedBackend);
        try {
            switch (b) {
                case "h5":
                    return h5Signer.sign(api, version, appKey, t, data, token, cookie, ctx);
                case "rpc":
                    return rpcSigner.sign(api, version, appKey, t, data, token, cookie, ctx);
                case "unidbg": {
                    if (unidbgSigner == null) {
                        throw new IllegalStateException("unidbg 后端未启用 (unidbg.enabled=false)");
                    }
                    // 联合签名：
                    //   1) unidbg(真实 libsgmainso) 产出真机四头 x-sign/x-mini-wua/x-sgext/x-umt
                    //   2) 叠加 H5 MD5 sign（token 有效时）——过 H5 网关校验
                    // 两者协议不同源：native x-sign 是 App 网关协议，H5 sign 是 query 校验
                    Map<String, String> nativeHeaders = unidbgSigner.sign(api, version, appKey, t, data, token, cookie, ctx);
                    try {
                        Map<String, String> h5 = h5Signer.sign(api, version, appKey, t, data, token, cookie);
                        String md5 = h5.get("sign");
                        if (md5 != null && !md5.isEmpty()) nativeHeaders.put("sign", md5);
                        nativeHeaders.put("_h5_sign", "present");
                    } catch (Exception e) {
                        nativeHeaders.put("_h5_sign", "absent: " + e.getMessage());
                    }
                    nativeHeaders.put("_native_headers", String.valueOf(nativeHeaders.size()));
                    return enforceNativeHealth(nativeHeaders);
                }
                case "prog": {
                    // 纯服务端 x-sign：四头由 unidbg 同源产出（保证 x-mini-wua / x-sgext /
                    // x-umt 与设备态一致），x-sign 由离线提取的直线 PROG 直接计算，
                    // 不调用 70102 的 AVMP 白盒变换。
                    if (unidbgSigner == null || progSigner == null || !progSigner.isEnabled()) {
                        throw new IllegalStateException("prog 后端未启用 (unidbg 或 PROG 资产缺失)");
                    }
                    Map<String, String> headers = unidbgSigner.sign(
                            api, version, appKey, t, data, token, cookie, ctx);
                    try {
                        Map<String, String> h5 = h5Signer.sign(api, version, appKey, t, data, token, cookie);
                        String md5 = h5.get("sign");
                        if (md5 != null && !md5.isEmpty()) headers.put("sign", md5);
                    } catch (Exception ignored) {
                        // H5 token 不可用时仍保留 native 四头，由网关响应诊断
                    }
                    if (ctx == null) {
                        throw new IllegalStateException("prog 后端缺少 SignContext，无法构造 a1");
                    }
                    String frozenSgext = effectiveSgext();
                    if (frozenSgext != null) {
                        headers.put("x-sgext", frozenSgext);
                    }
                    String a1 = ctx.buildInput(appKey, md5Hex(data), t, api, version);
                    String xsign = progSigner.sign(a1, headers.get("x-mini-wua"),
                            headers.get("x-sgext"), t);
                    headers.put("x-sign", xsign);
                    headers.put("_xsign_source", "prog:" + progSigner.assetPath());
                    if (frozenSgext != null) headers.put("_xsgext_frozen", "true");
                    return enforceNativeHealth(headers);
                }
                case "umid": {
                    if (umidSigner == null) {
                        throw new IllegalStateException("umid 模拟后端未启用");
                    }
                    return enforceNativeHealth(
                            umidSigner.sign(api, version, appKey, t, data, token, cookie, ctx));
                }
                case "mock":
                default:
                    return mockSigner.sign(api, version, appKey, t, data, token, cookie);
            }
        } catch (Exception e) {
            if (!fallback) {
                throw (e instanceof RuntimeException) ? (RuntimeException) e : new RuntimeException(e);
            }
            Map<String, String> r = mockSigner.sign(api, version, appKey, t, data, token, cookie);
            r.put("_fallback_reason", e.getMessage());
            r.put("_fallback_from", b);
            return r;
        }
    }

    /**
     * native 四头健康检查。rpc 由真机现场签名，天然合法，不在这里拦截；
     * unidbg / umid 等本地模拟后端必须过检，垃圾签名不再流入网关。
     */
    private Map<String, String> enforceNativeHealth(Map<String, String> signHeaders) {
        if (signHeaders == null) return signHeaders;
        Map<String, Object> health = SignHealth.check(signHeaders);
        signHeaders.put("_sign_health", String.valueOf(health.get("reason")));
        boolean healthy = Boolean.TRUE.equals(health.get("healthy"));
        if (healthy) return signHeaders;

        String hint = String.valueOf(health.get("hint"));
        if (rejectGarbage) {
            throw new IllegalStateException("拒绝非法 native 签名 [" + health.get("reason")
                    + "]：" + hint);
        }
        // 拒绝关闭时保留诊断标记，让调用方/网关响应能看到真实原因，而不是像正常签名
        signHeaders.put("_sign_health_hint", hint);
        return signHeaders;
    }

    /** 登录 SDK 的 securitybody WUA，按同一签名后端路由。 */
    public String wua(String timestamp, String appKey, int env, String requestedBackend) {
        String b = normalize(requestedBackend);
        if (usesUnidbg(b) && unidbgSigner != null) return unidbgSigner.wua(timestamp, appKey, env);
        if ("rpc".equals(b)) return rpcSigner.wua(timestamp, appKey, env);
        return "";
    }

    /** 用同一签名后端为设备令牌签名；无能力时返回空串，由调用方省略字段。 */
    public String deviceTokenSign(String key, Map<String, String> params, String requestedBackend) {
        if (key == null || key.isEmpty() || params == null || params.isEmpty()) return "";
        String b = normalize(requestedBackend);
        if ("rpc".equals(b)) return rpcSigner.deviceTokenSign(key, params);
        if (usesUnidbg(b) && unidbgSigner != null) return unidbgSigner.deviceTokenSign(key, params);
        return "";
    }

    /** 仅 unidbg 需要：在 WUA 前预置设备身份，避免 native 先以空身份初始化。 */
    public void prepare(String requested, SignContext ctx) {
        String b = backendName(requested);
        if (usesUnidbg(b) && unidbgSigner != null) unidbgSigner.prepare(ctx);
    }

    /** Local signer status; UMID initialization happens in prepare(), outside this method. */
    public Map<String, Object> nativeUmidStatus(String requested) {
        String b = backendName(requested);
        if (!usesUnidbg(b) || unidbgSigner == null) {
            return java.util.Collections.<String, Object>singletonMap("available", false);
        }
        Map<String, Object> status = new java.util.LinkedHashMap<String, Object>();
        status.put("available", true);
        status.putAll(unidbgSigner.nativeUmidStatus());
        return status;
    }

    public String rpDeviceInfo(String requested, String model, String brand, String osVersion) {
        String b = backendName(requested);
        return usesUnidbg(b) && unidbgSigner != null
                ? unidbgSigner.rpDeviceInfo(model, brand, osVersion) : null;
    }

    public String nativeUmt(String requested) {
        String b = backendName(requested);
        return usesUnidbg(b) && unidbgSigner != null ? unidbgSigner.nativeUmt() : null;
    }

    public String backendName(String requested) {
        return normalize(requested);
    }

    public String progAssetPath() {
        return progSigner != null && progSigner.isEnabled() ? progSigner.assetPath() : null;
    }

    /** h5 / unidbg / prog 后端依赖 token 握手（MD5 sign 需要 token），需触发「拿 token → 重算 sign → 重试」闭环 */
    public boolean needsToken(String requested) {
        String b = normalize(requested);
        return "h5".equals(b) || usesUnidbg(b);
    }

    public List<String> availableBackends() {
        List<String> l = new ArrayList<String>();
        l.add("h5");
        l.add("rpc");
        // unidbg 仅在 taobaoVM bean 就绪（unidbg.enabled=true）时实际可用；
        // 否则请求会被 fallback 降级到 mock，如实反映避免 health 误导。
        if (unidbgSigner != null) {
            l.add("unidbg");
        }
        if (umidSigner != null) {
            l.add("umid");
        }
        if (progSigner != null && progSigner.isEnabled()) {
            l.add("prog");
        }
        l.add("mock");
        return l;
    }

    private static boolean usesUnidbg(String b) {
        return "unidbg".equals(b) || "prog".equals(b);
    }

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

    private String normalize(String b) {
        String x = (b == null || b.trim().isEmpty()) ? defaultBackend : b.trim();
        x = x.toLowerCase(Locale.ROOT);
        return ("h5".equals(x) || "rpc".equals(x) || "unidbg".equals(x)
                || "umid".equals(x) || "prog".equals(x) || "mock".equals(x))
                ? x : "mock";
    }
}

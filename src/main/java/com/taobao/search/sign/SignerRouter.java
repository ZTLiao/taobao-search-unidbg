package com.taobao.search.sign;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 签名后端路由：只保留两条真实可用的 App 签名链路。
 *
 *   unidbg - 本地补环境执行 libsgmainso 70102，同源产出真机四头（生产主路径）。
 *   rpc    - 转发到外部真机 Frida 桥现场签名（需配置 sign.rpc.url，外部服务）。
 *
 * H5 的 `_m_h5_tk` MD5 仅在 MtopHttpClient 内部用于 H5 协议/token 握手，不再是可路由的签名后端。
 * mock 占位签名与 prog 研究静态态资产均已废弃，未知后端直接报错，不再静默降级。
 */
@Component
public class SignerRouter {

    @Value("${search.sign-backend:unidbg}")
    private String defaultBackend;

    @Autowired(required = false)
    private UnidbgMtopSigner unidbgSigner;

    @Autowired
    private RpcMtopSigner rpcSigner;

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
        if ("unidbg".equals(b)) {
            if (unidbgSigner == null) {
                throw new IllegalStateException("unidbg 后端未启用 (unidbg.enabled=false)");
            }
            Map<String, String> nativeHeaders = unidbgSigner.sign(
                    api, version, appKey, t, data, token, cookie, ctx);
            return enforceNativeHealth(nativeHeaders);
        }
        if ("rpc".equals(b)) {
            // rpc 由真机现场签名，天然合法，不做本地健康拦截。
            return rpcSigner.sign(api, version, appKey, t, data, token, cookie, ctx);
        }
        throw new IllegalArgumentException("不支持的签名后端: " + b + "（仅支持 unidbg / rpc）");
    }

    /**
     * native 四头健康检查：拒绝垃圾签名进入生产请求，避免把非法签名发往网关。
     */
    private Map<String, String> enforceNativeHealth(Map<String, String> signHeaders) {
        if (signHeaders == null) {
            throw new IllegalStateException("拒绝空签名结果");
        }
        Map<String, Object> health = SignHealth.check(signHeaders);
        signHeaders.put("_sign_health", String.valueOf(health.get("reason")));
        if (Boolean.TRUE.equals(health.get("healthy"))) return signHeaders;
        throw new IllegalStateException("拒绝非法 native 签名 [" + health.get("reason")
                + "]：" + health.get("hint"));
    }

    /** 登录 SDK 的 securitybody WUA，按同一签名后端路由。 */
    public String wua(String timestamp, String appKey, int env, String requestedBackend) {
        String b = normalize(requestedBackend);
        if ("unidbg".equals(b)) {
            return unidbgSigner == null ? "" : unidbgSigner.wua(timestamp, appKey, env);
        }
        if ("rpc".equals(b)) return rpcSigner.wua(timestamp, appKey, env);
        return "";
    }

    /** 用同一签名后端为设备令牌签名；无能力时返回空串，由调用方省略字段。 */
    public String deviceTokenSign(String key, Map<String, String> params, String requestedBackend) {
        if (key == null || key.isEmpty() || params == null || params.isEmpty()) return "";
        String b = normalize(requestedBackend);
        if ("rpc".equals(b)) return rpcSigner.deviceTokenSign(key, params);
        if ("unidbg".equals(b) && unidbgSigner != null) return unidbgSigner.deviceTokenSign(key, params);
        return "";
    }

    /** 仅 unidbg 需要：在 WUA 前预置设备身份，避免 native 先以空身份初始化。 */
    public void prepare(String requested, SignContext ctx) {
        String b = normalize(requested);
        if ("unidbg".equals(b) && unidbgSigner != null) unidbgSigner.prepare(ctx);
    }

    /** Local signer status; UMID initialization happens in prepare(), outside this method. */
    public Map<String, Object> nativeUmidStatus(String requested) {
        String b = normalize(requested);
        if (!"unidbg".equals(b) || unidbgSigner == null) {
            return java.util.Collections.<String, Object>singletonMap("available", false);
        }
        Map<String, Object> status = new java.util.LinkedHashMap<String, Object>();
        status.put("available", true);
        status.putAll(unidbgSigner.nativeUmidStatus());
        return status;
    }

    public String rpDeviceInfo(String requested, String model, String brand, String osVersion) {
        String b = normalize(requested);
        return "unidbg".equals(b) && unidbgSigner != null
                ? unidbgSigner.rpDeviceInfo(model, brand, osVersion) : null;
    }

    public String nativeUmt(String requested) {
        String b = normalize(requested);
        return "unidbg".equals(b) && unidbgSigner != null ? unidbgSigner.nativeUmt() : null;
    }

    public String backendName(String requested) {
        return normalize(requested);
    }

    /** unidbg 后端依赖 H5 token 握手（app 模式引导 Cookie） */
    public boolean needsToken(String requested) {
        return "unidbg".equals(normalize(requested));
    }

    public List<String> availableBackends() {
        List<String> l = new ArrayList<String>();
        l.add("rpc");
        // unidbg 仅在 taobaoVM bean 就绪（unidbg.enabled=true）时实际可用。
        if (unidbgSigner != null) {
            l.add("unidbg");
        }
        return l;
    }

    private String normalize(String b) {
        String x = (b == null || b.trim().isEmpty()) ? defaultBackend : b.trim();
        x = x.toLowerCase(Locale.ROOT);
        if (!"unidbg".equals(x) && !"rpc".equals(x)) {
            throw new IllegalArgumentException("不支持的签名后端: " + x + "（仅支持 unidbg / rpc）");
        }
        return x;
    }
}

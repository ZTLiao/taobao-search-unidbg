package com.taobao.search.sign;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.stereotype.Component;

import com.taobao.search.login.LoginChainTrace;

import java.util.Map;

/**
 * 真实 unidbg 签名后端：模拟 libsgmainso-6.8.260901（SecurityGuard）。
 *
 * 实测链路：JNI_OnLoad(RegisterNatives->JNICLibrary.doCommandNative)
 *   -> init 链 10102/10101/10103/10104
 *   -> 签名命令 70102 -> {x-sign, x-mini-wua, x-sgext, x-umt}
 *
 * 这些头按 App(MTOP RPC) 协议透传给网关；H5 协议仍由 H5MtopSigner 用 _m_h5_tk 计算 MD5 sign。
 */
@Component
@ConditionalOnBean(name = "taobaoVM")
public class UnidbgMtopSigner implements MtopSigner {

    private static final Logger log = LoggerFactory.getLogger(UnidbgMtopSigner.class);

    @Value("${mtop.app-version:10.69.10}")
    private String appVersion;

    /**
     * native UMID 初始化（22303/22301/22302 链）。
     *
     * 文档 docs/XSGEXT_ANALYSIS.md §7 已证伪旧担忧「UMID 线程破坏 20102 WUA」：
     * 该链之后的 WUA 仍产出 len=157、FKr2_ 前缀完整结果，且 x-sgext 稳定多出
     * type=10/id=00 字段（raw 298B -> 338B）。id=00 是登录网关指纹的组成部分，
     * 因此生产默认开启；如需 A/B 对照可用 -Dlogin.umid-native-init=false 关闭。
     */
    @Value("${login.umid-native-init:true}")
    private boolean nativeUmidInit;

    private volatile SecurityGuardEngine engine;
    private volatile boolean nativeUmidAttempted;
    private volatile String nativeUmt;
    private volatile SignContext nativeContext;
    private volatile boolean nativeTokenWasUtdidFallback;
    private volatile String lastSgextDiagnostics;

    /** Read-only snapshot: do not create an engine or run a signature from health checks. */
    public Map<String, Object> sgextStatus() {
        Map<String, Object> status = new java.util.LinkedHashMap<>();
        SecurityGuardEngine current = engine;
        status.put("engineCreated", current != null);
        if (current != null) status.put("initialization", current.initializationStatus());
        String snapshot = lastSgextDiagnostics;
        status.put("lastOutput", snapshot == null ? null : com.alibaba.fastjson.JSON.parseObject(snapshot));
        status.put("sourceVerified", false);
        return status;
    }

    private SecurityGuardEngine engine() {
        if (engine == null) {
            synchronized (this) {
                if (engine == null) {
                    engine = SecurityGuardEngine.getInstance(
                            SgPaths.soPath(),
                            SgPaths.officialApk(),
                            SgPaths.mainZipPath(),
                            SgPaths.totemPath(),
                            com.taobao.search.config.TaobaoConstants.APP_KEY,
                            System.getProperty("sg.app-version",
                                    appVersion),
                            false);
                }
            }
        }
        return engine;
    }

    @Override
    public String backend() {
        return "unidbg";
    }

    /** WUA 之前先写入同一设备身份；否则 20102 会抢先初始化出全零 x-umt。 */
    public synchronized void prepare(SignContext ctx) {
        // 在 SO 构造/JNI_OnLoad 前配置，不能等 engine() 创建结束后才设置身份。
        com.taobao.search.jni.TaobaoJni.configureDevice(ctx.getUtdid(), "com.taobao.taobao",
                System.getProperty("sg.app-version", appVersion), System.getProperty("sg.android-id", ""));
        SecurityGuardEngine e = engine();
        e.configure(ctx);
        nativeContext = ctx;
        if (nativeUmidInit && !nativeUmidAttempted) {
            nativeUmidAttempted = true;
            String candidate = e.initUmidAndGetToken(0, "ynuf.aliapp.org");
            nativeTokenWasUtdidFallback = candidate != null
                    && candidate.trim().equals(ctx.getUtdid());
            if (candidate != null && !candidate.trim().isEmpty() && !candidate.matches("0+")
                    && !nativeTokenWasUtdidFallback) {
                nativeUmt = candidate.trim();
                log.info("本地 SG native UMID 初始化成功 tokenLen={}", nativeUmt.length());
            } else {
                log.warn("本地 SG UMID 初始化未产出独立有效 token{}；若 70102 x-umt 不匹配，本请求会在发网关前被拒绝",
                        nativeTokenWasUtdidFallback ? "（22302 返回值等于 UTDID，判定为回退）" : "");
            }
        }
        if (nativeUmt != null) ctx.withUmt(nativeUmt);
        LoginChainTrace.step("native-prepare", LoginChainTrace.fieldsOf(
                "utdidLen", LoginChainTrace.length(ctx.getUtdid()),
                "deviceIdLen", LoginChainTrace.length(ctx.getDeviceId()),
                "umtLen", LoginChainTrace.length(ctx.getUmt()),
                "nativeUmidAttempted", nativeUmidAttempted,
                "nativeTokenLength", nativeUmt == null ? 0 : nativeUmt.length(),
                "tokenEqualsUtdid", nativeTokenWasUtdidFallback));
    }

    public Map<String, Object> nativeUmidStatus() {
        Map<String, Object> status = new java.util.LinkedHashMap<String, Object>();
        status.put("attempted", nativeUmidAttempted);
        status.put("nativeTokenAvailable", nativeUmt != null);
        status.put("nativeTokenLength", nativeUmt == null ? 0 : nativeUmt.length());
        status.put("source", nativeUmt == null ? "none" : "securityguard-22302");
        status.put("tokenEqualsConfiguredUtdid", nativeTokenWasUtdidFallback);
        status.put("equalsConfiguredUtdid", nativeUmt != null && nativeContext != null
                && nativeUmt.equals(nativeContext.getUtdid()));
        if (nativeUmt != null && nativeContext != null) {
            try {
                Map<String, String> probe = engine().sign(
                        "mtop.taobao.login.nativeUmidProbe", "1.0",
                        "{\"probe\":true}", "r_local_probe", System.currentTimeMillis() / 1000,
                        nativeContext);
                String signedUmt = probe.get("x-umt");
                status.put("local70102Ran", !probe.isEmpty());
                status.put("local70102XUmtMatchesNativeToken", nativeUmt.equals(signedUmt));
                status.put("local70102XSignLength", probe.get("x-sign") == null ? 0 : probe.get("x-sign").length());
                status.put("local70102NoNetwork", true);
            } catch (Throwable t) {
                status.put("local70102Ran", false);
                status.put("local70102Error", t.getClass().getSimpleName());
                status.put("local70102NoNetwork", true);
            }
        } else {
            status.put("local70102Ran", false);
            status.put("local70102NoNetwork", true);
        }
        return status;
    }

    public String nativeUmt() { return nativeUmt; }

    /** RPSDK.getDeviceInfo：服务端等价实现，返回完整 JSON 字符串。 */
    public String rpDeviceInfo(String model, String brand, String osVersion) {
        return engine().rpDeviceInfo(model, brand, osVersion);
    }

    /** 登录 SDK 的 WUA：与 x-sign 共用同一个 SG 引擎实例，保证设备态同源。 */
    @Override
    public String wua(String timestamp, String appKey, int env) {
        return engine().getWua(timestamp, appKey, env);
    }

    @Override
    public Map<String, String> sign(String api, String version, String appKey, long t, String data) {
        // 无上下文时退化为兼容模式（仅链路自检用，生产请走带 SignContext 的重载）
        return sign(api, version, appKey, t, data, null, null,
                new SignContext("", "", "", "", "", "", "27", "", ""));
    }

    @Override
    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String token, String cookie, SignContext ctx) {
        SignContext c = ctx == null
                ? new SignContext("", "", "", "", "", "", "27", "", "") : ctx;
        LongWuaState longState = LongWuaState.fromSystemProperty();
        // 长 wua 同源态下 x-umt / form.umt / data.riskControlInfo.umidToken 必须统一取
        // 同源设备画像 umt（state40 内嵌的 24B umt）；22302 UMID 派生的 nativeUmt 是
        // 32 位 hex 会话态，采纳它会让 x-sign 内嵌 40B state 块与设备态脱节。
        if (longState == null && nativeUmt != null) c.withUmt(nativeUmt);
        String requestId = c.getRequestId() == null || c.getRequestId().trim().isEmpty()
                ? "r_" + t : c.getRequestId();
        Map<String, String> headers = engine().sign(api, version, data, requestId, t, c);
        if (headers.isEmpty()) {
            throw new IllegalStateException("unidbg 70102 签名返回空，请查看探针日志");
        }
        Map<String, String> result = new java.util.LinkedHashMap<String, String>(headers);
        if (longState != null) {
            result.put("umt", longState.getXUmt());
            result.put("x-umt", longState.getXUmt());
            result.put("_umt_source", "long-wua-coherent");
        } else if (nativeUmt != null) {
            result.put("umt", nativeUmt);
            // 22302 已由 SVC 返回服务端派生/受控 token；70102 的原始输出仍可能是 UTDID。
            result.put("x-umt", nativeUmt);
        } else if (c.getUmt() != null && !c.getUmt().trim().isEmpty()) {
            // Native 未产出独立 UMID（当前会退化为 UTDID）。使用画像固定 token 统一
            // x-umt/form/header；标注来源，避免把它说成 native 验签通过。
            result.put("x-umt", c.getUmt());
            result.put("umt", c.getUmt());
            result.put("_umt_source", "profile-fallback");
        }
        if (!result.containsKey("_umt_source")) result.put("_umt_source", "native");
        Map<String, Object> sgext = SgextDiagnostics.inspect(headers.get("x-sgext"));
        result.put("_sgext_status", String.valueOf(sgext.get("status")));
        result.put("_sgext_diagnostics", com.alibaba.fastjson.JSON.toJSONString(sgext));
        lastSgextDiagnostics = result.get("_sgext_diagnostics");
        Map<String, Object> health = SignHealth.check(result);
        result.put("_sign_health", String.valueOf(health.get("reason")));
        if (Boolean.getBoolean("sg.dump.sign")) {
            try {
                java.util.Map<String, Object> dbg = new java.util.LinkedHashMap<String, Object>(result);
                dbg.put("_api", api);
                dbg.put("_t", t);
                dbg.put("_data", data);
                dbg.put("_payload_tail", c.buildInput("21646297", "", t, api, version));
                java.nio.file.Files.write(java.nio.file.Paths.get("target/spring-sign-last.json"),
                        com.alibaba.fastjson.JSON.toJSONString(dbg, true).getBytes("UTF-8"));
            } catch (Exception ignored) { }
        }
        if (!Boolean.TRUE.equals(health.get("healthy"))) {
            log.warn("unidbg 产出非法 native 签名 reason={} x-sign.len={} x-sign.head={} —— {}",
                    health.get("reason"), result.get("x-sign") == null ? 0 : result.get("x-sign").length(),
                    result.get("x-sign") == null ? "" : result.get("x-sign").substring(0, Math.min(24, result.get("x-sign").length())),
                    health.get("hint"));
        }
        log.info("unidbg 签名完成 api={} utdid.len={} deviceId.len={} x-sign.len={} sgext.len={} wua.len={}",
                api, c.getUtdid().length(), c.getDeviceId().length(),
                result.getOrDefault("x-sign", "").length(),
                result.getOrDefault("x-sgext", "").length(),
                result.getOrDefault("x-mini-wua", "").length());
        // 诊断开关：把当次 70102 产出的 x-sgext 落盘，供 tools/decode_sgext.py 看字段表。
        if (Boolean.getBoolean("sg.dump.sgext") && result.get("x-sgext") != null) {
            try {
                java.nio.file.Files.write(java.nio.file.Paths.get("target/unidbg-sgext-current.bin"),
                        java.util.Base64.getDecoder().decode(result.get("x-sgext")));
            } catch (Exception e) {
                log.warn("x-sgext 落盘失败: {}", e.getMessage());
            }
        }
        LoginChainTrace.step("native-70102", LoginChainTrace.fieldsOf(
                "api", api, "requestId", requestId,
                "xSignLen", LoginChainTrace.length(result.get("x-sign")),
                "sgextLen", LoginChainTrace.length(result.get("x-sgext")),
                "miniWuaLen", LoginChainTrace.length(result.get("x-mini-wua")),
                "xUmtLen", LoginChainTrace.length(result.get("x-umt")),
                "umtSource", String.valueOf(result.get("_umt_source")),
                "health", String.valueOf(result.get("_sign_health"))));
        return result;
    }
}

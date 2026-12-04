package com.taobao.search.sign;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * 真实 unidbg 签名后端：模拟 libsgmainso-6.8.261102（SecurityGuard）。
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

    /**
     * 真机 umid 设备 token（与 HTTP 头 umt 同源）。
     * unidbg 内 SG 读不到本地 token 时 x-umt 会返回全零 24 位——这是最明显的
     * 「非真机」特征（服务端能直接从 x-umt 全零判定模拟环境）。此处用配置的
     * 真机 umt 覆盖 x-umt，使签名结果头与 HTTP umt 头一致。
     */
    @Value("${mtop.umt:}")
    private String deviceUmt;

    @Value("${mtop.app-version:10.69.10}")
    private String appVersion;

    /** UMID 模拟器：pinned/derived/remote 三种来源，优先于静态配置值。 */
    @Autowired(required = false)
    private UmidTokenSimulator umidSimulator;

    private volatile SecurityGuardEngine engine;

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
    public void prepare(SignContext ctx) {
        // 在 SO 构造/JNI_OnLoad 前配置，不能等 engine() 创建结束后才设置身份。
        com.taobao.search.jni.TaobaoJni.configureDevice(ctx.getUtdid(), "com.taobao.taobao",
                System.getProperty("sg.app-version", appVersion), System.getProperty("sg.android-id", ""));
        engine().configure(ctx);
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
        Map<String, String> headers = engine().sign(api, version, data, "r_" + t, t, c);
        if (headers.isEmpty()) {
            throw new IllegalStateException("unidbg 70102 签名返回空，请查看探针日志");
        }
        Map<String, String> result = new HashMap<String, String>(headers);
        // 消除 x-umt 全零特征：SG 在无本地 token 时产出 0000...0000，
        // 用真机 umt 覆盖，保证 x-umt 头 == umt 头（真机二者同源）。
        String effectiveUmt = umidSimulator != null && umidSimulator.token() != null
                ? umidSimulator.token() : deviceUmt;
        if (effectiveUmt != null && !effectiveUmt.trim().isEmpty()) {
            String xUmt = result.get("x-umt");
            // 70102 无 UMID 本地态时会退化为 utdid 或全零；统一覆盖成配置/模拟器 umt，
            // 保证 x-umt、form umt、riskControlInfo.umidToken 三处同源。
            result.put("x-umt", effectiveUmt.trim());
            log.debug("x-umt 已由 UMID 模拟器统一为 umt source={} len={} native={}",
                    umidSimulator == null ? "config" : umidSimulator.status().get("source"),
                    effectiveUmt.trim().length(), xUmt == null ? "null" : xUmt.length());
        }
        // 关键：x-sign 是 native 用「未初始化的 UMID token」参与哈希算出来的，
        // 事后只换 x-umt 头无法修复 x-sign（HOOK_GUIDE §28.4/28.5 实测）。
        // 在这里显式标出健康结论，交给 SignerRouter 决定拒绝还是透传诊断。
        Map<String, Object> health = SignHealth.check(result);
        result.put("_sign_health", String.valueOf(health.get("reason")));
        if (!Boolean.TRUE.equals(health.get("healthy"))) {
            log.warn("unidbg 产出非法 native 签名 reason={} —— {}",
                    health.get("reason"), health.get("hint"));
        }
        log.info("unidbg 签名完成 api={} utdid.len={} deviceId.len={} x-sign.len={} sgext.len={} wua.len={}",
                api, c.getUtdid().length(), c.getDeviceId().length(),
                result.getOrDefault("x-sign", "").length(),
                result.getOrDefault("x-sgext", "").length(),
                result.getOrDefault("x-mini-wua", "").length());
        return result;
    }
}

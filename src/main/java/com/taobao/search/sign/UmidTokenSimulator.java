package com.taobao.search.sign;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * UMID token 获取链路的 Java 侧模拟器。
 *
 * 按淘宝 10.69 smali 还原的链路：
 *   tb/n9f.u(appKey, authCode)
 *     -> SecurityGuardManager.getUMIDComp()
 *     -> IUMIDComponent.initUMID(appKey, env, authCode, listener)
 *     -> tb/n9f$a.onUMIDInitFinishedEx(token, resultCode)
 *          resultCode == 200 时写 tb/inx.m(instanceId, "umt", token)
 *     -> InnerProtocolParamBuilderImpl: native securityFactors["x-umt"] -> umt
 *     -> InnerNetworkConverter: umt -> HTTP header "x-umt"
 *
 * 真机上 token 由 libsgmain 的 UMID 组件产出，Java 层只负责缓存和搬运。
 * 本类只模拟「初始化成功回调 -> XState 缓存 -> 后续读取」这段生命周期，
 * 不模拟 native 私钥算法；pinned 模式使用真机抓取值，derived 模式仅生成
 * 与真机同形态（32 字符 base64）的确定性占位值，不能过服务端签名校验。
 */
@Component
public class UmidTokenSimulator {

    private static final Logger log = LoggerFactory.getLogger(UmidTokenSimulator.class);

    /** 真机 IUMIDInitListenerEx 成功码：smali 中判断 resultCode == 0xc8。 */
    public static final int INIT_SUCCESS = 200;

    public static final String MODE_PINNED = "pinned";
    public static final String MODE_DERIVED = "derived";

    @Value("${umid.sim.enabled:true}")
    private boolean enabled = true;

    /** pinned=使用真机抓取值；derived=按设备种子确定性派生（仅链路模拟，网关不认可）。 */
    @Value("${umid.sim.mode:pinned}")
    private String mode = MODE_PINNED;

    /** pinned 模式使用的 token；留空时回退到 ${mtop.umt}。 */
    @Value("${umid.sim.token:}")
    private String pinnedToken = "";

    /** umid.sim.token 留空时回退到 mtop.umt（Spring 对空字符串不会走嵌套默认值）。 */
    @Value("${mtop.umt:}")
    private String configuredUmt = "";

    @Value("${umid.sim.app-key:${mtop.app-key:21646297}}")
    private String appKey = "21646297";

    /** 0=ONLINE，与 IUMIDComponent.ENVIRONMENT_ONLINE 对齐。 */
    @Value("${umid.sim.env:0}")
    private int env = 0;

    @Value("${umid.sim.auth-code:}")
    private String authCode = "";

    /** 对应 tb/n9f$a 里的 instanceId（MtopConfig.instanceId）。 */
    @Value("${umid.sim.instance-id:mtop}")
    private String instanceId = "mtop";

    /** 模拟 tb/inx 的 XState：key -> token。 */
    private final ConcurrentHashMap<String, String> xState = new ConcurrentHashMap<String, String>();

    private volatile String token;
    private volatile String source = "none";
    private volatile boolean initialized;

    @PostConstruct
    public void afterPropertiesSet() {
        if (!enabled) {
            source = "disabled";
            log.info("[UMID-SIM] disabled, 保持现有 mtop.umt 行为");
        } else {
            String pinned = notBlank(pinnedToken) ? pinnedToken : configuredUmt;
            log.info("[UMID-SIM] enabled mode={} instance={} pinnedLen={}",
                    mode, instanceId, pinned == null ? 0 : pinned.trim().length());
        }
    }

    /**
     * 模拟 tb/n9f.u() -> IUMIDComponent.initUMID() -> 成功回调写 XState。
     * 设备参数参与 derived 种子，保证同一套设备画像得到同一个 token，不会每请求漂移。
     */
    public String init(String appKeyOverride, int envOverride, String authCodeOverride,
                       String instanceOverride, String utdid, String deviceId, String ttid) {
        if (!enabled) return token;

        String kAppKey = notBlank(appKeyOverride) ? appKeyOverride.trim() : appKey;
        int kEnv = envOverride;
        String kAuth = authCodeOverride == null ? authCode : authCodeOverride.trim();
        String kInstance = notBlank(instanceOverride) ? instanceOverride.trim() : instanceId;

        String candidate;
        String candidateSource;
        String pinned = notBlank(pinnedToken) ? pinnedToken : configuredUmt;
        if (MODE_PINNED.equalsIgnoreCase(mode) && notBlank(pinned)) {
            candidate = pinned.trim();
            candidateSource = "pinned";
        } else {
            candidate = derive(kAppKey, kEnv, kAuth, kInstance, utdid, deviceId, ttid);
            candidateSource = "derived";
        }

        this.instanceId = kInstance;
        if (onUMIDInitFinishedEx(candidate, INIT_SUCCESS)) {
            this.source = candidateSource;
            log.info("[UMID-SIM] initUMID success source={} tokenLen={} key={}",
                    candidateSource, candidate.length(), xStateKey(kInstance));
        }
        return token;
    }

    /** 模拟 tb/n9f$a.onUMIDInitFinishedEx(String token, int resultCode)。 */
    public boolean onUMIDInitFinishedEx(String callbackToken, int resultCode) {
        if (resultCode != INIT_SUCCESS) {
            log.warn("[UMID-SIM] initUMID failed resultCode={}，不写入 umt", resultCode);
            return false;
        }
        if (!notBlank(callbackToken)) {
            log.warn("[UMID-SIM] initUMID 成功但 token 为空，不写入 umt");
            return false;
        }
        String v = callbackToken.trim();
        xState.put(xStateKey(instanceId), v);
        token = v;
        initialized = true;
        return true;
    }

    /** 真机 RPC 同步设备态时调用：等价于 native 回调把真实 umt 交给 XState。 */
    public void adoptRemoteUmt(String remoteUmt) {
        if (!enabled || !notBlank(remoteUmt)) return;
        String v = remoteUmt.trim();
        xState.put(xStateKey(instanceId), v);
        token = v;
        source = "remote";
        initialized = true;
        log.info("[UMID-SIM] adoptRemoteUmt tokenLen={}", v.length());
    }

    /** 当前生效 token（未初始化返回 null，调用方应回退配置值）。 */
    public String token() {
        return token;
    }

    /** 模拟从 XState 读取 instanceId:umt。 */
    public String fromXState(String instanceOverride) {
        return xState.get(xStateKey(notBlank(instanceOverride) ? instanceOverride : instanceId));
    }

    /** 模拟「清除淘宝数据」：XState 和内存 token 一起清空。 */
    public void clear() {
        xState.clear();
        token = null;
        source = initialized ? "cleared" : "none";
        initialized = false;
        log.info("[UMID-SIM] XState cleared");
    }

    public Map<String, String> status() {
        Map<String, String> s = new LinkedHashMap<String, String>();
        s.put("enabled", String.valueOf(enabled));
        s.put("mode", mode);
        s.put("initialized", String.valueOf(initialized));
        s.put("source", source);
        s.put("tokenLen", token == null ? "0" : String.valueOf(token.length()));
        s.put("xstateKeys", String.valueOf(xState.size()));
        return s;
    }

    /** public 便于测试/运维显式注入，生产由 @Value 赋值。 */
    public void configure(boolean enabled, String mode, String pinnedToken, String appKey,
                          int env, String authCode, String instanceId) {
        this.enabled = enabled;
        this.mode = mode;
        this.pinnedToken = pinnedToken;
        this.appKey = appKey;
        this.env = env;
        this.authCode = authCode;
        this.instanceId = notBlank(instanceId) ? instanceId : "mtop";
    }

    private String xStateKey(String instance) {
        return (notBlank(instance) ? instance.trim() : "mtop") + ":umt";
    }

    /**
     * 仅生成与真机同形态的确定性 token（24 字节 -> base64 取前 32 位）。
     * 注意：这不是 SG/UMID 的真实算法，不用于欺骗服务端，只用于本地链路模拟。
     */
    private String derive(String appKey, int env, String authCode, String instance,
                          String utdid, String deviceId, String ttid) {
        StringBuilder sb = new StringBuilder();
        sb.append(appKey).append('|')
                .append(env).append('|')
                .append(nz(authCode)).append('|')
                .append(nz(instance)).append('|')
                .append(nz(utdid)).append('|')
                .append(nz(deviceId)).append('|')
                .append(nz(ttid));
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sb.toString().getBytes("UTF-8"));
            return Base64.getEncoder().encodeToString(Arrays.copyOf(digest, 24)).substring(0, 32);
        } catch (Exception e) {
            throw new IllegalStateException("UMID derived token 生成失败", e);
        }
    }

    private static boolean notBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}

package com.taobao.search.service;

import com.taobao.search.config.DeviceProfileService;
import com.taobao.search.login.RealDeviceProfile;
import com.taobao.search.sign.UmidTokenSimulator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

/**
 * 模拟人类操作请求：真实 UA、设备指纹、请求头、时间戳与随机抖动。
 * 这些字段对应 smali 里 ImageSearchMtopUtil.h() / InnerProtocolParamBuilderImpl 注入的公共参数。
 *
 * 设备身份三要素（务必与 native 签名 payload 保持严格一致，否则网关判 FAIL_SYS_ILLEGAL_SIGN）：
 *   - utdid    : 24 位（真机如 XcZJFF61gMADAep76BgfX2AD），对应 x-utdid 头
 *   - deviceId : 44 位（真机如 AiN8kvbdEkyD1P3CqFhYct1a7PmMab5dj804e192TcrV），对应 x-devid
 *   - sid      : 32 位会话 id（登录后才有；未登录留空），对应 x-sid
 *
 * 这些在真机上是设备级固定值。token/sign 与设备绑定，若每次请求都换 utdid
 * 会破坏会话一致性并触发风控，因此这里提供「会话级稳定」身份，仅显式 rotate 才更换。
 */
@Component
public class HumanBehaviorSimulator {

    /**
     * 回退 UA 池：仅在画像缺失时使用。三个变体统一为 Pixel 2 / Android 8.1.0 /
     * OPM1.171019.011（与 device.profile、fork 的 AndroidEnvironment 同源），
     * 避免流转到 User-Agent 头的 Android 13/12、Pixel 7/SM-G9910/iPhone 标识。
     */
    private static final String[] UAS = {
            "Mozilla/5.0 (Linux; Android 8.1.0; Pixel 2 Build/OPM1.171019.011; wv) AppleWebKit/537.36 "
                    + "(KHTML, like Gecko) Version/4.0 Chrome/64.0.3282.137 Mobile Safari/537.36 TaobaoAndroid/10.69.10",
            "Mozilla/5.0 (Linux; Android 8.1.0; Pixel 2 Build/OPM1.171019.011; wv) AppleWebKit/537.36 "
                    + "(KHTML, like Gecko) Version/4.0 Chrome/66.0.3359.126 Mobile Safari/537.36 TaobaoAndroid/10.69.10",
            "Mozilla/5.0 (Linux; Android 8.1.0; Pixel 2 Build/OPM1.171019.011; wv) AppleWebKit/537.36 "
                    + "(KHTML, like Gecko) Version/4.0 Chrome/68.0.3440.91 Mobile Safari/537.36 TaobaoAndroid/10.69.10"
    };

    /** BYO：可注入自持的合法设备身份（真机抓包值），留空则自动生成 */
    @Value("${mtop.utdid:}")
    private String injectedUtdid;
    @Value("${mtop.device-id:}")
    private String injectedDeviceId;
    @Value("${mtop.lat:}")
    private String injectedLat;
    @Value("${mtop.lng:}")
    private String injectedLng;
    /** BYO：真机 umt（umid 设备指纹，base64，随设备固定；未注入则生成占位） */
    @Value("${mtop.umt:}")
    private String injectedUmt;
    /** BYO：真机 x-app-conf-v（真机为 0） */
    @Value("${mtop.app-conf-v:0}")
    private String injectedAppConfV;

    /** UMID 初始化链路模拟器：initUMID 成功回调 -> XState umt */
    @Autowired(required = false)
    private UmidTokenSimulator umidSimulator;

    /** 模拟设备画像唯一入口；mtop.* 仅作无画像时的回退。 */
    @Autowired(required = false)
    private DeviceProfileService deviceProfile;

    @Value("${umid.sim.app-key:${mtop.app-key:21646297}}")
    private String umidAppKey = "21646297";
    @Value("${umid.sim.env:0}")
    private int umidEnv;
    @Value("${umid.sim.auth-code:}")
    private String umidAuthCode = "";
    @Value("${umid.sim.instance-id:mtop}")
    private String umidInstanceId = "mtop";

    private volatile String sessionUtdid;
    private volatile String sessionDeviceId;
    private volatile String sessionSid;
    private volatile String sessionLat;
    private volatile String sessionLng;
    private volatile String sessionUmt;
    private volatile String sessionAppConfV;
    /** 真机 ttid（RPC 同步），null 表示未同步、回退到配置值 */
    private volatile String sessionTtid;
    /** 真机 UA（RPC 同步），null 表示未同步、回退到模拟器占位 UA */
    private volatile String sessionAppUa;
    private volatile String sessionUa = UAS[ThreadLocalRandom.current().nextInt(UAS.length)];

    @javax.annotation.PostConstruct
    public void init() {
        RealDeviceProfile p = deviceProfile == null ? null : deviceProfile.get();
        sessionUtdid = notEmpty(injectedUtdid) ? injectedUtdid.trim()
                : p != null && notEmpty(p.utdid) ? p.utdid.trim() : generateUtdid();
        sessionDeviceId = notEmpty(injectedDeviceId) ? injectedDeviceId.trim()
                : p != null && notEmpty(p.deviceId) ? p.deviceId.trim() : generateDeviceId();
        sessionSid = "";
        sessionLat = injectedLat == null ? "" : injectedLat.trim();
        sessionLng = injectedLng == null ? "" : injectedLng.trim();
        sessionUmt = notEmpty(injectedUmt) ? injectedUmt.trim()
                : p != null && notEmpty(p.umt) ? p.umt.trim() : generateUmt();
        // 按真机链路模拟 IUMIDComponent.initUMID()：成功后由回调写入 XState umt。
        // RPC 同步设备态时会再调用 adoptRemoteUmt() 覆盖为真机真实值。
        sessionUmt = initUmidToken(sessionUmt);
        sessionAppConfV = notEmpty(injectedAppConfV) ? injectedAppConfV.trim() : "0";
        if (p != null && notEmpty(p.ttid)) sessionTtid = p.ttid.trim();
    }

    /** 会话级稳定 utdid（24 位；签名 payload 与 x-utdid 头必须共用此值） */
    public String sessionUtdid() { return sessionUtdid; }

    /** 会话级稳定 deviceId（44 位；签名 payload 与 x-devid 头必须共用此值） */
    public String sessionDeviceId() { return sessionDeviceId; }

    /** 会话级 sid（32 位，未登录为空；签名 payload 与 x-sid 头必须共用此值） */
    public String sessionSid() { return sessionSid == null ? "" : sessionSid; }

    /** 经纬度（参与 native INPUT 段11/12；真机通常为定位值，可 BYO 注入） */
    public String sessionLat() { return sessionLat == null ? "" : sessionLat; }
    public String sessionLng() { return sessionLng == null ? "" : sessionLng; }

    /** umid 设备指纹（真机 base64 值，随设备固定；作为 form 的 umt 与 x-umt 头共用） */
    public String sessionUmt() { return sessionUmt == null ? "" : sessionUmt; }

    /** x-app-conf-v（真机 10.69.10 为 0） */
    public String sessionAppConfV() { return sessionAppConfV == null ? "0" : sessionAppConfV; }

    /**
     * 8 位随机 traceId（真机 x-c-traceid / x-falco-id 形态，如 7fKhyLJS）。
     * 之前用 utdid+t 是错的——真机是一次请求一随机，且 falco 与 trace 同值。
     */
    public String traceId() {
        byte[] b = new byte[6];
        ThreadLocalRandom.current().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /**
     * 真机 mtopsdk UA（含机型），app 协议必须使用此形态。
     * 默认 UA 用量产真机画像，绝不能含 sdk_gphone / emulator / x86 等模拟器标识 ——
     * 这些是 bixi/TMD 在 HTTP 头层判定「非真机」（wh_ttid=pc）的直接特征。
     * 接了真机 frida bridge 时 adoptRemoteDevice() 会用 RPC 同步的 UA 覆盖本默认值。
     */
    public String appUa() {
        if (notEmpty(sessionAppUa)) return sessionAppUa;
        if (deviceProfile != null) {
            String ua = deviceProfile.appUa();
            if (notEmpty(ua)) return ua;
        }
        return "MTOPSDK/3.1.1.7 (Android;8.1.0;google;Pixel 2) DeviceType(Phone)";
    }

    public String randomUtdid() { return generateUtdid(); }
    public String randomDeviceId() { return generateDeviceId(); }

    /**
     * 采用真机 RPC 签名服务回传的设备身份。
     * 真机四头内嵌设备运行时特征，若 HTTP 头仍用随机 utdid/deviceId，
     * 服务端会判定签名与请求不一致；同步后签名与 x-utdid/x-devid/x-umt 全部同源。
     */
    public void adoptRemoteDevice(String utdid, String deviceId, String sid, String umt, String ttid) {
        if (notEmpty(utdid)) sessionUtdid = utdid.trim();
        if (notEmpty(deviceId)) sessionDeviceId = deviceId.trim();
        if (sid != null) sessionSid = sid.trim();
        if (notEmpty(umt)) {
            sessionUmt = umt.trim();
            // 真机 RPC 回传的 umt 等同于 native 回调成功后的 token，同步进模拟器缓存，
            // 保证 x-umt 头、form umt 与签名上下文始终同源。
            if (umidSimulator != null) umidSimulator.adoptRemoteUmt(sessionUmt);
        }
        // ttid 必须同步：签名 INPUT 第9段、form ttid、搜索 data.ttid 三处必须同源。
        // 之前不同步导致「真机签名用 10.69 ttid，data 用旧 10.28 ttid」，服务端判定协议不一致。
        if (notEmpty(ttid)) sessionTtid = ttid.trim();
        if (notEmpty(ttid)) {
            // ttid 只说明渠道/版本；设备 UA 仍应以模拟画像为准，避免被真机机型覆盖。
            String ua = deviceProfile == null ? "" : deviceProfile.appUa();
            sessionAppUa = notEmpty(ua) ? ua
                    : "MTOPSDK/3.1.1.7 (Android;8.1.0;google;Pixel 2) DeviceType(Phone)";
        }
    }

    /** 有效 ttid：RPC 同步到真机值则优先，否则用配置值 */
    public String effectiveTtid(String configTtid) {
        return notEmpty(sessionTtid) ? sessionTtid : configTtid;
    }

    /** 显式轮换设备身份（会作废当前 token，需重新握手） */
    public void rotate() {
        sessionUtdid = generateUtdid();
        sessionDeviceId = generateDeviceId();
        sessionUmt = generateUmt();
        if (umidSimulator != null) {
            // 模拟清掉淘宝数据后重新 initUMID：pinned 模式仍取真机快照，derived 模式按新设备种子重算。
            umidSimulator.clear();
            sessionUmt = initUmidToken(sessionUmt);
        }
        sessionUa = UAS[ThreadLocalRandom.current().nextInt(UAS.length)];
    }

    /** 显式重新 initUMID（模拟 App 冷启动/重新初始化），不改变 utdid/deviceId。 */
    public String reinitUmid() {
        sessionUmt = initUmidToken(sessionUmt);
        return sessionUmt;
    }

    /** 显式清空 UMID 缓存（模拟清除淘宝数据），之后需 reinitUmid 才会重新产出 token。 */
    public void clearUmid() {
        if (umidSimulator != null) umidSimulator.clear();
        sessionUmt = "";
    }

    /** 调用 UMID 模拟器完成 initUMID，并把结果作为会话 umt。 */
    private String initUmidToken(String fallback) {
        if (umidSimulator == null) return fallback;
        String simulated = umidSimulator.init(umidAppKey, umidEnv, umidAuthCode, umidInstanceId,
                sessionUtdid, sessionDeviceId, sessionTtid);
        return notEmpty(simulated) ? simulated : fallback;
    }

    /** 32 字符 base64 占位 umt（真机形如 WiUB/mFLPG4qQgKiATYHzKeUIk+Xea2m，24 字节） */
    private String generateUmt() {
        byte[] b = new byte[24];
        ThreadLocalRandom.current().nextBytes(b);
        return Base64.getEncoder().encodeToString(b).substring(0, 32);
    }

    /** 18 字节 -> 24 位 base64url，与真机 utdid 长度一致 */
    private String generateUtdid() {
        byte[] b = new byte[18];
        ThreadLocalRandom.current().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** 33 字节 -> 44 位 base64url，与真机 deviceId 长度一致 */
    private String generateDeviceId() {
        byte[] b = new byte[33];
        ThreadLocalRandom.current().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** 模拟人类请求头（UA 会话内稳定，避免指纹漂移） */
    public Map<String, String> headers(String ttid, String utdid) {
        Map<String, String> h = new LinkedHashMap<String, String>();
        h.put("User-Agent", sessionUa);
        h.put("Accept", "application/json");
        h.put("Accept-Language", "zh-CN,zh;q=0.9");
        h.put("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        h.put("Referer", "https://h5.m.taobao.com/");
        h.put("x-requested-with", "com.taobao.taobao");
        h.put("Origin", "https://h5.m.taobao.com");
        h.put("ttid", ttid);
        h.put("utd_id", utdid);
        h.put("Cache-Control", "no-cache");
        return h;
    }

    /** 人类行为延迟：250~900ms 抖动，避免机器式整点请求 */
    public void humanDelay() {
        try {
            Thread.sleep(250 + ThreadLocalRandom.current().nextInt(650));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static boolean notEmpty(String s) { return s != null && !s.trim().isEmpty(); }
}

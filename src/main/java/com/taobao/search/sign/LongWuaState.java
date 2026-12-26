package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * 长 wua「设备指纹 B」同源包。
 *
 * 主来源为纯服务端自产：tools/pure_long_wua_state.py 从模拟设备画像确定性派生
 *（config/pure-long-wua-state.json），零真机依赖；config/long-wua-state.json
 * 仅保留为历史真机对照样本，不作为最终依赖。字段结构：
 *   - x-mini-wua 293 字符（'a' + 218B 信封 + 分组密文）
 *   - data.riskControlInfo.wua 285 字符（'FKr2_' + 208B = 13 AES 块）
 *   - x-gst 60 字符 / raw 44B（设备态信封 33 3f ... 4d 40）
 *   - x-umt 32 字符 / raw 24B
 *   - 可选 eeid / sdfsd0 / x1 / state40：设备指纹 B 的 native 侧输入态
 *
 * 四项属于同一设备态，不能跨场次拼接。通过 -Dsg.long-wua-state=<path> 或
 * 环境变量 SG_LONG_WUA_STATE 启用；x-mini-wua 由 70102 第 8 参透传，
 * x-gst 由 SecurityGuardEngine.normalizeGst() 取同源票据，x-sign/x-sgext
 * 仍由 70102 现场按 c434 = MD5(a1 & x-mini-wua && x-sgext) 重算。
 */
public final class LongWuaState {

    private final String xMiniWua;
    private final String riskWua;
    private final String xGst;
    private final String xUmt;
    private final String xT;
    private final String xTraceId;
    private final String source;
    private final String eeid;
    private final String sdfsd0;
    private final String x1;
    private final String state40;
    /** 与该设备态严格同源的设备画像路径（跨画像拼接会触发网关 419 USER_VALIDATE）。 */
    private final String profile;
    /** 画像 umt 指纹，用于无 profile 路径时的同源性校验。 */
    private final String profileFingerprint;

    private LongWuaState(JSONObject o) {
        this.xMiniWua = o.getString("xMiniWua");
        this.riskWua = o.getString("riskWua");
        this.xGst = o.getString("xGst");
        this.xUmt = o.getString("xUmt");
        this.xT = o.getString("xT");
        this.xTraceId = o.getString("xTraceId");
        this.source = o.getString("_source");
        this.eeid = o.getString("eeid");
        this.sdfsd0 = o.getString("sdfsd0");
        this.x1 = o.getString("x1");
        this.state40 = o.getString("state40");
        this.profile = o.getString("_profile");
        this.profileFingerprint = o.getString("_profile_fingerprint");
        if (xMiniWua == null || xMiniWua.length() != 293
                || xGst == null || xGst.length() != 60
                || xUmt == null || xUmt.length() != 32) {
            throw new IllegalStateException("长 wua 设备态包长度不合法: mini="
                    + (xMiniWua == null ? -1 : xMiniWua.length())
                    + " gst=" + (xGst == null ? -1 : xGst.length())
                    + " umt=" + (xUmt == null ? -1 : xUmt.length()));
        }
    }

    public static LongWuaState load(String path) {
        if (path == null || path.trim().isEmpty()) return null;
        try {
            JSONObject o = JSON.parseObject(
                    new String(Files.readAllBytes(Paths.get(path.trim())), StandardCharsets.UTF_8));
            return new LongWuaState(o);
        } catch (Exception e) {
            throw new IllegalStateException("无法加载长 wua 设备态包 " + path + ": " + e, e);
        }
    }

    /** 从系统属性或环境变量读取；未配置返回 null。 */
    public static LongWuaState fromSystemProperty() {
        String p = System.getProperty("sg.long-wua-state");
        if (p == null || p.trim().isEmpty()) p = System.getenv("SG_LONG_WUA_STATE");
        return load(p);
    }

    public String getXMiniWua() { return xMiniWua; }
    public String getRiskWua() { return riskWua; }
    public String getXGst() { return xGst; }
    public String getXUmt() { return xUmt; }
    public String getXT() { return xT; }
    public String getXTraceId() { return xTraceId; }
    public String getSource() { return source; }
    public String getEeid() { return eeid; }
    public String getSdfsd0() { return sdfsd0; }
    public String getX1() { return x1; }
    public String getState40() { return state40; }
    public String getProfile() { return profile; }
    public String getProfileFingerprint() { return profileFingerprint; }
    public boolean isPureServerGenerated() {
        return source != null && source.startsWith("pure-server");
    }

    /**
     * 校验当前设备画像是否与本长 wua 态严格同源。
     *
     * 293B x-mini-wua / 285B riskWua / 60B x-gst / 32B x-umt 属于同一设备 B 指纹；
     * 一旦与另一套 utdid/deviceId/umt 拼接，x-sign 内嵌 40B state 块与 HTTP 头
     * 指向不同设备，网关稳定返回 419 FAIL_SYS_USER_VALIDATE / bxpunish=1。
     * 这里在发网关前 fail-fast，拒绝把已知错配的请求喂给风控。
     */
    public void validateProfile(String activeProfilePath, String activeUmt,
                                String activeUtdid, String activeDeviceId) {
        if (activeUmt == null || !xUmt.equals(activeUmt.trim())) {
            throw new IllegalStateException("长 wua 设备态与设备画像不同源：state.xUmt="
                    + xUmt + " profile.umt=" + activeUmt
                    + "；请绑定同一套 profile/long-wua-state（source=" + source + "）");
        }
        if (profileFingerprint != null && !profileFingerprint.trim().isEmpty()
                && !profileFingerprint.trim().equals(xUmt)) {
            throw new IllegalStateException("长 wua 态画像指纹不匹配：_profile_fingerprint="
                    + profileFingerprint + " xUmt=" + xUmt);
        }
        if (profile != null && !profile.trim().isEmpty()
                && activeProfilePath != null && !activeProfilePath.trim().isEmpty()) {
            String a = normalizePath(profile);
            String b = normalizePath(activeProfilePath);
            if (!a.equals(b)) {
                // 允许别名路径（如 simulated-device.json 与 pure-server-device.json 内容完全一致），
                // 但必须逐字段核对磁盘画像内容，不能只凭文件名放行。
                String diskUmt = readProfileUmt(activeProfilePath);
                if (!xUmt.equals(diskUmt)) {
                    throw new IllegalStateException("长 wua 态绑定画像 " + a
                            + " 与当前运行画像 " + b + " 内容不同源(umt 不一致)；"
                            + "请统一 -Dsg.device.profile / device.profile / sg.long-wua-state");
                }
            }
        }
    }

    private static String readProfileUmt(String path) {
        try {
            JSONObject o = JSON.parseObject(
                    new String(Files.readAllBytes(Paths.get(path.trim())), StandardCharsets.UTF_8));
            return o == null ? "" : String.valueOf(o.getString("umt"));
        } catch (Exception e) {
            return "";
        }
    }

    /** 与当前画像同源时返回设备态；未启用长 wua 态返回 null；错配直接抛异常。 */
    public static LongWuaState requireCoherent(String activeProfilePath, String activeUmt,
                                               String activeUtdid, String activeDeviceId) {
        LongWuaState state = fromSystemProperty();
        if (state != null) state.validateProfile(activeProfilePath, activeUmt, activeUtdid, activeDeviceId);
        return state;
    }

    /** 脱敏诊断摘要，不含 x-mini-wua / x-gst 等凭据值。 */
    public String identitySummary() {
        return "source=" + source + " profile=" + profile
                + " mini=" + (xMiniWua == null ? -1 : xMiniWua.length())
                + " gst=" + (xGst == null ? -1 : xGst.length())
                + " umt=" + (xUmt == null ? -1 : xUmt.length())
                + " umtPrefix=" + (xUmt == null ? "" : xUmt.substring(0, Math.min(4, xUmt.length())));
    }

    private static String normalizePath(String p) {
        String s = p.trim().replace('\\', '/');
        int idx = s.lastIndexOf('/');
        return idx >= 0 ? s.substring(idx + 1) : s;
    }
}

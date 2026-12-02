package com.taobao.search.login;

import com.alibaba.fastjson.JSON;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * 真机 App 登录链路抓包快照。
 *
 * 来源：tools/capture_login_chain.py + tools/frida/capture_login_chain.js
 * hook 真机 LoginComponent / MTOPWrapper / InnerProtocolParamBuilderImpl 后落盘的
 * target/real-device/login_send_capture.json + login_baseline.json，
 * 由同目录 profile.json 汇总。加载此 profile 后，服务端请求的设备态与真机同源。
 */
public class RealDeviceProfile {

    public String utdid;
    public String deviceId;
    public String umt;
    public String appKey;
    public String ttid;
    public String appVersion;
    public String sdkVersion;
    public String deviceModel;
    public String deviceBrand;
    /** loginInfo.deviceName 中的 Build.BRAND，可与 riskControlInfo.deviceBrand 不同。 */
    public String loginDeviceBrand;
    public String screenSize;
    public String osVersion;
    public String apdId;
    public String umidToken;
    public String wua;
    public String wuaT;
    public String hid;
    public int site;
    public String locale;
    public String sdkSessionTraceID;
    public String aFrom;
    public String apiReferer;
    public String supportNewWebBridge;
    public String firstLogin;
    public String pageUrl;
    public String pageName;
    public String netType;
    public String nq;
    public String pv;
    public String xsc;
    public String xFeatures;
    public String appConfV;
    public String extdata;
    // 真机 buildParams form 里携带的 SG 四头（x-gst 由独立命令产出，不在 70102 返回值中）
    public String xgst;
    public String miniWua;
    public String sgext;

    public static RealDeviceProfile load(String path) {
        if (path == null || path.trim().isEmpty()) return null;
        try {
            File f = new File(path);
            if (!f.isFile()) return null;
            String s = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            return JSON.parseObject(s, RealDeviceProfile.class);
        } catch (Exception e) {
            return null;
        }
    }

    public boolean hasWua() { return wua != null && !wua.isEmpty(); }
}

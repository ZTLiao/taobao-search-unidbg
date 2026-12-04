package com.taobao.search.login;

import com.alibaba.fastjson.JSON;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * 设备画像（模拟设备或真机抓包快照）。
 *
 * 默认文件由 tools/generate_simulated_device.py 生成到 config/simulated-device.json，
 * 与 config/simulated-device.properties 同源；登录与搜索的 UA/机型/身份统一从这里读取。
 * 历史上也可指向 tools/capture_login_chain.py 产出的 target/real-device/profile.json。
 */
public class RealDeviceProfile {

    public String utdid;
    public String deviceId;
    /** 可选的登录 SDK 独立身份；未设置时与本画像的 Mtop 身份一致。 */
    public String loginUtdid;
    public String loginDeviceId;
    public String loginUmid;
    public String sid;
    public String uid;
    public String umt;
    public String appKey;
    public String ttid;
    public String appVersion;
    public String sdkVersion;
    public String deviceModel;
    public String deviceBrand;
    /** 完整 mtopsdk UA；缺省时由 brand/model/osVersion 拼装。 */
    public String appUa;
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
    // 历史抓包字段，仅供离线对照；在线请求不得用这些旧值覆盖当次签名结果。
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

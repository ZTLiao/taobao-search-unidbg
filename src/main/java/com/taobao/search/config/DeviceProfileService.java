package com.taobao.search.config;

import com.taobao.search.login.RealDeviceProfile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * 模拟设备画像的唯一入口。
 *
 * 设备值统一放在 {@code device.profile} 指向的 JSON（默认
 * {@code config/simulated-device.json}），标量配置由
 * {@code config/simulated-device.properties} 导入；两者都由
 * {@code tools/generate_simulated_device.py} 生成，避免身份字段散落在
 * application.properties 与多个 @Value 默认值里。
 */
@Component
public class DeviceProfileService {

    private static final Logger log = LoggerFactory.getLogger(DeviceProfileService.class);

    @Value("${device.profile:config/simulated-device.json}")
    private String profilePath;

    private volatile RealDeviceProfile profile;

    @PostConstruct
    public void load() {
        profile = RealDeviceProfile.load(profilePath);
        if (profile == null) {
            log.warn("设备画像未加载：{}（将回退到 mtop.* / 随机值）", profilePath);
        } else {
            log.info("模拟设备已加载：{} {} / Android {} / utdid={}",
                    profile.deviceBrand, profile.deviceModel, profile.osVersion, profile.utdid);
            DeviceEnvironment.instance().configure(profile);
            if (profile.deviceBrand != null && profile.deviceModel != null) {
                DeviceEnvironment env = DeviceEnvironment.instance();
                com.taobao.search.jni.TaobaoJni.configureProfile(profile.deviceBrand,
                        profile.deviceModel, profile.osVersion,
                        env.get("ro.build.fingerprint"), env.get("ro.product.device"));
            }
        }
    }

    public RealDeviceProfile get() {
        return profile;
    }

    /** 设备 UA；画像缺失时才由调用方回退。 */
    public String appUa() {
        RealDeviceProfile p = profile;
        if (p == null) return "";
        if (p.appUa != null && !p.appUa.trim().isEmpty()) return p.appUa.trim();
        String brand = p.deviceBrand == null ? "unknown" : p.deviceBrand;
        String model = p.deviceModel == null ? "unknown" : p.deviceModel;
        String os = p.osVersion == null ? "8.1.0" : p.osVersion;
        return "MTOPSDK/3.1.1.7 (Android;" + os + ";" + brand + ";" + model + ") DeviceType(Phone)";
    }

    /** 健康检查用摘要：只暴露设备外观和 ID，WUA 等大字段不返回。 */
    public java.util.Map<String, Object> status() {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<String, Object>();
        RealDeviceProfile p = profile;
        m.put("path", profilePath);
        m.put("loaded", p != null);
        if (p != null) {
            m.put("source", "config");
            m.put("brand", p.deviceBrand);
            m.put("model", p.deviceModel);
            m.put("osVersion", p.osVersion);
            m.put("ttid", p.ttid);
            m.put("utdid", p.utdid);
            m.put("deviceId", p.deviceId);
        }
        return m;
    }
}

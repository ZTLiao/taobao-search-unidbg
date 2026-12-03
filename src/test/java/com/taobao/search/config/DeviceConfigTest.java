package com.taobao.search.config;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import org.junit.jupiter.api.Test;

import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** 模拟设备配置必须同源、长度合法，并生成全新设备。 */
class DeviceConfigTest {

    @Test
    void propertiesAndJsonStayConsistent() throws Exception {
        Properties props = new Properties();
        try (FileInputStream in = new FileInputStream("config/simulated-device.properties")) {
            props.load(in);
        }
        String raw = new String(Files.readAllBytes(Path.of("config/simulated-device.json")),
                StandardCharsets.UTF_8);
        JSONObject profile = JSON.parseObject(raw);
        assertNotNull(profile);

        assertEquals(profile.getString("utdid"), props.getProperty("mtop.utdid"));
        assertEquals(profile.getString("deviceId"), props.getProperty("mtop.device-id"));
        assertEquals(profile.getString("umt"), props.getProperty("mtop.umt"));
        assertEquals(profile.getString("deviceModel"), props.getProperty("login.device-model"));
        assertEquals(profile.getString("deviceBrand"), props.getProperty("login.device-brand"));
        assertEquals(profile.getString("screenSize"), props.getProperty("login.screen-size"));
        assertEquals("config/simulated-device.json", props.getProperty("device.profile"));

        assertEquals(24, profile.getString("utdid").length());
        assertEquals(44, profile.getString("deviceId").length());
        assertEquals(32, profile.getString("umt").length());
        assertTrue(profile.getString("appUa").contains(profile.getString("deviceModel")));
        assertFalse("Xiaomi".equals(profile.getString("deviceBrand")));
        assertFalse("TrebleDroid vanilla".equals(profile.getString("deviceModel")));
    }
}

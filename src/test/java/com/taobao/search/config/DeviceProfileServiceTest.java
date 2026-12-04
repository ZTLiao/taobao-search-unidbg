package com.taobao.search.config;

import com.taobao.search.service.HumanBehaviorSimulator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** 画像加载后应成为行为模拟器的默认身份，而不是随机值。 */
class DeviceProfileServiceTest {

    @TempDir
    Path tmp;

    @Test
    void loadedProfileSuppliesIdentityAndUa() throws Exception {
        Path file = tmp.resolve("device.json");
        Files.writeString(file, "{\"utdid\":\"0123456789abcdefghijklmn\","
                + "\"deviceId\":\"0123456789012345678901234567890123456789012\","
                + "\"umt\":\"01234567890123456789012345678901\",\"sid\":\"old-sid\",\"uid\":\"old-uid\","
                + "\"ttid\":\"231200@taobao_android_10.69.10\","
                + "\"deviceBrand\":\"samsung\",\"deviceModel\":\"SM-S9280\","
                + "\"osVersion\":\"14\",\"appUa\":\"UA-SM-S9280\"}");

        DeviceProfileService service = new DeviceProfileService();
        set(service, "profilePath", file.toString());
        service.load();

        assertNotNull(service.get());
        assertEquals("0123456789abcdefghijklmn", service.get().utdid);
        assertEquals("UA-SM-S9280", service.appUa());
        assertEquals("samsung", service.status().get("brand"));

        HumanBehaviorSimulator human = new HumanBehaviorSimulator();
        set(human, "deviceProfile", service);
        human.init();
        assertEquals("", human.sessionSid());
        assertEquals("0123456789abcdefghijklmn", human.sessionUtdid());
        assertEquals("0123456789012345678901234567890123456789012", human.sessionDeviceId());
        assertEquals("UA-SM-S9280", human.appUa());
        assertEquals("231200@taobao_android_10.69.10", human.effectiveTtid("fallback"));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        java.lang.reflect.Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }
}

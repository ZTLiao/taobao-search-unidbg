package com.taobao.search.sign;

import com.github.unidbg.linux.android.dvm.api.AndroidEnvironment;
import org.junit.Assert;
import org.junit.Test;

/** 验证 fork 源码级 Build / SystemProperties 加固的语义。 */
public class AndroidEnvironmentForkTest {

    @Test
    public void buildFieldsAndSystemProperties() {
        AndroidEnvironment env = AndroidEnvironment.instance();
        Assert.assertEquals("Pixel 2", env.systemProperty("ro.product.model", ""));
        Assert.assertEquals("google", env.systemProperty("ro.product.brand", ""));
        Assert.assertEquals("walleye", env.systemProperty("ro.product.device", ""));
        Assert.assertEquals("8.1.0", env.systemProperty("ro.build.version.release", ""));
        Assert.assertEquals("OPM1.171019.011", env.systemProperty("ro.build.id", ""));
        Assert.assertEquals("google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys",
                env.systemProperty("ro.build.fingerprint", ""));
        Assert.assertEquals("2017-12-05", env.systemProperty("ro.build.version.security_patch", ""));
        Assert.assertEquals(Integer.valueOf(27), env.buildInt("android/os/Build$VERSION->SDK_INT:I"));
        Assert.assertEquals(Integer.valueOf(27), env.buildInt("android/os/Build->VERSION.SDK_INT:I"));
        Assert.assertEquals(Integer.valueOf(0), env.buildInt("android/os/Build$VERSION->PREVIEW_SDK_INT:I"));
        Assert.assertEquals("REL", env.get("VERSION.CODENAME", ""));
        // 与 DeviceEnvironment 的 67 键 build.prop 模板同源的 Pixel 2 静态键。
        Assert.assertEquals("0", env.systemProperty("ro.dalvik.vm.native.bridge", ""));
        Assert.assertEquals("8m", env.systemProperty("dalvik.vm.heapstartsize", ""));
        Assert.assertEquals("512m", env.systemProperty("dalvik.vm.heapsize", ""));
        Assert.assertEquals("196610", env.systemProperty("ro.opengles.version", ""));
        Assert.assertEquals("Over_the_Horizon.ogg", env.systemProperty("ro.config.ringtone", ""));
        Assert.assertEquals("Skyline.ogg", env.systemProperty("ro.config.notification_sound", ""));
        Assert.assertEquals("Morning_Flower.ogg", env.systemProperty("ro.config.alarm_alert", ""));
        Assert.assertEquals("Pixel2", env.systemProperty("net.hostname", ""));
        Assert.assertEquals("arm64-v8a,armeabi-v7a,armeabi", env.get("SUPPORTED_ABIS", ""));
        Assert.assertEquals("armeabi-v7a,armeabi", env.get("SUPPORTED_32_BIT_ABIS", ""));
        Assert.assertEquals("arm64-v8a", env.get("SUPPORTED_64_BIT_ABIS", ""));
        Assert.assertEquals("100", env.get("BATTERY_LEVEL", ""));
        Assert.assertEquals("420", env.get("DENSITY_DPI", ""));
        Assert.assertEquals("fallback", env.systemProperty("unknown.key", "fallback"));
    }

    @Test
    public void overrideAndRestore() {
        AndroidEnvironment env = AndroidEnvironment.instance();
        String old = env.get("MODEL", "");
        try {
            env.set("MODEL", "TEST_MODEL");
            Assert.assertEquals("TEST_MODEL", env.get("MODEL", ""));
        } finally {
            env.set("MODEL", old);
        }
    }

    @Test
    public void systemServiceSemantics() {
        AndroidEnvironment env = AndroidEnvironment.instance();
        Assert.assertEquals("357142061234567",
                env.serviceString("android/telephony/TelephonyManager->getDeviceId()Ljava/lang/String;"));
        Assert.assertEquals("46000",
                env.serviceString("android/telephony/TelephonyManager->getNetworkOperator()Ljava/lang/String;"));
        Assert.assertEquals("F4:F5:D8:1A:2B:3C",
                env.serviceString("android/net/wifi/WifiManager->getMacAddress()Ljava/lang/String;"));
        Assert.assertEquals("WIFI",
                env.serviceString("android/net/NetworkInfo->getTypeName()Ljava/lang/String;"));
        Assert.assertEquals(Integer.valueOf(1),
                env.serviceInt("android/telephony/TelephonyManager->getPhoneType()I"));
        Assert.assertEquals(Integer.valueOf(13),
                env.serviceInt("android/telephony/TelephonyManager->getNetworkType()I"));
        Assert.assertEquals(Integer.valueOf(100),
                env.serviceInt("android/os/BatteryManager->getIntProperty(I)I"));
        Assert.assertEquals(Boolean.TRUE,
                env.serviceBoolean("android/net/ConnectivityManager->isConnected()Z"));
        Assert.assertEquals(Integer.valueOf(256),
                env.serviceInt("android/app/ActivityManager->getMemoryClass()I"));
        Assert.assertEquals(Integer.valueOf(512),
                env.serviceInt("android/app/ActivityManager->getLargeMemoryClass()I"));
        Assert.assertNotNull(env.serviceLong("android/os/SystemClock->elapsedRealtime()J"));
        Assert.assertEquals(Double.valueOf(37.42195d),
                env.serviceDouble("android/location/Location->getLatitude()D"));
        Assert.assertEquals(Double.valueOf(-122.084013d),
                env.serviceDouble("android/location/Location->getLongitude()D"));
        Assert.assertEquals("cn",
                env.serviceString("android/telephony/TelephonyManager->getSimCountryIso()Ljava/lang/String;"));
        Assert.assertEquals(Integer.valueOf(3),
                env.serviceInt("android/telephony/TelephonyManager->getDataState()I"));
        Assert.assertEquals(Integer.valueOf(3),
                env.serviceInt("android/net/wifi/WifiManager->getWifiState()I"));
        Assert.assertEquals(Integer.valueOf(100),
                env.serviceInt("android/os/BatteryManager->getIntProperty(I)I"));
        Assert.assertEquals(Integer.valueOf(1080),
                env.serviceInt("android/view/Display->getWidth()I"));
        Assert.assertEquals(Integer.valueOf(2),
                env.serviceInt("android/media/AudioManager->getRingerMode()I"));
        Assert.assertEquals(Boolean.FALSE,
                env.serviceBoolean("android/location/Location->isFromMockProvider()Z"));
        Assert.assertEquals(Boolean.TRUE,
                env.serviceBoolean("android/content/pm/PackageManager->hasSystemFeature(Ljava/lang/String;)Z"));
        Assert.assertNull(env.serviceString("unknown/Class->foo()Ljava/lang/String;"));
    }

    @Test
    public void taobaoJniDeviceFieldsFollowPixel81() throws Exception {
        com.taobao.search.jni.TaobaoJni.configureProfile("google", "Pixel 2", "8.1.0",
                "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys", "walleye");
        java.lang.reflect.Field sdk = com.taobao.search.jni.TaobaoJni.class.getDeclaredField("buildSdk");
        sdk.setAccessible(true);
        Assert.assertEquals(27, sdk.getInt(null));
        java.lang.reflect.Field device = com.taobao.search.jni.TaobaoJni.class.getDeclaredField("buildDevice");
        device.setAccessible(true);
        Assert.assertEquals("walleye", device.get(null));
        java.lang.reflect.Field os = com.taobao.search.jni.TaobaoJni.class.getDeclaredField("buildOs");
        os.setAccessible(true);
        Assert.assertEquals("8.1.0", os.get(null));
    }

    @Test
    public void contextPathsAndTypedProperties() {
        AndroidEnvironment env = AndroidEnvironment.instance();
        Assert.assertEquals("/data/user/0/com.taobao.taobao/files",
                env.contextPathForSignature("android/content/Context->getFilesDir()Ljava/io/File;", "com.taobao.taobao"));
        Assert.assertEquals("/data/app/com.taobao.taobao/base.apk",
                env.contextPathForSignature("android/content/Context->getPackageCodePath()Ljava/lang/String;", "com.taobao.taobao"));
        Assert.assertEquals(27, env.systemPropertyInt("ro.build.version.sdk", 0));
        Assert.assertEquals(26, env.systemPropertyInt("ro.product.first_api_level", 0));
        Assert.assertTrue(env.systemPropertyBoolean("ro.secure", false));
    }
}

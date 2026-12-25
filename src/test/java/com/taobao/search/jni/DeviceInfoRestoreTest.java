package com.taobao.search.jni;

import org.junit.Test;

import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.Assert.*;

/**
 * 离线回归：验证 DeviceInfo 真机值还原逻辑（不触碰网络/签名网关）。
 *
 * 覆盖：
 *  1) cmd0/21/23 默认值按真机冷启动 ground truth 修正（空串 / 版本名 / UTDID）
 *  2) cmd146 等动态 cmd 通过真机采集 JSON 覆盖注入
 *  3) 真机 SP 值（dynamicreid/dynamicrsid/UTDID）一并写入 SP_STORE
 *  4) 清空覆盖后回退默认
 */
public class DeviceInfoRestoreTest {

    private static String writeTempJson(String name, String content) throws Exception {
        File f = File.createTempFile(name, ".json");
        f.deleteOnExit();
        FileWriter w = new FileWriter(f, false);
        w.write(content);
        w.close();
        return f.getAbsolutePath();
    }

    @Test
    public void defaultCmdValuesMatchRealColdStart() {
        TaobaoJni.setDeviceInfoOverrides(null);
        // 真机冷启动：cmd0 len=0 空串；cmd21=版本名；cmd23=UTDID；cmd104/109 len=0 空串
        assertEquals("", TaobaoJni.deviceInfoValueForTest(0));
        assertEquals("", TaobaoJni.deviceInfoValueForTest(104));
        assertEquals("", TaobaoJni.deviceInfoValueForTest(109));
        // 未配置设备时版本/UTDID 默认为空串，但类型与来源字段正确（非 "CN"/"1" 占位）
        assertEquals("", TaobaoJni.deviceInfoValueForTest(21));
        assertEquals("", TaobaoJni.deviceInfoValueForTest(23));
    }

    @Test
    public void dynamicCmd146InjectedFromRealCapture() throws Exception {
        String json = "{"
                + "\"events\":["
                + "{\"t\":\"S\",\"cmd\":146,\"len\":12,\"val\":\"104286224384\"},"
                + "{\"t\":\"S\",\"cmd\":122,\"len\":17,\"val\":\"com.taobao.taobao\"}"
                + "]}";
        String path = writeTempJson("devinfo", json);
        int n = TaobaoJni.loadDeviceInfoOverrides(path);
        assertTrue("应载入 2 个 cmd", n >= 2);
        assertEquals("104286224384", TaobaoJni.deviceInfoValueForTest(146));
        assertEquals("com.taobao.taobao", TaobaoJni.deviceInfoValueForTest(122));

        TaobaoJni.setDeviceInfoOverrides(null);
        // 清空后回退历史默认（非注入值）
        assertNotEquals("104286224384", TaobaoJni.deviceInfoValueForTest(146));
    }

    @Test
    public void realSpValuesInjectedIntoStore() throws Exception {
        String json = "{"
                + "\"events\":["
                + "{\"t\":\"SP\",\"key\":\"dynamicreid\",\"len\":15,\"val\":\"54999f54833e4e0\"},"
                + "{\"t\":\"SP\",\"key\":\"dynamicrsid\",\"len\":15,\"val\":\"e67c95d66368d2a\"},"
                + "{\"t\":\"SP\",\"key\":\"982c1b269b8e023e5aede2421cbf9c48\",\"len\":24,\"val\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}"
                + "]}";
        String path = writeTempJson("devinfo-sp", json);
        TaobaoJni.loadDeviceInfoOverrides(path);
        assertEquals("54999f54833e4e0", TaobaoJni.SP_STORE.get("dynamicreid"));
        assertEquals("e67c95d66368d2a", TaobaoJni.SP_STORE.get("dynamicrsid"));
        assertEquals("AAAAAAAAAAAAAAAAAAAAAA==",
                TaobaoJni.SP_STORE.get("982c1b269b8e023e5aede2421cbf9c48"));
    }

    @Test
    public void lastValueWinsForSameCmd() throws Exception {
        String json = "{"
                + "\"events\":["
                + "{\"t\":\"S\",\"cmd\":146,\"len\":12,\"val\":\"104468217856\"},"
                + "{\"t\":\"S\",\"cmd\":146,\"len\":12,\"val\":\"104917803008\"},"
                + "{\"t\":\"S\",\"cmd\":146,\"len\":12,\"val\":\"104286224384\"}"
                + "]}";
        String path = writeTempJson("devinfo-multi", json);
        TaobaoJni.loadDeviceInfoOverrides(path);
        assertEquals("同 cmd 应取最后一个（当次）值", "104286224384",
                TaobaoJni.deviceInfoValueForTest(146));
        TaobaoJni.setDeviceInfoOverrides(null);
    }
}

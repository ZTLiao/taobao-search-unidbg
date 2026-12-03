package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** 原生 bridge 必须收到模拟身份，才能临时注册进 App 的 Mtop 实例。 */
class NativeSearchClientTest {

    @Test
    void sendsSyntheticIdentityInNativePayload() throws Exception {
        AtomicReference<String> captured = new AtomicReference<String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/search/native", exchange -> {
            InputStream in = exchange.getRequestBody();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            captured.set(bos.toString("UTF-8"));
            byte[] out = "{\"retCode\":\"SUCCESS\",\"ret\":\"SUCCESS::ok\",\"data\":\"{}\"}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            OutputStream os = exchange.getResponseBody();
            os.write(out);
            os.close();
        });
        server.start();
        try {
            HumanBehaviorSimulator human = new HumanBehaviorSimulator();
            set(human, "injectedUtdid", "SYNTH_UTDID_000000000000");
            set(human, "injectedDeviceId", "SYNTH_DEVICE_ID_0000000000000000000000000000");
            set(human, "injectedUmt", "SYNTH_UMT_000000000000000000000000");
            human.init();

            NativeSearchClient client = new NativeSearchClient();
            set(client, "nativeSearchUrl",
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/api/search/native");
            set(client, "timeoutMs", 3000);
            set(client, "syncDevice", false);
            set(client, "ttid", "231200@taobao_android_10.69.10");
            set(client, "human", human);

            JSONObject r = client.rawCall("mtop.test.api", "1.0", "{}", "POST");
            assertEquals("SUCCESS", r.getString("retCode"));

            JSONObject body = JSON.parseObject(captured.get());
            assertTrue(body.getBooleanValue("forceIdentity"));
            assertEquals("SYNTH_UTDID_000000000000", body.getJSONObject("ctx").getString("utdid"));
            assertEquals("SYNTH_DEVICE_ID_0000000000000000000000000000",
                    body.getJSONObject("ctx").getString("deviceId"));
            assertEquals("SYNTH_UMT_000000000000000000000000",
                    body.getJSONObject("ctx").getString("umt"));
            assertEquals("231200@taobao_android_10.69.10", body.getJSONObject("ctx").getString("ttid"));
        } finally {
            server.stop(0);
        }
    }

    private static void set(Object target, String name, Object value) throws Exception {
        java.lang.reflect.Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }
}

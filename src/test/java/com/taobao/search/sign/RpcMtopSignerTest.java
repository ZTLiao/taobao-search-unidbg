package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** RPC 签名必须把模拟身份与 forceIdentity 一并送给 bridge。 */
class RpcMtopSignerTest {

    @Test
    void sendsSyntheticIdentityToBridge() throws Exception {
        AtomicReference<String> captured = new AtomicReference<String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/sign", exchange -> {
            InputStream in = exchange.getRequestBody();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            captured.set(bos.toString("UTF-8"));
            byte[] out = ("{\"x-sign\":\"sig\",\"sid\":\"SYNTH_SID\",\"uid\":\"SYNTH_UID\","
                    + "\"utdid\":\"SYNTH_UTDID\",\"deviceId\":\"SYNTH_DEVICE\",\"ttid\":\"SYNTH_TTID\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            OutputStream os = exchange.getResponseBody();
            os.write(out);
            os.close();
        });
        server.start();
        try {
            RpcMtopSigner signer = new RpcMtopSigner();
            set(signer, "url", "http://127.0.0.1:" + server.getAddress().getPort() + "/api/sign");
            set(signer, "timeoutMs", 3000);
            set(signer, "syncDevice", false);

            SignContext ctx = new SignContext("SYNTH_UTDID", "SYNTH_DEVICE", "SYNTH_SID",
                    "SYNTH_UID", "SYNTH_TTID", "openappkey=DEFAULT_AUTH", "27", "", "")
                    .withUmt("SYNTH_UMT");
            Map<String, String> r = signer.sign("mtop.test.api", "1.0", "21646297",
                    1700000000L, "{}", null, null, ctx);

            assertEquals("sig", r.get("x-sign"));
            assertEquals("SYNTH_SID", r.get("sid"));
            JSONObject body = JSON.parseObject(captured.get());
            assertTrue(body.getBooleanValue("forceIdentity"));
            assertEquals("SYNTH_UTDID", body.getJSONObject("ctx").getString("utdid"));
            assertEquals("SYNTH_DEVICE", body.getJSONObject("ctx").getString("deviceId"));
            assertEquals("SYNTH_UMT", body.getJSONObject("ctx").getString("umt"));
            assertTrue(body.getString("input").startsWith(
                    "SYNTH_UTDID&SYNTH_UID&&21646297&"));
            assertTrue(body.getString("input").contains("&SYNTH_SID&SYNTH_TTID&SYNTH_DEVICE&"));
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

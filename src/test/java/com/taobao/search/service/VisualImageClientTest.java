package com.taobao.search.service;

import com.sun.net.httpserver.HttpServer;
import com.taobao.search.model.ApiResponse;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class VisualImageClientTest {
    private ApiResponse invoke(int status, String body) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/search", exchange -> {
            byte[] response = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.start();
        try {
            VisualImageClient client = new VisualImageClient();
            ReflectionTestUtils.setField(client, "endpoint", "http://127.0.0.1:"
                    + server.getAddress().getPort() + "/search");
            return client.search("aW1hZ2U=");
        } finally { server.stop(0); }
    }

    @Test
    void successFlagDoesNotTurnEmptyCatalogResultsIntoSuccess() throws Exception {
        assertFalse(invoke(200, "{\"success\":true,\"items\":[]}").isSuccess());
        assertFalse(invoke(503, "{\"success\":true,\"items\":[{\"title\":\"fixture\"}]}").isSuccess());
    }

    @Test
    void preservesScoresAndCatalogScope() throws Exception {
        ApiResponse response = invoke(200, "{\"success\":true,\"catalogSize\":42,"
                + "\"scope\":\"bounded catalog\",\"items\":[{\"title\":\"fixture\",\"visualScore\":0.7}]}");
        assertTrue(response.isSuccess());
        assertEquals("local-chinese-clip", response.getSignBackend());
        assertEquals("bounded catalog", response.getRawData().get("scope"));
        assertEquals(1, response.getItems().size());
        assertNotNull(response.getItems().get(0).get("visualScore"));
    }
}

package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.model.ApiResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ImageBusinessClientTest {
    private final ImageBusinessClient client = new ImageBusinessClient();

    @Test
    void gatewayRejectionTakesPrecedenceOverMissingCallback() {
        JSONObject result = JSON.parseObject("{\"success\":false,\"callback\":null,"
                + "\"error\":\"APP_CALLBACK_TIMEOUT\",\"outcome\":\"gateway_rejected\","
                + "\"gatewayResponses\":[{\"ret\":[\"FAIL_SYS_USER_VALIDATE::登陆成功后请点击重试获得查询结果!\"]}]}");
        ApiResponse response = client.toApiResponse(result);
        assertFalse(response.isSuccess());
        assertEquals("VALIDATION_REQUIRED", response.getGatewayRet());
        assertTrue(response.getRet().startsWith("FAIL_SYS_USER_VALIDATE::"));
        assertEquals("app-managed", response.getTokenState());
    }

    @Test
    void gatewaySuccessWithoutBusinessCallbackIsIncomplete() {
        JSONObject result = JSON.parseObject("{\"success\":true,\"callback\":null,"
                + "\"gatewayResponses\":[{\"ret\":[\"SUCCESS::调用成功\"]}]}");
        ApiResponse response = client.toApiResponse(result);
        assertFalse(response.isSuccess());
        assertEquals("APP_BUSINESS_INCOMPLETE", response.getError());
    }

    @Test
    void completeCallbackPreservesNestedResultAndOnlyKnownItemLists() {
        JSONObject result = JSON.parseObject("{\"success\":true,\"callback\":\"success\","
                + "\"response\":{\"retCode\":\"SUCCESS\"},\"result\":{\"data\":{"
                + "\"items\":[{\"itemId\":\"123\",\"title\":\"fixture\"}],"
                + "\"metadata\":{\"imageKey\":\"fixture-key\"}}}}");
        ApiResponse response = client.toApiResponse(result);
        assertTrue(response.isSuccess());
        assertEquals("123", response.getItems().get(0).get("itemId"));
        assertTrue(response.getRawData().containsKey("metadata"));
        result.getJSONObject("result").getJSONObject("data").remove("items");
        result.getJSONObject("result").getJSONObject("data").put("modules", JSON.parseArray("[{\"type\":\"banner\"}]"));
        assertTrue(client.toApiResponse(result).getItems().isEmpty());
    }

    @Test
    void timeoutWithoutGatewayResponseIsReportedSeparately() {
        JSONObject result = JSON.parseObject("{\"success\":false,\"outcome\":\"callback_timeout\","
                + "\"error\":\"APP_CALLBACK_TIMEOUT\"}");
        assertEquals("APP_CALLBACK_TIMEOUT", client.toApiResponse(result).getGatewayRet());
    }
}

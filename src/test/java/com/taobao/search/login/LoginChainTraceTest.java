package com.taobao.search.login;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** 链路追踪只保留脱敏摘要，且同一请求的各层按序归属。 */
class LoginChainTraceTest {

    @BeforeEach
    void setUp() { LoginChainTrace.clear(); }

    @Test
    void recordsLayersInOrderAndKeepsSnapshot() {
        String id = LoginChainTrace.begin("mtop.com.taobao.mloginService.prelogininfo");
        LoginChainTrace.step("entry", LoginChainTrace.fieldsOf("traceId", id, "api", "prelogin"));
        LoginChainTrace.step("native-70102", LoginChainTrace.fieldsOf("xSignLen", 102, "sgextLen", 420));
        LoginChainTrace.step("sign", LoginChainTrace.fieldsOf("status", "OK"));
        LoginChainTrace.step("http", LoginChainTrace.fieldsOf("status", 200, "ret", "FAIL_SYS_ILEGEL_SIGN"));
        LoginChainTrace.end("FAIL_SYS_ILEGEL_SIGN", 200);

        List<Map<String, Object>> traces = LoginChainTrace.recent(1);
        assertEquals(1, traces.size());
        Map<String, Object> trace = traces.get(0);
        assertEquals(id, trace.get("traceId"));
        assertEquals("mtop.com.taobao.mloginService.prelogininfo", trace.get("api"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) trace.get("events");
        assertEquals(5, events.size());
        assertEquals("entry", events.get(0).get("layer"));
        assertEquals("native-70102", events.get(1).get("layer"));
        assertEquals("http", events.get(3).get("layer"));
        assertEquals("result", events.get(4).get("layer"));

        events.clear();
        assertEquals(5, ((List<?>) LoginChainTrace.recent(1).get(0).get("events")).size());
    }

    @Test
    void doesNotLeakSecretValues() {
        LoginChainTrace.begin("sms");
        LoginChainTrace.step("identity", LoginChainTrace.fieldsOf(
                "utdidLen", 24, "umtLen", 32));
        LoginChainTrace.end("SUCCESS", 200);
        String json = LoginChainTrace.recent(1).toString();
        assertFalse(json.contains(("13800" + "138000")));
        assertFalse(json.contains("umt=uzEBIN5LPLTD"));
        assertTrue(json.contains("utdidLen=24"));
        assertTrue(json.contains("umtLen=32"));
    }
}

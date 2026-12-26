package com.taobao.search.controller;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import com.taobao.search.model.ApiResponse;
import com.taobao.search.model.ImageSearchRequest;
import com.taobao.search.service.MtopHttpClient;
import com.taobao.search.service.NativeSearchClient;
import org.springframework.boot.test.mock.mockito.MockBean;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.verifyNoInteractions;

/** 用真实 Spring 装配验证冷启动诊断，不加载 native 引擎或访问外部网关。 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = {"unidbg.enabled=false", "device.profile=", "login.cookie-file=", "login.auth-file=",
                "spring.main.banner-mode=off"})
class LoginStartupTest {
    @Autowired private LoginController controller;
    @Autowired private SearchController search;
    @MockBean private NativeSearchClient bridge;
    @MockBean private MtopHttpClient gateway;

    @Test
    void imageSearchStopsBeforeAnyGatewayCallOnColdStart() {
        Map<String, Object> config = search.imageSearchStatus();
        assertEquals("http", config.get("transport"));
        assertEquals(true, config.get("loginRequired"));
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageUrl("https://example.invalid/test.png");
        ApiResponse result = search.imageSearch(req);
        assertFalse(result.isSuccess());
        assertEquals("LOGIN_REQUIRED", result.getGatewayRet());
        assertEquals(0, result.getAttempts());
        verifyNoInteractions(bridge, gateway);
    }

    @Test
    void serverOnlySelectionDoesNotImplySignerIsPresentOrSessionIsValid() {
        Map<?, ?> config = (Map<?, ?>) controller.diagnostics().get("data");
        assertEquals("http", config.get("transport"));
        assertEquals(true, config.get("strictServerOnly"));
        assertEquals(false, config.get("localSignerPresent"));
        assertEquals(false, config.get("sessionPresent"));
        Map<?, ?> status = (Map<?, ?>) controller.status().get("data");
        assertEquals(false, status.get("loggedIn"));
        assertEquals(false, status.get("sessionVerified"));
    }
}

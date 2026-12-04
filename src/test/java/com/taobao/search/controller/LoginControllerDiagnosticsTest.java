package com.taobao.search.controller;

import com.taobao.search.service.LoginService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import java.util.Collections;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LoginControllerDiagnosticsTest {
    @Test
    void sms419DoesNotClaimSignaturePassedOrSuccessfulDelivery() {
        LoginService service = mock(LoginService.class);
        LoginService.LoginResult result = new LoginService.LoginResult();
        result.api = "mtop.alibaba.havana.login.smssend";
        result.http = 419;
        result.ret = "FAIL_SYS_USER_VALIDATE::blocked";
        result.signBackend = "unidbg";
        when(service.sendCode("13800000000", "86", "CN")).thenReturn(result);
        LoginController controller = new LoginController();
        ReflectionTestUtils.setField(controller, "loginService", service);
        Map<?, ?> data = (Map<?, ?>) controller.sendCode(Collections.<String, Object>singletonMap(
                "phone", "13800000000")).get("data");
        assertEquals(false, data.get("success"));
        assertFalse(String.valueOf(data.get("hint")).contains("签名已通过"));
        Map<?, ?> diagnostics = (Map<?, ?>) data.get("diagnostics");
        assertEquals("UNKNOWN", diagnostics.get("signatureAccepted"));
        assertEquals(false, diagnostics.get("smsAccepted"));
        verify(service, times(1)).sendCode("13800000000", "86", "CN");
    }
}

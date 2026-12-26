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
    void failedPreloginBlocksSmsAndDoesNotClaimSignaturePassed() {
        LoginService service = mock(LoginService.class);
        LoginService.LoginResult pre = new LoginService.LoginResult();
        pre.api = "mtop.alibaba.havana.login.prelogininfo";
        pre.http = 419;
        pre.ret = "FAIL_SYS_USER_VALIDATE::blocked";
        pre.signBackend = "unidbg";
        when(service.prelogin(("138" + "00000000"), "86", "CN")).thenReturn(pre);
        LoginController controller = new LoginController();
        ReflectionTestUtils.setField(controller, "loginService", service);
        Map<?, ?> data = (Map<?, ?>) controller.sendCode(Collections.<String, Object>singletonMap(
                "phone", ("138" + "00000000"))).get("data");
        assertEquals(false, data.get("success"));
        assertTrue(String.valueOf(data.get("ret")).startsWith("PRELOGIN_REJECTED"));
        assertFalse(String.valueOf(data.get("hint")).contains("已发送"));
        Map<?, ?> diagnostics = (Map<?, ?>) data.get("prelogin");
        assertEquals("UNKNOWN", diagnostics.get("signatureAccepted"));
        assertEquals(false, diagnostics.get("smsAccepted"));
        verify(service, never()).sendCode(anyString(), anyString(), anyString());
    }

    @Test
    void persistentLogoutRequirementStopsAfterOneLogoutAndRecheck() {
        LoginService service = mock(LoginService.class);
        LoginService.LoginResult pre = new LoginService.LoginResult();
        pre.success = true;
        pre.needLogout = "true";
        LoginService.LogoutResult logout = new LoginService.LogoutResult();
        logout.success = true;
        when(service.logout()).thenReturn(logout);
        when(service.prelogin(("138" + "00000000"), "86", "CN")).thenReturn(pre);
        LoginController controller = new LoginController();
        ReflectionTestUtils.setField(controller, "loginService", service);
        Map<?, ?> data = (Map<?, ?>) controller.sendCode(Collections.<String, Object>singletonMap(
                "phone", ("138" + "00000000"))).get("data");
        assertEquals(false, data.get("success"));
        assertTrue(String.valueOf(data.get("ret")).startsWith("PRELOGIN_LOGOUT_REQUIRED"));
        verify(service, times(2)).prelogin(("138" + "00000000"), "86", "CN");
        verify(service).logout();
        verify(service, never()).sendCode(anyString(), anyString(), anyString());
    }
}

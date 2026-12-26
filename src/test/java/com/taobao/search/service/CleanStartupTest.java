package com.taobao.search.service;

import com.taobao.search.sign.MtopTokenManager;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.test.context.support.TestPropertySourceUtils;

import static org.junit.jupiter.api.Assertions.*;

class CleanStartupTest {
    @Test
    void restartIgnoresLegacyCredentialConfigurationAndDropsRuntimeCredentials() {
        try (AnnotationConfigApplicationContext first = start()) {
            assertClean(first);
            first.getBean(LoginSession.class).registerMtopSession("runtime-sid", "runtime-uid");
            first.getBean(MtopTokenManager.class).applyInjected(null, "cookie2=runtime; _m_h5_tk=runtime_1");
            assertTrue(first.getBean(LoginSession.class).isLoggedIn());
            assertTrue(first.getBean(MtopTokenManager.class).hasToken());
        }
        try (AnnotationConfigApplicationContext restarted = start()) {
            assertClean(restarted);
        }
    }

    private AnnotationConfigApplicationContext start() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        TestPropertySourceUtils.addInlinedPropertiesToEnvironment(context,
                "login.persist=true", "login.state-file=target/login-session.json",
                "login.cookie-file=", "login.auth-file=",
                "mtop.cookie=cookie2=legacy; _m_h5_tk=legacy_1", "mtop.token=legacy_1", "mtop.sid=legacy-sid");
        context.register(LoginSession.class, MtopTokenManager.class, HumanBehaviorSimulator.class);
        context.refresh();
        return context;
    }

    private void assertClean(AnnotationConfigApplicationContext context) {
        LoginSession login = context.getBean(LoginSession.class);
        MtopTokenManager tokens = context.getBean(MtopTokenManager.class);
        assertFalse(login.isLoggedIn());
        assertNull(login.cookieHeader());
        assertEquals("", login.mtopSid());
        assertFalse(tokens.hasToken());
        assertNull(tokens.cookie());
        assertEquals("none", tokens.source());
        assertEquals("", context.getBean(HumanBehaviorSimulator.class).sessionSid());
    }
}

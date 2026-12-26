package com.taobao.search.sign;

import com.taobao.search.service.LoginSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** 识图搜索风控修复：长 wua 同源守卫 + 短时效惩罚 Cookie 过滤。 */
class DeviceCoherenceTest {

    @Test
    void longWuaStateRejectsCrossDeviceUmt() {
        LongWuaState state = LongWuaState.load("config/pure-long-wua-state.json");
        assertNotNull(state);
        assertDoesNotThrow(() -> state.validateProfile(
                "config/pure-server-device.json", state.getXUmt(), "utdid", "deviceId"));
        // 别名路径但磁盘内容同源（simulated-device.json 与 pure-server-device.json 内容一致）
        assertDoesNotThrow(() -> state.validateProfile(
                "config/simulated-device.json", state.getXUmt(), "utdid", "deviceId"));
        assertThrows(IllegalStateException.class, () -> state.validateProfile(
                "config/pure-server-device.json", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "utdid", "deviceId"));
        assertTrue(state.identitySummary().contains("umt="));
        assertFalse(state.identitySummary().contains(state.getXMiniWua()));
    }

    @Test
    void longWuaStateRejectsAliasProfileWithDifferentContent(@TempDir Path tmp) throws Exception {
        LongWuaState state = LongWuaState.load("config/pure-long-wua-state.json");
        Path fake = tmp.resolve("alias-device.json");
        Files.write(fake, "{\"utdid\":\"X\",\"deviceId\":\"Y\",\"umt\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}"
                .getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalStateException.class, () -> state.validateProfile(
                fake.toString(), state.getXUmt(), "utdid", "deviceId"));
    }

    @Test
    void tokenManagerDropsTransientPunishCookies() {
        MtopTokenManager mgr = new MtopTokenManager();
        boolean changed = mgr.absorb(Arrays.asList(
                "_m_h5_tk=abcdef123456_1798190000000; Max-Age=600; Path=/",
                "x5secdata=xgd041db54d9...; Max-Age=20; Domain=taobao.com; Path=/",
                "x5step=2; Max-Age=20; Path=/"));
        assertTrue(changed);
        assertTrue(mgr.hasToken());
        String cookie = mgr.cookie();
        assertFalse(cookie.contains("x5secdata"));
        assertFalse(cookie.contains("x5step"));
        assertTrue(cookie.contains("_m_h5_tk"));

        mgr.applyInjected(null, "cookie2=abc; unb=123; x5secdata=evil");
        assertFalse(mgr.cookie().contains("x5secdata"));
    }

    @Test
    void loginSessionRequiresCompleteIdentityAndDropsPunishCookies() {
        LoginSession session = new LoginSession();
        session.absorb(Arrays.asList(
                "unb=2265786202; Path=/",
                "x5secdata=xgd041db54d9; Max-Age=20; Path=/",
                "cookie2=161767afd2ec483e76889a8f91e96719; Path=/"));
        assertTrue(session.hasCompleteLogin());
        assertFalse(session.cookieHeader().contains("x5secdata"));

        session.clear();
        session.injectCookie("unb=2265786202; uc3=lg2=abc");
        assertTrue(session.hasCookie());
        assertFalse(session.hasCompleteLogin());
        assertFalse(session.isLoggedIn());
    }
}

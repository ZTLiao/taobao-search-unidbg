package com.taobao.search.probe;

import com.taobao.search.sign.MockMtopSigner;
import com.taobao.search.sign.UmidMtopSigner;
import com.taobao.search.sign.UmidTokenSimulator;
import org.junit.Test;

import java.lang.reflect.Field;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * UMID 模拟链路回归：initUMID 成功回调 -> XState -> x-umt。
 *
 * 运行：mvn -Dtest=UmidSimulatorTest test
 */
public class UmidSimulatorTest {

    public static void main(String[] args) {
        UmidSimulatorTest t = new UmidSimulatorTest();
        try {
            t.pinnedInitWritesXStateAndIgnoresFailedCallback();
            t.derivedTokenIsDeterministicForSameDeviceProfile();
            t.clearAndRemoteAdoptMimicAppDataResetAndFridaSync();
            t.umidBackendInjectsXUmtIntoSignResult();
            System.out.println("UMID_SIM_RESULT=PASS");
        } catch (Throwable e) {
            e.printStackTrace();
            System.out.println("UMID_SIM_RESULT=FAIL");
            System.exit(1);
        }
    }

    private static final String PINNED = "ELQBLZhLPC6EkQKiENg4udhCnLEO5Av7";
    private static final String APP_KEY = "21646297";
    private static final String UTDID = "awT8u+pBXpwDAP6DXvILEyAU";
    private static final String DEVICE = "As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv";
    private static final String TTID = "231200@taobao_android_10.69.0";

    @Test
    public void pinnedInitWritesXStateAndIgnoresFailedCallback() {
        UmidTokenSimulator sim = sim(true, UmidTokenSimulator.MODE_PINNED, PINNED);

        String token = sim.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);
        assertEquals(PINNED, token);
        assertEquals(PINNED, sim.fromXState("mtop"));
        assertEquals("pinned", sim.status().get("source"));

        // 真机 resultCode != 200 时 tb/n9f$a 只打日志不写 umt。
        assertFalse(sim.onUMIDInitFinishedEx("should-not-win", -1));
        assertEquals(PINNED, sim.token());
    }

    @Test
    public void derivedTokenIsDeterministicForSameDeviceProfile() {
        UmidTokenSimulator a = sim(true, UmidTokenSimulator.MODE_DERIVED, "");
        UmidTokenSimulator b = sim(true, UmidTokenSimulator.MODE_DERIVED, "");

        String ta = a.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);
        String tb = b.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);

        assertEquals(ta, tb);
        assertEquals(32, ta.length());
        assertEquals("derived", a.status().get("source"));

        String other = a.init(APP_KEY, 0, "", "mtop", "other-utdid", DEVICE, TTID);
        assertNotEquals(ta, other);
    }

    @Test
    public void clearAndRemoteAdoptMimicAppDataResetAndFridaSync() {
        UmidTokenSimulator sim = sim(true, UmidTokenSimulator.MODE_PINNED, PINNED);
        sim.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);

        sim.clear();
        assertNull(sim.token());
        assertNull(sim.fromXState("mtop"));

        String reinit = sim.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);
        assertEquals(PINNED, reinit);

        String remote = "remote-umt-value-from-frida";
        sim.adoptRemoteUmt(remote);
        assertEquals(remote, sim.token());
        assertEquals("remote", sim.status().get("source"));
    }

    @Test
    public void umidBackendInjectsXUmtIntoSignResult() throws Exception {
        UmidTokenSimulator sim = sim(true, UmidTokenSimulator.MODE_PINNED, PINNED);
        sim.init(APP_KEY, 0, "", "mtop", UTDID, DEVICE, TTID);

        UmidMtopSigner signer = new UmidMtopSigner();
        setField(signer, "umid", sim);
        setField(signer, "mock", new MockMtopSigner());

        Map<String, String> result = signer.sign("mtop.test.api", "1.0", APP_KEY, 123L, "{}");
        assertEquals("umid", signer.backend());
        assertEquals(PINNED, result.get("x-umt"));
        assertEquals(PINNED, result.get("umt"));
        assertEquals("simulated", result.get("_umid"));
        assertEquals("pinned", result.get("_umid_source"));
    }

    private static UmidTokenSimulator sim(boolean enabled, String mode, String pinned) {
        UmidTokenSimulator s = new UmidTokenSimulator();
        s.configure(enabled, mode, pinned, APP_KEY, 0, "", "mtop");
        return s;
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }
}

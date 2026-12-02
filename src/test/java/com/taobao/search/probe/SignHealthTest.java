package com.taobao.search.probe;

import com.taobao.search.sign.SignHealth;
import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * 签名健康守卫回归：识别 native 周期填充垃圾 x-sign / 全零 x-umt。
 *
 * 运行：java -cp target/classes:target/test-classes:$(cat target/cp.txt) \
 *            com.taobao.search.probe.SignHealthTest
 */
public class SignHealthTest {

    /** 本轮探针实测的 unidbg 垃圾 x-sign（含 c8 66 / f8 56 周期填充）。 */
    private static final String GARBAGE_X_SIGN =
            "azYBCM007xAAvAwlgjif8unhbEtMPAwsBisserwsDCwPLw8vDy8PLw8vDy8PLw8vDy8PLw8vDy8MJstYXDbLKF2YWrwMIsA8PDwMLA";
    /** 真机形态：高熵密文，无长周期重复。 */
    private static final String REAL_X_SIGN =
            "azYBCM007xAAt1eNw0JGYuKnc9XHl1eHX+jnseeHV4dUhFSEVIRUab3QdzD9WkFQ7K0mZx2LpNv8RtYuTqWcEbGhJsKd3Pf5AzXr";

    @Test
    public void detectsGarbageSign() {
        assertTrue("unidbg 周期填充签名应判为垃圾",
                SignHealth.isGarbageSign(GARBAGE_X_SIGN));
    }

    @Test
    public void passesRealHighEntropySign() {
        assertFalse("真机高熵签名不应误判",
                SignHealth.isGarbageSign(REAL_X_SIGN));
        assertFalse("H5 MD5 hex 不应误判",
                SignHealth.isGarbageSign("6923524365c8f7e38eb96c4ab6dd55ad"));
    }

    @Test
    public void detectsZeroUmt() {
        assertTrue(SignHealth.isZeroUmt("000000000000000000000000"));
        assertFalse(SignHealth.isZeroUmt("ELQBLZhLPC6EkQKiENg4udhCnLEO5Av7"));
    }

    @Test
    public void checkReportsReasonAndHint() {
        Map<String, String> bad = new HashMap<String, String>();
        bad.put("x-sign", GARBAGE_X_SIGN);
        bad.put("x-umt", "000000000000000000000000");
        Map<String, Object> r = SignHealth.check(bad);
        assertEquals(Boolean.FALSE, r.get("healthy"));
        assertEquals("GARBAGE_X_SIGN", r.get("reason"));
        assertTrue(String.valueOf(r.get("hint")).contains("rpc"));

        Map<String, String> good = new HashMap<String, String>();
        good.put("x-sign", REAL_X_SIGN);
        good.put("x-umt", "ELQBLZhLPC6EkQKiENg4udhCnLEO5Av7");
        Map<String, Object> ok = SignHealth.check(good);
        assertEquals(Boolean.TRUE, ok.get("healthy"));
        assertEquals("OK", ok.get("reason"));
    }

    public static void main(String[] args) {
        SignHealthTest t = new SignHealthTest();
        try {
            t.detectsGarbageSign();
            t.passesRealHighEntropySign();
            t.detectsZeroUmt();
            t.checkReportsReasonAndHint();
            System.out.println("SIGN_HEALTH_RESULT=PASS");
        } catch (Throwable e) {
            e.printStackTrace();
            System.out.println("SIGN_HEALTH_RESULT=FAIL");
            System.exit(1);
        }
    }
}

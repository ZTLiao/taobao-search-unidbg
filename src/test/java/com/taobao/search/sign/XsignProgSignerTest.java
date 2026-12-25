package com.taobao.search.sign;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.Test;

import java.io.File;
import java.lang.reflect.Field;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** 校验 Java 纯服务端 PROG 解释器与 Python 现场抽取资产逐字符一致。 */
public class XsignProgSignerTest {

    private static XsignProgSigner signer(String asset) throws Exception {
        XsignProgSigner s = new XsignProgSigner();
        Field f = XsignProgSigner.class.getDeclaredField("progPath");
        f.setAccessible(true);
        f.set(s, asset);
        return s;
    }

    private static void check(String asset, String sample) throws Exception {
        JsonNode n = new ObjectMapper().readTree(new File(sample));
        String a1 = n.path("a1").asText();
        String mini = n.path("x-mini-wua").asText();
        String sgext = n.path("x-sgext").asText();
        String expected = n.path("x-sign").asText();
        assertNotNull("a1 为空", a1.isEmpty() ? null : a1);
        XsignProgSigner s = signer(asset);
        String got = s.sign(a1, mini, sgext);
        assertEquals(expected, got);
    }

    @Test
    public void triWayChk3MatchesFieldSamples() throws Exception {
        for (String t : new String[]{"A", "B", "C"}) {
            check("target/xsign-prog-chk3.json", "target/live-chk-" + t + "/sign-input.json");
        }
    }

    @Test
    public void triWayQuad4MatchesFieldSamples() throws Exception {
        for (String t : new String[]{"A", "B", "C"}) {
            check("target/xsign-prog-quad4.json", "target/quad4-" + t + "/sign-input.json");
        }
    }

    @Test
    public void triWayF9660MatchesFieldSamples() throws Exception {
        for (String t : new String[]{"A", "B", "C"}) {
            check("target/xsign-prog-f9660.json", "target/fresh9660-" + t + "/sign-input.json");
        }
    }

    /** 文章式 c434 输入 PROG：从 AVMP 内 MD5 输出点抽取，in 仅读 c434 16B。 */
    @Test
    public void c434InputProgMatchesFieldSamples() throws Exception {
        for (String t : new String[]{"A", "B", "C"}) {
            check("target/xsign-prog-c434-finalT.json", "target/finalT-" + t + "/sign-input.json");
        }
    }

    /** 文章同源约束：APPENDED 或 t 漂移时必须快速失败，不得静默签发错签。 */
    @Test
    public void rejectsDriftedAppendedAndTimestamp() throws Exception {
        JsonNode n = new ObjectMapper().readTree(new File("target/finalT-A/sign-input.json"));
        String a1 = n.path("a1").asText();
        String mini = n.path("x-mini-wua").asText();
        String sgext = n.path("x-sgext").asText();
        long t = n.path("t").asLong();
        XsignProgSigner s = signer("target/xsign-prog-finalT.json");
        assertEquals(n.path("x-sign").asText(), s.sign(a1, mini, sgext, t));

        try {
            s.sign(a1, mini + "x", sgext, t);
            fail("APPENDED 漂移应被拒绝");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("APPENDED"));
        }
        try {
            s.sign(a1, mini, sgext, t + 60);
            fail("t 与 x-sgext 时间戳不一致应被拒绝");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("时间戳"));
        }
    }
}

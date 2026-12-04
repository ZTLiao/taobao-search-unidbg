package com.taobao.search.login;

import com.alibaba.fastjson.JSON;
import com.taobao.search.service.LoginService.LoginResult;
import org.junit.jupiter.api.Test;
import java.util.LinkedHashMap;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class LoginDiagnosticsTest {
    @Test
    void body419AndHttp419AreBothInconclusiveForSignature() {
        LoginResult r = new LoginResult();
        r.http = 200;
        r.ret = "FAIL_SYS_USER_VALIDATE::blocked";
        assertEquals("GATEWAY_REJECTED_OR_CHALLENGE", LoginDiagnostics.category(r));
        assertEquals("UNKNOWN", LoginDiagnostics.result(r).get("signatureAccepted"));
        r.http = 419;
        r.ret = null;
        r.respHeaders.put("location", "https://example.com/challenge?token=secret");
        assertEquals(true, LoginDiagnostics.result(r).get("challengeAvailable"));
        assertFalse(JSON.toJSONString(LoginDiagnostics.result(r)).contains("token=secret"));
        r.http = 200;
        r.ret = "FAIL_SYS_ILEGEL_SIGN::rejected";
        assertEquals("REJECTED", LoginDiagnostics.result(r).get("signatureAccepted"));
    }

    @Test
    void requestSummaryContainsLengthsAndConsistencyNotSecrets() {
        Map<String, String> f = new LinkedHashMap<String, String>();
        Map<String, String> h = new LinkedHashMap<String, String>();
        f.put("data", "password=private-password&smsCode=1234");
        f.put("sign", "private-signature");
        f.put("utdid", "private-utdid");
        f.put("t", "123");
        h.put("m-sign", "private-signature");
        h.put("x-sign", "private-signature");
        h.put("x-utdid", "private-utdid");
        h.put("m-t", "456");
        h.put("Cookie", "cookie2=private-cookie");
        Map<String, Object> summary = LoginDiagnostics.requestSummary(f, h, "encoded");
        String json = JSON.toJSONString(summary);
        assertFalse(json.contains("private-"), json);
        assertEquals(false, ((Map<?, ?>) summary.get("consistent")).get("timestamp"));
        assertEquals(true, ((Map<?, ?>) summary.get("consistent")).get("sign"));
    }

    @Test
    void businessAcceptanceIsNotHandsetDelivery() {
        LoginResult r = new LoginResult();
        r.api = "mtop.alibaba.havana.login.smssend";
        r.success = true;
        assertEquals(false, LoginDiagnostics.result(r).get("smsAccepted"));
        r.smsSid = "challenge";
        assertEquals(true, LoginDiagnostics.result(r).get("smsAccepted"));
        assertEquals(false, LoginDiagnostics.result(r).get("deliveryConfirmed"));
    }
}

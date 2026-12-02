package com.taobao.search.sign;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * UMID 链路模拟签名后端。
 *
 * 只模拟 x-umt 的获取/缓存/注入部分；x-sign 仍由 MockMtopSigner 产出占位值。
 * 用途：本地验证「initUMID -> onUMIDInitFinishedEx -> XState -> x-umt -> 请求」
 * 这条链路是否接通，不代表能通过淘宝网关的 native 签名校验。
 */
@Component
public class UmidMtopSigner implements MtopSigner {

    @Autowired
    private UmidTokenSimulator umid;

    @Autowired
    private MockMtopSigner mock;

    @Override
    public String backend() {
        return "umid";
    }

    @Override
    public Map<String, String> sign(String api, String version, String appKey, long t, String data) {
        return sign(api, version, appKey, t, data, null, null, null);
    }

    @Override
    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String token, String cookie) {
        return sign(api, version, appKey, t, data, token, cookie, null);
    }

    @Override
    public Map<String, String> sign(String api, String version, String appKey, long t,
                                    String data, String token, String cookie, SignContext ctx) {
        Map<String, String> result = new HashMap<String, String>(mock.sign(api, version, appKey, t, data));
        String umt = umid == null ? null : umid.token();
        if (umt != null && !umt.trim().isEmpty()) {
            result.put("x-umt", umt.trim());
            // 真机 InnerProtocolParamBuilderImpl 会把 native x-umt 写入业务参数 umt。
            result.put("umt", umt.trim());
        }
        result.put("_umid", "simulated");
        if (umid != null) {
            result.put("_umid_mode", String.valueOf(umid.status().get("mode")));
            result.put("_umid_source", String.valueOf(umid.status().get("source")));
        }
        return result;
    }
}

package com.taobao.search.controller;

import com.taobao.search.service.AmdcDispatchClient;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AMDC 配置下发链路观测接口（2026-11-26）。
 * POST /api/amdc/dispatch 触发一次 anet /amdc/mobileDispatch 请求，返回签名串/签名/响应诊断。
 */
@RestController
public class AmdcController {

    @Autowired
    private AmdcDispatchClient amdc;

    @PostMapping("/api/amdc/dispatch")
    public Map<String, Object> dispatch(@RequestBody(required = false) Map<String, Object> body) {
        Map<String, Object> b = body == null ? new LinkedHashMap<String, Object>() : body;
        AmdcDispatchClient.AmdcResult r = amdc.dispatch(
                str(b.get("deviceId")), str(b.get("sid")), str(b.get("netType")),
                str(b.get("lat")), str(b.get("lng")), str(b.get("appVersion")),
                str(b.get("brand")), str(b.get("model")), str(b.get("osVersion")));
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("success", r.success);
        m.put("status", r.status);
        m.put("detail", r.detail);
        m.put("requestUrl", r.requestUrl == null ? "" : r.requestUrl);
        m.put("signLen", r.sign == null ? 0 : r.sign.length());
        m.put("signInput", r.signInput);
        m.put("rawResponse", r.rawResponse == null ? "" : r.rawResponse.substring(0, Math.min(500, r.rawResponse.length())));
        return m;
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }
}

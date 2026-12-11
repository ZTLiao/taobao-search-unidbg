package com.taobao.search.controller;

import com.taobao.search.config.DeviceProfileService;
import com.taobao.search.sign.MtopTokenManager;
import com.taobao.search.sign.SignerRouter;
import com.taobao.search.sign.UmidTokenSimulator;
import com.taobao.search.sign.UnidbgMtopSigner;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** 健康检查 + 当前配置 / token 会话概览 */
@RestController
public class HealthController {

    @Value("${search.sign-backend:h5}")
    private String backend;

    @Value("${mtop.gateway:}")
    private String gateway;

    @Value("${mtop.protocol:h5}")
    private String protocol;

    @Value("${mtop.app-key:21646297}")
    private String appKey;

    @Value("${mtop.token-handshake.enabled:true}")
    private boolean handshakeEnabled;

    @Value("${unidbg.enabled:false}")
    private boolean unidbgEnabled;

    @Autowired
    private SignerRouter signerRouter;

    @Autowired
    private MtopTokenManager tokenManager;

    @Autowired
    private UmidTokenSimulator umidSimulator;

    @Autowired
    private DeviceProfileService deviceProfile;

    @Autowired(required = false)
    private UnidbgMtopSigner unidbgSigner;

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("status", "UP");
        m.put("service", "taobao-search-service");
        m.put("signBackend", backend);
        m.put("availableBackends", signerRouter.availableBackends());
        m.put("tokenHandshakeEnabled", handshakeEnabled);
        m.put("gateway", gateway);
        m.put("protocol", protocol);
        m.put("appKey", appKey);
        m.put("token", tokenManager.status());
        m.put("nativeBackendEnabled", unidbgEnabled);
        m.put("umidSimulator", umidSimulator.status());
        m.put("deviceProfile", deviceProfile.status());
        m.put("sgext", unidbgSigner == null
                ? java.util.Collections.singletonMap("available", false) : unidbgSigner.sgextStatus());
        m.put("endpoints", new String[]{
                "/api/search", "/api/suggest", "/api/image_search", "/api/image_search/path",
                "/api/image_search/status",
                "/api/token", "/api/token/handshake", "/api/health",
                "/api/umid/status", "/api/umid/reinit", "/api/umid/clear"});
        return m;
    }
}

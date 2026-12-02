package com.taobao.search.service;

import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AMDC (anet mobileDispatch) 配置下发链路的服务端复刻（2026-11-26）。
 *
 * 反编译依据（gradle-project classes.dex）：
 *   DispatchConstants  : serverPath=/amdc/mobileDispatch, domains=[amdc.m.taobao.com,...], v=6.7
 *   DispatchParamBuilder.getSign() : 24 字段按固定顺序 '&' 拼接 -> IAmdcSign.sign()
 *   IAmdcSign.sign()    : SecurityGuardImpl.sign(requestType=3, HMAC-SHA1)
 *                          -> sgdex C0136/C0146 doCommand(10401, [INPUT map, appKey, 3, authCode, true])
 *   IAmdcSign.aesEncryptStr() : staticSafeEncrypt(16, appKey, data, authCode)
 *                          -> sgdex C0137 doCommand(10601, [1,16,1,appKey,bytes,authCode])
 *   x-am-sign / x-am-code 属于 native xnet 的【响应头校验】，不是请求签名，无需 Java 生成。
 *
 * 重要边界（UmidChainProbe 实测）：unidbg 内 10401 因 SecException(608) / 10601 因 native
 * 密钥态缺失无法产出签名——AMDC 签名密钥属 SG native 运行时态，与 UMID token 一样无法
 * 纯服务端生成。本类完整实现了请求拼装与网络链路；当 SG 签名不可用时返回明确的
 * SIGN_UNAVAILABLE 结果并附诊断，不伪造签名。
 */
@Service
public class AmdcDispatchClient {

    private static final Logger log = LoggerFactory.getLogger(AmdcDispatchClient.class);

    @Value("${amdc.enabled:false}")
    private boolean enabled;

    @Value("${amdc.app-key:21646297}")
    private String appKey;

    @Value("${amdc.auth-code:}")
    private String authCode;

    @Value("${amdc.host:amdc.m.taobao.com}")
    private String host;

    @Value("${amdc.timeout-ms:10000}")
    private int timeoutMs;

    @Value("${mtop.app-key:21646297}")
    private String mtopAppKey;

    private SecurityGuardEngine sg() {
        return SecurityGuardEngine.getInstance(
                SgPaths.SO, SgPaths.officialApk(), SgPaths.MAIN_ZIP, SgPaths.TOTEM,
                mtopAppKey, "10.69.0", false);
    }

    /** AMDC 请求结果 */
    public static class AmdcResult {
        public boolean success;
        public String status;         // OK / DISABLED / SIGN_UNAVAILABLE / HTTP_ERROR
        public String requestUrl;
        public String signInput;      // 24 字段签名串（诊断）
        public String sign;           // SG 签名（可能为空）
        public String rawResponse;
        public String detail;
    }

    /**
     * 按 DispatchParamBuilder.buildParamMap 拼装参数并请求 /amdc/mobileDispatch。
     * @param deviceId  UTDID
     * @param sid       userId（未登录为空）
     * @param netType   WIFI / 3G ...
     * @param lat/lng   经纬度（无则空）
     */
    public AmdcResult dispatch(String deviceId, String sid, String netType,
                               String lat, String lng, String appVersion,
                               String brand, String model, String osVersion) {
        AmdcResult r = new AmdcResult();
        if (!enabled) {
            r.status = "DISABLED";
            r.detail = "amdc.enabled=false（默认关闭，需真机 SG 签名态才可用）";
            return r;
        }
        long t = System.currentTimeMillis() / 1000;
        // 24 字段签名串，顺序严格按 DispatchParamBuilder.getSign()
        String[] signFields = {
                appKey,                 // appkey
                host,                   // domain
                "taobao",               // appName
                nz(appVersion),         // appVersion
                "",                     // bssid
                "",                     // channel
                nz(deviceId),           // deviceId (UTDID)
                nz(lat), nz(lng),       // lat / lng
                nz(brand) + " " + nz(model), // machine
                nz(netType),            // netType
                "",                     // other
                "android",              // platform
                nz(osVersion),          // platformVersion
                "",                     // preIp
                nz(sid),                // sid
                String.valueOf(t),      // t
                "6.7",                  // v (ROUTE_VER_CODE_PROTOCOL)
                "hmacSha1",             // signType
                "0",                    // cv
                "", "",                 // carrier / mnc
                "4",                    // stackType
                ""                      // abStrategy
        };
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < signFields.length; i++) {
            if (i > 0) sb.append('&');
            sb.append(nz(signFields[i]));
        }
        r.signInput = sb.toString();

        // SG requestType=3 HMAC-SHA1 签名
        String sign = sg().amdcSign(r.signInput, appKey, authCode);
        r.sign = sign;
        if (sign == null || sign.isEmpty()) {
            r.status = "SIGN_UNAVAILABLE";
            r.detail = "SG 10401(requestType=3) 未产出签名：AMDC 密钥属 native 运行时态，"
                    + "unidbg 无真机会话态时返回 SecException(608)。需真机 SG 现场签名（sign-backend=rpc）或真机会话。";
            return r;
        }

        // 请求参数（GET query，按 DispatchCore.buildRequestUrl 形态）
        Map<String, String> q = new LinkedHashMap<String, String>();
        q.put("appkey", appKey);
        q.put("v", "6.7");
        q.put("appVersion", nz(appVersion));
        q.put("cv", "0");
        q.put("deviceId", nz(deviceId));
        q.put("netType", nz(netType));
        q.put("t", String.valueOf(t));
        q.put("signType", "hmacSha1");
        q.put("sign", sign);
        String query = encode(q);
        r.requestUrl = "https://" + host + "/amdc/mobileDispatch?" + query;

        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(r.requestUrl).openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestProperty("User-Agent", "MTOPSDK/3.1.1.7 (Android)");
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            r.rawResponse = readAll(is);
            // 响应 secData 若有，解密走 10601 op=2
            r.success = code == 200;
            r.status = r.success ? "OK" : "HTTP_ERROR";
            r.detail = "HTTP " + code;
        } catch (Exception e) {
            r.status = "HTTP_ERROR";
            r.detail = String.valueOf(e);
            log.warn("[AMDC] 请求失败: {}", e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
        return r;
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String encode(Map<String, String> m) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : m.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(e.getKey()).append('=');
            try {
                sb.append(java.net.URLEncoder.encode(nz(e.getValue()), "UTF-8"));
            } catch (Exception ignore) { sb.append(nz(e.getValue())); }
        }
        return sb.toString();
    }

    private static String readAll(InputStream is) throws Exception {
        if (is == null) return "";
        BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line);
        br.close();
        return sb.toString();
    }
}

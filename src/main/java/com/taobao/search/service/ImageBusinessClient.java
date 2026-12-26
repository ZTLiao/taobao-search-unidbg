package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.model.ApiResponse;
import com.taobao.search.model.ImageSearchRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Calls tb.pft.c() through the local bridge, using the installed App's state. */
@Component
public class ImageBusinessClient {
    @Value("${image.business-url:}")
    private String endpoint;

    @Value("${image.business-timeout-ms:35000}")
    private int timeoutMs;

    public ApiResponse search(ImageSearchRequest req, String fileBase64) {
        String api = TaobaoConstants.API_IMAGE_SEARCH;
        if (endpoint == null || endpoint.trim().isEmpty()) {
            return ApiResponse.fail(api, "app-business", "image.business-url 未配置");
        }
        // tb.pft's Bitmap constructor always uses the full bitmap, JPEG quality 70.
        if (req.getRegion() != null && !req.getRegion().trim().isEmpty()) {
            return ApiResponse.fail(api, "app-business", "App 业务探针当前只支持整图，请省略 region");
        }
        if (req.getQuality() != 70) {
            return ApiResponse.fail(api, "app-business", "App 业务链固定使用 JPEG quality=70");
        }
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        if (req.getImageBase64() != null && !req.getImageBase64().isEmpty()) {
            payload.put("imageBase64", req.getImageBase64());
        } else if (fileBase64 != null) {
            payload.put("imageBase64", fileBase64);
        } else if (req.getImageUrl() != null && !req.getImageUrl().isEmpty()) {
            payload.put("imageUrl", req.getImageUrl());
        } else {
            return ApiResponse.fail(api, "app-business", "需要提供 imageBase64 / imageUrl / imagePath 之一");
        }
        int callbackTimeout = Math.max(1000, Math.min(timeoutMs, 120000));
        payload.put("timeoutMs", callbackTimeout);
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(endpoint).openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(callbackTimeout + 10000);
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(JSON.toJSONString(payload).getBytes("UTF-8"));
            }
            int status = conn.getResponseCode();
            String raw;
            try (InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[8192];
                int count;
                if (in != null) while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
                raw = new String(out.toByteArray(), "UTF-8");
            }
            JSONObject result = JSON.parseObject(raw);
            if (result == null) throw new IllegalStateException("bridge returned an empty response");
            return toApiResponse(result);
        } catch (Exception error) {
            return ApiResponse.fail(api, "app-business", endpoint, error.toString())
                    .withDiagnostics("LOCAL_ERROR", "app-managed", 0,
                            "检查图片业务桥接 /health 与设备连接。", null, null);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    ApiResponse toApiResponse(JSONObject result) {
        String api = TaobaoConstants.API_IMAGE_SEARCH;
        JSONObject request = result.getJSONObject("request");
        if (request != null && request.getString("api") != null) api = request.getString("api");
        JSONObject response = result.getJSONObject("response");
        String ret = response == null ? null : response.getString("retCode");
        JSONArray gateways = result.getJSONArray("gatewayResponses");
        if (gateways != null && !gateways.isEmpty()) {
            JSONArray codes = gateways.getJSONObject(gateways.size() - 1).getJSONArray("ret");
            if (codes != null && !codes.isEmpty()) ret = codes.getString(0);
        }
        Map<String, String> meta = new LinkedHashMap<String, String>();
        meta.put("requestStack", "app-business-tb.pft.c");
        meta.put("outcome", result.getString("outcome"));
        if (request != null) meta.put("appId", request.getString("appId"));
        // A gateway success alone is insufficient: require the complete business callback.
        if (result.getBooleanValue("success") && "success".equals(result.getString("callback"))
                && response != null && "SUCCESS".equals(response.getString("retCode"))) {
            JSONObject full = result.getJSONObject("result");
            JSONObject data = full == null ? null : full.getJSONObject("data");
            if (data == null) data = response.getJSONObject("data");
            List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
            // Preserve complete raw data; unrecognized arrays are not assumed to be products.
            if (data != null) {
                for (String key : new String[]{"items", "resultList", "auctionList"}) {
                    Object value = data.get(key);
                    if (value instanceof List) {
                        for (Object item : (List<?>) value) {
                            if (item instanceof JSONObject) items.add((JSONObject) item);
                        }
                        if (!items.isEmpty()) break;
                    }
                }
            }
            return ApiResponse.ok(api, ret, "app-business", endpoint, data, items)
                    .withDiagnostics("SUCCESS", "app-managed", 1, null, null, meta);
        }
        String error = ret != null && "SUCCESS".equals(ret.split("::", 2)[0])
                ? "APP_BUSINESS_INCOMPLETE" : ret;
        if (error == null) error = result.getString("error");
        if (error == null) error = result.getString("message");
        if (error == null) error = "APP_BUSINESS_INCOMPLETE";
        String classification = ret == null ? "LOCAL_ERROR" : "FAIL";
        String hint = "查看业务探针证据中的回调、网关返回和超时阶段。";
        if (error.contains("USER_VALIDATE")) {
            classification = "VALIDATION_REQUIRED";
            hint = "网关要求用户验证；本次未返回图片搜索结果。请在 App 内按提示处理后重试。";
        } else if (error.contains("SESSION_EXPIRED") || error.contains("SESSION_INVALID")) {
            classification = "SESSION_EXPIRED";
            hint = "网关报告登录授权过期，已清空持久化缓存并触发自动重新登录；如需验证码请调用 /api/login/relogin 后提交 /api/login/confirm。";
        } else if (error.contains("ILEGEL_SIGN")) {
            classification = "SIGN_REJECTED";
        } else if (error.contains("TRAFFIC_LIMIT")) {
            classification = "RISK_CONTROL";
        } else if ("callback_timeout".equals(result.getString("outcome"))) {
            classification = "APP_CALLBACK_TIMEOUT";
        }
        return ApiResponse.fail(api, "app-business", endpoint, error)
                .withDiagnostics(classification, "app-managed", request == null ? 0 : 1, hint, null, meta);
    }
}

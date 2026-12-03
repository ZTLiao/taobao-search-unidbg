package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.model.ApiResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Image similarity over the explicitly bounded local product catalog. */
@Component
public class VisualImageClient {
    @Value("${image.visual-url:http://127.0.0.1:9194/search}")
    private String endpoint;

    public ApiResponse search(String base64) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(endpoint).openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(60000);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            byte[] payload = JSON.toJSONBytes(Collections.singletonMap("imageBase64", base64));
            try (OutputStream out = connection.getOutputStream()) { out.write(payload); }
            int status = connection.getResponseCode();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (InputStream in = status >= 400 ? connection.getErrorStream() : connection.getInputStream()) {
                byte[] buffer = new byte[8192];
                int count;
                if (in != null) while ((count = in.read(buffer)) != -1) bytes.write(buffer, 0, count);
            }
            JSONObject result = JSON.parseObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
            if (status != 200 || result == null || !result.getBooleanValue("success")) {
                return ApiResponse.fail("catalog-image-search", "local-chinese-clip", endpoint,
                        result == null ? "视觉服务无响应" : result.getString("error"));
            }
            JSONArray array = result.getJSONArray("items");
            List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
            if (array != null) for (Object item : array) {
                if (item instanceof JSONObject) items.add((JSONObject) item);
            }
            if (items.isEmpty()) return ApiResponse.fail("catalog-image-search", "local-chinese-clip", "图库无结果");
            return ApiResponse.ok("catalog-image-search", "SUCCESS::本地图库相似商品",
                    "local-chinese-clip", endpoint, result, items)
                    .withDiagnostics("SUCCESS", "none", 1,
                            "本地商品图库视觉相似检索；分数不是同款概率，价格来自采集快照。", null, null);
        } catch (Exception error) {
            return ApiResponse.fail("catalog-image-search", "local-chinese-clip", endpoint, error.toString())
                    .withDiagnostics("LOCAL_ERROR", "none", 0,
                            "启动 python tools/visual_image_search.py --serve 9194", null, null);
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}

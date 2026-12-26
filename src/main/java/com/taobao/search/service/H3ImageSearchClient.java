package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.model.ApiResponse;
import com.taobao.search.model.ImageSearchRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 纯服务端 H3 拍立淘识图搜索桥接。
 *
 * 与已通过的 smssend/smslogin 使用完全相同的 H3 通道与 70102 同源四头生成链路
 * （在线 repTg/dt + 1620B SG_INNER_DATA_AVMP 资产 + Key20Deriver key20 keyswap，
 * 原生 AVMP 产 209B x-mini-wua + 60B 同源 x-gst），避免 HTTP/1.1 形态的
 * "请检查是否使用了代理软件或VPN" 前置拦截。
 *
 * 授权 Cookie 来自 {@link LoginSession} 的跨重启持久化缓存；网关报告过期时
 * 由 {@link ImageSearchService} 清空缓存并触发重新登录。
 * 官方验证后获得的短时效 x5secdata 可通过 request.challengeCookie 当次透传，不落盘。
 */
@Component
public class H3ImageSearchClient {

    private static final Logger log = LoggerFactory.getLogger(H3ImageSearchClient.class);

    @Value("${image.h3.script:tools/h3_image_search.py}")
    private String script;

    @Value("${image.allowed-dir:/tmp/tb_img}")
    private String allowedDir;

    @Value("${image.h3.timeout-seconds:180}")
    private int timeoutSeconds;

    public ApiResponse search(ImageSearchRequest req, String fileBase64) {
        String api = TaobaoConstants.API_IMAGE_SEARCH;
        String imagePath = null;
        Path tmpCookie = null;
        boolean temporary = false;
        try {
            if (req.getImagePath() != null && !req.getImagePath().trim().isEmpty()) {
                imagePath = req.getImagePath().trim();
            } else {
                String b64 = req.getImageBase64();
                if (b64 == null || b64.isEmpty()) b64 = fileBase64;
                if (b64 == null || b64.isEmpty()) {
                    return ApiResponse.fail(api, "h3-pure-server", "需要提供 imageBase64 或 imagePath");
                }
                b64 = b64.contains(",") ? b64.substring(b64.indexOf(',') + 1) : b64;
                Path base = Paths.get(allowedDir).toRealPath();
                Files.createDirectories(base);
                Path tmp = Files.createTempFile(base, "h3-plt-", ".img");
                Files.write(tmp, Base64.getDecoder().decode(b64));
                imagePath = tmp.toString();
                temporary = true;
            }
            String tag = "spring_h3_" + System.currentTimeMillis();
            ProcessBuilder pb = new ProcessBuilder("python", script, imagePath, tag);
            pb.directory(Paths.get("").toAbsolutePath().toFile());
            Map<String, String> env = pb.environment();
            if (req.getCookie() != null && !req.getCookie().trim().isEmpty()) {
                tmpCookie = Files.createTempFile("h3-plt-ck-", ".txt");
                Files.write(tmpCookie, req.getCookie().trim().getBytes(StandardCharsets.UTF_8));
                env.put("H3_PLT_COOKIE_FILE", tmpCookie.toString());
            }
            if (req.getChallengeCookie() != null && !req.getChallengeCookie().trim().isEmpty()) {
                env.put("H3_PLT_CHALLENGE_COOKIE", req.getChallengeCookie().trim());
            }
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String output;
            try (InputStream in = p.getInputStream()) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
                output = new String(bos.toByteArray(), StandardCharsets.UTF_8);
            }
            boolean finished = p.waitFor(timeoutSeconds, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return ApiResponse.fail(api, "h3-pure-server", "H3 图搜超时（" + timeoutSeconds + "s）");
            }
            String verifyPath = "target/h3-verify-" + tag + ".json";
            String bodyPath = "target/h3-verify-" + tag + "-body.json";
            String logPath = "target/h3-verify-" + tag + ".log";
            try {
                Files.write(Paths.get("target/h3-verify-" + tag + ".stdout.log"),
                        output.getBytes(StandardCharsets.UTF_8));
            } catch (Exception ignored) { }
            if (!Files.isRegularFile(Paths.get(verifyPath))) {
                return ApiResponse.fail(api, "h3-pure-server", "H3 图搜未产生回执：rc=" + p.exitValue()
                        + " output=" + output.substring(0, Math.min(600, output.length())));
            }
            JSONObject verify = JSON.parseObject(new String(Files.readAllBytes(Paths.get(verifyPath)), StandardCharsets.UTF_8));
            String ret = verify.getString("ret");
            String body = Files.isRegularFile(Paths.get(bodyPath))
                    ? new String(Files.readAllBytes(Paths.get(bodyPath)), StandardCharsets.UTF_8) : "";
            JSONObject root = null;
            try { root = JSON.parseObject(body); } catch (Exception ignored) { }
            String retText = root == null ? ret : firstRet(root);
            if (retText == null) retText = ret == null ? "" : ret;
            String logText = Files.isRegularFile(Paths.get(logPath))
                    ? new String(Files.readAllBytes(Paths.get(logPath)), StandardCharsets.UTF_8) : "";
            String punishUrl = extractLocation(logText);

            if ("SUCCESS".equalsIgnoreCase(retText) || retText.startsWith("SUCCESS::")) {
                JSONObject data = root == null ? null : root.getJSONObject("data");
                List<Map<String, Object>> items = collectItems(data);
                if (items.isEmpty()) {
                    return ApiResponse.empty(api, retText, "h3-pure-server", "guide-acs.m.taobao.com", data);
                }
                return ApiResponse.ok(api, retText, "h3-pure-server", "guide-acs.m.taobao.com",
                        data == null ? new LinkedHashMap<String, Object>() : data, items)
                        .withDiagnostics("SUCCESS", "persistent-cache", 1,
                                "纯服务端 H3 拍立淘；209B 长 wua + 持久化登录授权", null, null);
            }
            String upper = retText.toUpperCase(Locale.ROOT) + " " + body.toUpperCase(Locale.ROOT);
            if (upper.contains("SESSION_EXPIRED") || upper.contains("SESSION_INVALID")
                    || upper.contains("LOGIN_EXPIRED")) {
                return ApiResponse.fail(api, "h3-pure-server", retText)
                        .withDiagnostics("SESSION_EXPIRED", "persistent-cache", 1,
                                "缓存登录授权已过期，将清空缓存并触发重新登录。", null, null);
            }
            String classification = upper.contains("USER_VALIDATE") || upper.contains("JCAPPuzzle".toUpperCase(Locale.ROOT))
                    || "419".equals(ret) ? "VALIDATION_REQUIRED" : "RISK_CONTROL";
            String hint = "纯服务端 H3 图搜命中网关人工验证挑战（x5secdata/jcappuzzle）。"
                    + "请在官方客户端/浏览器按提示完成验证后，把当次 x5secdata 通过 challengeCookie 传入重试；"
                    + "绝不缓存或自动绕过挑战票据。";
            ApiResponse out = ApiResponse.fail(api, "h3-pure-server", retText)
                    .withDiagnostics(classification, "persistent-cache", 1, hint, null, null);
            if (punishUrl != null) out.setPunishUrl(punishUrl);
            return out;
        } catch (IOException e) {
            return ApiResponse.fail(api, "h3-pure-server", "H3 图搜执行异常: " + e.toString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ApiResponse.fail(api, "h3-pure-server", "H3 图搜被中断");
        } finally {
            if (temporary && imagePath != null) {
                try { Files.deleteIfExists(Paths.get(imagePath)); } catch (Exception ignored) { }
            }
            if (tmpCookie != null) {
                try { Files.deleteIfExists(tmpCookie); } catch (Exception ignored) { }
            }
        }
    }

    private static String firstRet(JSONObject root) {
        JSONArray ret = root.getJSONArray("ret");
        if (ret != null && !ret.isEmpty()) return ret.getString(0);
        return null;
    }

    private static String extractLocation(String logText) {
        Matcher m = Pattern.compile("(?im)^\\[receive report\\] location = (.+)$").matcher(logText);
        if (m.find()) {
            String v = m.group(1).trim();
            if (v.contains("punish")) return v;
        }
        return null;
    }

    private static List<Map<String, Object>> collectItems(JSONObject data) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        if (data == null) return out;
        // 拍立淘原生 data.combos[] 结构：真实商品在 combo.insertItems（主搜同款）与
        // combo.pages（推荐/相关商品），每条必有 nid + title + priceWap + itemPic。
        // combo 自身也带 "title":"找同款" 与 header 装饰字段，绝不能把 combo 当商品，
        // 否则递归在该节点 return，导致 60 条真实商品全部漏采。
        JSONArray combos = data.getJSONArray("combos");
        if (combos != null) {
            for (int i = 0; i < combos.size(); i++) {
                JSONObject combo = combos.getJSONObject(i);
                if (combo == null) continue;
                addProductList(combo.getJSONArray("insertItems"), out);
                addProductList(combo.getJSONArray("pages"), out);
            }
        }
        if (!out.isEmpty()) return out;
        collectRec(data, out, 0);
        return out;
    }

    private static void addProductList(JSONArray arr, List<Map<String, Object>> out) {
        if (arr == null) return;
        for (int i = 0; i < arr.size(); i++) {
            JSONObject jo = arr.getJSONObject(i);
            if (isProduct(jo)) out.add(jo);
        }
    }

    private static boolean isProduct(JSONObject jo) {
        if (jo == null) return false;
        boolean hasTitle = jo.containsKey("title") || jo.containsKey("rawTitle")
                || jo.containsKey("itemTitle");
        boolean hasId = jo.containsKey("nid") || jo.containsKey("itemId")
                || jo.containsKey("item_id") || jo.containsKey("auctionId")
                || jo.containsKey("auction_id");
        return hasTitle && hasId;
    }

    @SuppressWarnings("unchecked")
    private static void collectRec(Object node, List<Map<String, Object>> out, int depth) {
        if (node == null || depth > 6) return;
        if (node instanceof JSONObject) {
            JSONObject jo = (JSONObject) node;
            if (isProduct(jo)) {
                out.add(jo);
                return;
            }
            for (Object v : jo.values()) collectRec(v, out, depth + 1);
        } else if (node instanceof JSONArray) {
            for (Object v : (JSONArray) node) collectRec(v, out, depth + 1);
        }
    }
}

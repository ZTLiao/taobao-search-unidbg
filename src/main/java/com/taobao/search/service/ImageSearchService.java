package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.model.ApiResponse;
import com.taobao.search.model.ImageSearchRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageOutputStream;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 图片搜索（拍立淘）服务。
 *
 * 链路: TaoInit.initCapture -> CaptureActivity -> BitmapUtil.encodeBitmap(bmp,JPEG,70)
 *       -> tb.pft.c() -> ImageSearchMtopUtil.j -> mtop.relationrecommend.PailitaoRecommend.recommend
 *
 * 关键点（逆向所得）：图片不是 multipart 上传，而是 JPEG->base64 放进参数 strimg，
 * 随 MTOP 请求体一起 POST；上传+识别是同一个接口。
 */
@Service
public class ImageSearchService {

    private static final Logger log = LoggerFactory.getLogger(ImageSearchService.class);

    @Autowired
    private MtopHttpClient mtop;

    @Autowired(required = false)
    private NativeSearchClient nativeSearch;

    @Autowired
    private ImageBusinessClient imageBusiness;

    @Autowired
    private VisualImageClient visualImage;

    @Autowired(required = false)
    private HumanBehaviorSimulator human;

    @Autowired(required = false)
    private LoginSession loginSession;

    @Autowired(required = false)
    private LoginService loginService;

    @Autowired(required = false)
    private H3ImageSearchClient h3ImageSearch;

    /** App 原生图搜必须用私有签名；默认 unidbg，可切 rpc。 */
    @Value("${image.sign-backend:unidbg}")
    private String imageSignBackend;

    @Value("${image.max-dimension:1600}")
    private int maxDimension;

    @Value("${image.pssource:sy}")
    private String defaultPssource;

    @Value("${image.photofrom:album}")
    private String defaultPhotofrom;

    @Value("${image.timeout-ms:45000}")
    private int timeoutMs;

    /** HTTP 模式不访问设备桥接。 */
    @Value("${image.transport:http}")
    private String imageTransport;

    /** 手工 HTTP 链路补 App WebView Cookie（x5secdata 等）。 */
    @Value("${image.app-cookie:false}")
    private boolean appCookieEnabled;

    @Value("${mtop.app-version:10.69.10}")
    private String appVersion;

    @Value("${image.provider:mtop}")
    private String provider;

    /** app-business=App 完整图片业务链；native=原生 MTOP；h5/app=手工 HTTP。 */
    @Value("${mtop.protocol:h5}")
    private String protocol;

    /** 允许读取的本地图片根目录，防止 imagePath 被用作任意文件读取。 */
    @Value("${image.allowed-dir:/tmp/tb_img}")
    private String allowedDir;

    /** 图搜运行态：用于页面判断还需要哪种登录/签名，不返回 Cookie 值。 */
    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("provider", provider);
        if ("local-visual".equalsIgnoreCase(provider)) {
            m.put("gatewayProtocol", "local-visual");
            m.put("transport", "http");
            m.put("signBackend", "local-chinese-clip");
            m.put("loginRequired", false);
            m.put("pageSizeLimit", 10);
            return m;
        }
        m.put("transport", imageTransport);
        m.put("gatewayProtocol", "app-forced");
        m.put("signBackend", imageSignBackend);
        m.put("maxDimension", maxDimension);
        m.put("pageSizeLimit", 60);
        m.put("loginRequired", true);
        m.put("loginComplete", loginSession != null && loginSession.hasCompleteLogin());
        m.put("cookieKeys", loginSession == null ? java.util.Collections.emptyList() : loginSession.cookieKeys());
        com.taobao.search.sign.LongWuaState longState =
                com.taobao.search.sign.LongWuaState.fromSystemProperty();
        m.put("longWuaState", longState == null ? "disabled" : longState.identitySummary());
        m.put("longWuaXT", longState == null ? "" : longState.getXT());
        return m;
    }

    public ApiResponse search(ImageSearchRequest req) {
        if ("local-visual".equalsIgnoreCase(provider)) {
            if (req.getRegion() != null && !req.getRegion().trim().isEmpty()) {
                return ApiResponse.fail("catalog-image-search", "local-chinese-clip", "请先裁剪图片后上传，当前不支持 region");
            }
            String base64 = req.getImageBase64();
            if (base64 == null || base64.isEmpty()) {
                base64 = req.getImagePath() == null ? null : encodeFile(req.getImagePath());
            }
            if (base64 == null || base64.isEmpty()) {
                return ApiResponse.fail("catalog-image-search", "local-chinese-clip", "请上传 imageBase64 或允许目录内的 imagePath");
            }
            return visualImage.search(base64);
        }
        // h3=纯服务端 H3 通道：与已验签通过的 smssend/smslogin 完全同源，
        // 复用持久化登录授权 + 209B 原生 AVMP 长 wua，避免 HTTP/1.1 代理/VPN 前置拦截。
        if ("h3".equalsIgnoreCase(protocol) || "h3".equalsIgnoreCase(imageTransport)) {
            ApiResponse authFail = ensureCachedAuth("h3-pure-server");
            if (authFail != null) return authFail;
            String fileB64 = null;
            if ((req.getImageBase64() == null || req.getImageBase64().isEmpty())
                    && req.getImagePath() != null && !req.getImagePath().isEmpty()) {
                fileB64 = encodeFile(req.getImagePath());
                if (fileB64 == null) return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH,
                        "h3-pure-server", "本地图片读取失败：检查 image.allowed-dir、路径和文件大小");
            }
            ApiResponse h3 = h3ImageSearch.search(req, fileB64);
            if (!h3.isSuccess() && isSessionExpired(h3)) {
                if (loginSession != null) loginSession.invalidateAuth("H3 图搜网关报告授权过期");
                LoginService.LoginResult relogin = reloginForImageSearch();
                if (relogin != null && relogin.loggedIn) {
                    return normalize(h3ImageSearch.search(req, fileB64), req);
                }
            }
            return normalize(h3, req);
        }
        if ("app-business".equalsIgnoreCase(protocol)) {
            ApiResponse authFail = ensureCachedAuth("app-business");
            if (authFail != null) return authFail;
            String fileBase64 = null;
            if ((req.getImageBase64() == null || req.getImageBase64().isEmpty())
                    && req.getImagePath() != null && !req.getImagePath().isEmpty()) {
                fileBase64 = encodeFile(req.getImagePath());
                if (fileBase64 == null) return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH,
                        "app-business", "本地图片读取失败：检查 image.allowed-dir、路径和文件大小");
            }
            ApiResponse business = imageBusiness.search(req, fileBase64);
            if (!business.isSuccess() && isSessionExpired(business)) {
                if (loginSession != null) loginSession.invalidateAuth("图搜网关报告会话失效");
                LoginService.LoginResult relogin = reloginForImageSearch();
                if (relogin != null && relogin.loggedIn) {
                    ApiResponse retry = imageBusiness.search(req, fileBase64);
                    return normalize(retry, req);
                }
            }
            return business;
        }
        Map<String, Object> biz;
        try {
            biz = buildParams(req);
        } catch (IllegalArgumentException e) {
            return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, "taobao-native", e.getMessage());
        }
        if (biz == null) {
            return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, "taobao-native",
                    "需要提供 imageBase64 / imageUrl / imagePath 之一");
        }
        String backend = req.getSignBackend() == null || req.getSignBackend().trim().isEmpty()
                ? imageSignBackend : req.getSignBackend().trim();
        if (!("rpc".equals(backend) || "unidbg".equals(backend))) {
            return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, backend,
                    "App 原生图搜需要 rpc 或 unidbg 签名后端");
        }
        // auto：bridge 在线才走原生栈；否则落纯服务端签名链路。
        boolean useNative = "native".equalsIgnoreCase(imageTransport)
                || ("auto".equalsIgnoreCase(imageTransport) && nativeSearch != null
                    && nativeSearch.isAvailable());
        if (useNative && nativeSearch != null && nativeSearch.isConfigured()) {
            ApiResponse nativeResult = nativeSearch.search(TaobaoConstants.API_IMAGE_SEARCH,
                    TaobaoConstants.API_IMAGE_SEARCH_VERSION, JSON.toJSONString(biz), "POST");
            return normalize(nativeResult, req);
        }
        boolean hasRequestCookie = req.getCookie() != null && !req.getCookie().trim().isEmpty();
        if (!hasRequestCookie) {
            ApiResponse authFail = ensureCachedAuth(backend);
            if (authFail != null) return authFail;
        }
        // 长 wua 与设备画像必须同源；错配时 fail-fast，避免把已知污染的请求发给网关放大风控。
        try {
            String activeProfile = System.getProperty("sg.device.profile",
                    System.getProperty("device.profile", ""));
            String umt = human == null ? "" : human.sessionUmt();
            String utdid = human == null ? "" : human.sessionUtdid();
            String deviceId = human == null ? "" : human.sessionDeviceId();
            com.taobao.search.sign.LongWuaState.requireCoherent(
                    activeProfile, umt, utdid, deviceId);
        } catch (IllegalStateException e) {
            return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, backend, e.getMessage())
                    .withDiagnostics("DEVICE_STATE_MISMATCH", "none", 0,
                            "本地同源性检查未通过，未向网关发送图搜请求：" + e.getMessage(),
                            null, null);
        }
        // 手工链路补 App WebView 的 x5secdata 等验证 Cookie，可与登录 Cookie 同发。
        String injectCookie = req.getCookie();
        if (!"http".equalsIgnoreCase(imageTransport) && appCookieEnabled
                && nativeSearch != null && nativeSearch.isConfigured()) {
            String appCookie = nativeSearch.appCookieFor("https://acs.m.taobao.com/");
            if (notEmpty(appCookie)) {
                injectCookie = notEmpty(injectCookie) ? injectCookie + "; " + appCookie : appCookie;
                log.debug("图搜已补 App WebView Cookie keys={}", appCookie.split(";").length);
            }
        }
        // 拍立淘只走 acs app 网关；即使全局 mtop.protocol=h5 也强制 app。
        ApiResponse r = mtop.callApp(TaobaoConstants.API_IMAGE_SEARCH,
                TaobaoConstants.API_IMAGE_SEARCH_VERSION, biz, backend,
                req.isHuman(), req.getToken(), injectCookie);
        if (!r.isSuccess() && isSessionExpired(r)) {
            // 缓存授权过期：清空磁盘/内存缓存 -> 自动重新登录 -> 用新授权重试一次图搜。
            if (loginSession != null) loginSession.invalidateAuth("图搜网关报告登录授权过期: " + r.getRet());
            LoginService.LoginResult relogin = reloginForImageSearch();
            if (relogin != null && relogin.loggedIn) {
                ApiResponse retry = mtop.callApp(TaobaoConstants.API_IMAGE_SEARCH,
                        TaobaoConstants.API_IMAGE_SEARCH_VERSION, biz, backend,
                        req.isHuman(), req.getToken(), injectCookie);
                return normalize(retry, req);
            }
            if (relogin != null && relogin.smsSent) {
                return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, backend,
                                "AUTH_EXPIRED_SMS_REQUIRED::缓存授权已过期，已重发短信验证码")
                        .withDiagnostics("AUTH_EXPIRED", "none", 1,
                                "缓存登录授权已过期。已向缓存手机号重新发送短信验证码（smsSid="
                                        + relogin.smsSid + "），请调用 /api/login/confirm 提交 code 后重试图搜。",
                                null, null);
            }
        }
        return normalize(r, req);
    }

    /** 图搜前确认持久化缓存授权有效；已过期则重登，需要验证码时返回可操作诊断。 */
    private ApiResponse ensureCachedAuth(String backend) {
        if (loginSession == null || loginSession.hasCompleteLogin()) return null;
        LoginService.LoginResult relogin = reloginForImageSearch();
        if (relogin != null && relogin.loggedIn) return null;
        if (relogin != null && relogin.smsSent) {
            return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, backend,
                            "AUTH_EXPIRED_SMS_REQUIRED::缓存登录授权已过期，需重新验证")
                    .withDiagnostics("AUTH_EXPIRED", "none", 0,
                            "缓存登录授权已过期。已向缓存手机号重新发送短信验证码（smsSid="
                                    + relogin.smsSid + "），请调用 /api/login/confirm 提交 code 后重试图搜。",
                            null, null);
        }
        String ret = relogin == null ? "LOGIN_REQUIRED" : String.valueOf(relogin.ret);
        return ApiResponse.fail(TaobaoConstants.API_IMAGE_SEARCH, backend,
                        "图搜需要完整登录态（cookie2 + unb）：缓存授权不可用或已过期")
                .withDiagnostics("LOGIN_REQUIRED", "none", 0,
                        "自动重新登录失败：" + ret + "。请完成官方登录授权或注入完整 Cookie 后重试。",
                        null, null);
    }

    private LoginService.LoginResult reloginForImageSearch() {
        if (loginService == null) return null;
        return loginService.reloginIfExpired("图搜登录态校验失败", null);
    }

    private static boolean isSessionExpired(ApiResponse r) {
        if (r == null || r.isSuccess()) return false;
        String g = r.getGatewayRet() == null ? "" : r.getGatewayRet().toUpperCase(Locale.ROOT);
        if ("SESSION_EXPIRED".equals(g) || "LOGIN_REQUIRED".equals(g)) return true;
        String ret = String.valueOf(r.getRet() == null ? "" : r.getRet()).toUpperCase(Locale.ROOT);
        return ret.contains("SESSION_EXPIRED") || ret.contains("SESSION_INVALID")
                || ret.contains("LOGIN_EXPIRED") || ret.contains("LOGIN_SESSION_EXPIRED")
                || ret.contains("TOKEN_EXPIRED");
    }

    /**
     * 复刻 tb/pft.c → ImageSearchMtopUtil.h()/g()/j() 的完整业务参数。
     * data 必须是 {"params":"<内层JSON>","appId":"21834"}；内层图片区域由真实像素宽高生成。
     */
    private Map<String, Object> buildParams(ImageSearchRequest req) {
        Map<String, Object> p = new LinkedHashMap<String, Object>();
        String region;
        String fullRegion;

        if (req.getImageBase64() != null && !req.getImageBase64().isEmpty()) {
            Prepared prepared = prepare(stripDataPrefix(req.getImageBase64()), req.getQuality());
            p.put("strimg", prepared.base64);
            region = resolveRegion(req.getRegion(), prepared.width, prepared.height);
            fullRegion = "0," + prepared.width + ",0," + prepared.height;
        } else if (req.getImagePath() != null && !req.getImagePath().isEmpty()) {
            String raw = encodeFile(req.getImagePath());
            if (raw == null) throw new IllegalArgumentException("本地图片读取失败：检查 image.allowed-dir、路径和大小");
            Prepared prepared = prepare(raw, req.getQuality());
            p.put("strimg", prepared.base64);
            region = resolveRegion(req.getRegion(), prepared.width, prepared.height);
            fullRegion = "0," + prepared.width + ",0," + prepared.height;
        } else if (req.getImageUrl() != null && !req.getImageUrl().isEmpty()) {
            String url = req.getImageUrl().trim();
            if (!url.startsWith("http://") && !url.startsWith("https://"))
                throw new IllegalArgumentException("imageUrl 必须是 http(s) 地址");
            p.put("searchimg", url);
            region = req.getRegion() == null || req.getRegion().trim().isEmpty()
                    ? "0,0,0,0" : validRegion(req.getRegion());
            fullRegion = "0,0,0,0";
        } else {
            return null;
        }

        int page = Math.max(1, req.getPage());
        int n = req.getPageSize() <= 0 ? 60 : Math.min(60, req.getPageSize());
        String pssource = notEmpty(req.getPssource()) ? req.getPssource().trim() : defaultPssource;
        String photofrom = notEmpty(req.getPhotofrom()) ? req.getPhotofrom().trim() : defaultPhotofrom;
        String psfrom = req.getPsfrom() == null ? "" : req.getPsfrom().trim();
        String appId = notEmpty(req.getAppId()) ? req.getAppId().trim() : TaobaoConstants.PLT_APP_ID;

        p.put("utd_id", human == null ? "" : human.sessionUtdid());
        p.put("region", region);
        p.put("full_region_size", fullRegion);
        p.put("pssource", pssource);
        p.put("photofrom", photofrom);
        p.put("psfrom", psfrom);
        p.put("m", TaobaoConstants.PLT_M);
        p.put("n", String.valueOf(n));
        p.put("maxn", "60");
        p.put("busiKey", TaobaoConstants.PLT_BUSI_KEY);
        p.put("hdpoplayer", "true");
        p.put("vm", "nw");
        p.put("biz_type", TaobaoConstants.PLT_BIZ_TYPE);
        p.put("setSpApp", "picture");
        p.put("closepict", "false");
        p.put("page", String.valueOf(page));
        p.put("from", "");
        p.put("sversion", appVersion);
        p.put("musPageVersion", "");
        p.put("deviceLevel", "");
        p.put("subSearchType", TaobaoConstants.PLT_SUB_SEARCH_TYPE);
        p.put("newPhotoSearch", "true");
        p.put("base91", "nw");
        p.put("_sid_", TaobaoConstants.PLT_SID);
        p.put("scene", TaobaoConstants.PLT_SCENE);
        p.put("extraParams", extraParams(pssource, photofrom, psfrom, region,
                req.getSellerId(), req.getShopId()));

        Map<String, Object> wrapped = new LinkedHashMap<String, Object>();
        wrapped.put("params", JSON.toJSONString(p));
        wrapped.put("appId", appId);
        return wrapped;
    }

    /** ImageSearchMtopUtil.g() 的 extraParams 顺序。 */
    private static String extraParams(String pssource, String photofrom, String psfrom,
                                      String region, String sellerId, String shopId) {
        StringBuilder sb = new StringBuilder(
                "use_multi_cat:1;use_pid_summary:1;cat_deleted:1;use_pid_tag:1;extend_count:3;agg:;auction_agg:tag,svid;");
        appendKv(sb, "photofrom", photofrom);
        appendKv(sb, "psfrom", psfrom);
        appendKv(sb, "pssource", pssource);
        appendKv(sb, "region", region);
        appendKv(sb, "backflow_id", "");
        appendKv(sb, "sellid", sellerId);
        appendKv(sb, "shopid", shopId);
        return sb.toString();
    }

    private static void appendKv(StringBuilder sb, String key, String value) {
        sb.append(key).append(':').append(value == null ? "" : value).append(';');
    }

    /** App 区域格式为 "l,r,t,b"，并按原图绝对像素计。 */
    private static String resolveRegion(String requested, int width, int height) {
        if (requested == null || requested.trim().isEmpty()) return "0," + width + ",0," + height;
        return validRegion(requested);
    }

    private static String validRegion(String raw) {
        String[] p = raw.trim().split(",");
        if (p.length != 4) throw new IllegalArgumentException("region 必须是 l,r,t,b");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            int v;
            try { v = Integer.parseInt(p[i].trim()); }
            catch (NumberFormatException e) { throw new IllegalArgumentException("region 必须是 4 个整数"); }
            if (v < 0) throw new IllegalArgumentException("region 不能为负数");
            if (i > 0) sb.append(',');
            sb.append(v);
        }
        return sb.toString();
    }

    private static final class Prepared {
        final String base64;
        final int width;
        final int height;
        Prepared(String base64, int width, int height) {
            this.base64 = base64;
            this.width = width;
            this.height = height;
        }
    }

    /** App 端是 Bitmap→JPEG(70)。服务端解码、限边、转 RGB 后重新 JPEG 编码，避免 PNG 直传。 */
    private Prepared prepare(String base64, int quality) {
        byte[] raw;
        try { raw = Base64.getDecoder().decode(base64); }
        catch (Exception e) { throw new IllegalArgumentException("图片 Base64 无效"); }
        if (raw.length > 10 * 1024 * 1024) throw new IllegalArgumentException("图片超过 10MB");
        BufferedImage src;
        try { src = ImageIO.read(new ByteArrayInputStream(raw)); }
        catch (IOException e) { throw new IllegalArgumentException("图片解码失败"); }
        if (src == null) throw new IllegalArgumentException("不支持的图片格式");

        int w = src.getWidth();
        int h = src.getHeight();
        if (w <= 0 || h <= 0) throw new IllegalArgumentException("图片尺寸无效");
        if (w > maxDimension || h > maxDimension) {
            double scale = Math.min((double) maxDimension / w, (double) maxDimension / h);
            w = Math.max(1, (int) Math.round(w * scale));
            h = Math.max(1, (int) Math.round(h * scale));
        }
        BufferedImage rgb = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = rgb.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g.setColor(java.awt.Color.WHITE);
            g.fillRect(0, 0, w, h);
            g.drawImage(src, 0, 0, w, h, null);
        } finally { g.dispose(); }

        int q = quality <= 0 ? 70 : Math.min(100, quality);
        byte[] jpeg;
        try { jpeg = jpeg(rgb, q); }
        catch (IOException e) { throw new IllegalArgumentException("JPEG 编码失败"); }
        return new Prepared(Base64.getEncoder().encodeToString(jpeg), w, h);
    }

    private static byte[] jpeg(BufferedImage image, int quality) throws IOException {
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        if (!writers.hasNext()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(image, "jpeg", out);
            return out.toByteArray();
        }
        ImageWriter writer = writers.next();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ImageOutputStream ios = ImageIO.createImageOutputStream(out)) {
            writer.setOutput(ios);
            ImageWriteParam param = writer.getDefaultWriteParam();
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            param.setCompressionQuality(quality / 100f);
            writer.write(null, new IIOImage(image, null, null), param);
        } finally { writer.dispose(); }
        return out.toByteArray();
    }

    private ApiResponse normalize(ApiResponse raw, ImageSearchRequest req) {
        if (!raw.isSuccess()) return raw;
        List<Map<String, Object>> normalized = new ArrayList<Map<String, Object>>();
        Set<String> seen = new LinkedHashSet<String>();
        long now = System.currentTimeMillis();
        if (raw.getItems() != null) {
            for (Map<String, Object> item : raw.getItems()) {
                Map<String, Object> n = normalizeItem(item, now);
                if (n == null) continue;
                String key = String.valueOf(n.get("itemId"));
                if ("".equals(key) || !seen.add(key)) continue;
                normalized.add(n);
            }
        }
        // 原生拍立淘一次最多回 60 条且 template 已自带全部结果；这里按 page/pageSize 切片，
        // 保证前端翻页拿到不同条目。
        int page = Math.max(1, req.getPage());
        int size = req.getPageSize() <= 0 ? 60 : Math.min(60, req.getPageSize());
        int from = (page - 1) * size;
        if (from >= normalized.size()) {
            return ApiResponse.empty(TaobaoConstants.API_IMAGE_SEARCH, raw.getRet(),
                    raw.getSignBackend(), raw.getRequestUrl(), raw.getRawData());
        }
        int to = Math.min(normalized.size(), from + size);
        normalized = new ArrayList<Map<String, Object>>(normalized.subList(from, to));
        if (normalized.isEmpty()) {
            return ApiResponse.empty(TaobaoConstants.API_IMAGE_SEARCH, raw.getRet(),
                    raw.getSignBackend(), raw.getRequestUrl(), raw.getRawData());
        }
        ApiResponse out = ApiResponse.ok(TaobaoConstants.API_IMAGE_SEARCH, raw.getRet(),
                raw.getSignBackend(), raw.getRequestUrl(), raw.getRawData(), normalized);
        out.withDiagnostics(raw.getGatewayRet(), raw.getTokenState(), raw.getAttempts(),
                "淘宝 App 原生拍立淘；结果受登录态、地区、类目和排序影响，价格不是结算价",
                raw.getHandshakeTrail(), raw.getSignMeta());
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> normalizeItem(Map<String, Object> top, long now) {
        if (top == null) return null;
        Map<String, Object> merged = new LinkedHashMap<String, Object>();
        flatten(top, merged, 0);
        String id = firstStr(merged, "itemId", "item_id", "auctionId", "auction_id", "nid", "id");
        String title = firstStr(merged, "title", "rawTitle", "itemTitle");
        String price = firstStr(merged, "price", "priceText", "viewPrice", "priceWap", "priceShow");
        String pic = firstStr(merged, "picUrl", "pic_url", "pic", "imageUrl", "imgUrl", "itemPic", "src");
        String url = firstStr(merged, "targetUrl", "target_url", "detailUrl", "auctionURL", "url");
        if (title == null || title.trim().isEmpty()) return null;
        if (url != null && url.startsWith("//")) url = "https:" + url;
        if (pic != null && pic.startsWith("//")) pic = "https:" + pic;
        if ((url == null || url.isEmpty()) && id != null && id.matches("\\d+"))
            url = "https://item.taobao.com/item.htm?id=" + id;
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("itemId", id == null ? "" : id);
        out.put("title", title);
        out.put("price", price == null ? "" : price);
        out.put("picUrl", pic == null ? "" : pic);
        out.put("auctionURL", url == null ? "" : url);
        out.put("sellerId", firstStr(merged, "sellerId", "sellerid", "seller_id", "sellid"));
        out.put("shopId", firstStr(merged, "shopId", "shopid", "shop_id"));
        out.put("source", "taobao-native");
        out.put("retrievedAt", now);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void flatten(Map<String, Object> src, Map<String, Object> out, int depth) {
        if (src == null || depth > 5) return;
        for (Map.Entry<String, Object> e : src.entrySet()) {
            Object v = e.getValue();
            if (v instanceof Map) {
                // 先展开，深层字段可覆盖外层占位；商品身份以深层为准。
                flatten((Map<String, Object>) v, out, depth + 1);
                if ("priceShow".equals(e.getKey())) continue;
            } else if (v != null) {
                out.putIfAbsent(e.getKey(), v);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static String firstStr(Map<String, Object> m, String... keys) {
        for (String k : keys) {
            Object v = m.get(k);
            if (v instanceof Map) {
                String nested = firstStr((Map<String, Object>) v, "price", "text", "value");
                if (nested != null) return nested;
            } else if (v != null && !String.valueOf(v).isEmpty()) {
                return String.valueOf(v);
            }
        }
        return null;
    }

    private static boolean notEmpty(String s) { return s != null && !s.trim().isEmpty(); }

    private String stripDataPrefix(String s) {
        int i = s.indexOf(',');
        if (s.startsWith("data:") && i > 0) return s.substring(i + 1);
        return s;
    }

    private String encodeFile(String path) {
        try {
            Path base = Paths.get(allowedDir).toRealPath();
            Path target = Paths.get(path).toRealPath();
            // 安全：真实路径必须位于白名单目录内，拒绝 ../ 与绝对路径越界（如 /etc/shadow）。
            if (!target.startsWith(base)) {
                log.warn("拒绝越界图片路径 path={} base={}", path, base);
                return null;
            }
            if (!Files.isRegularFile(target)) {
                log.warn("非普通文件，拒绝 path={}", path);
                return null;
            }
            long size = Files.size(target);
            if (size > 10L * 1024 * 1024) {
                log.warn("图片超过 10MB，拒绝 path={} size={}", path, size);
                return null;
            }
            byte[] bytes = Files.readAllBytes(target);
            return java.util.Base64.getEncoder().encodeToString(bytes);
        } catch (IOException e) {
            log.warn("读取图片失败 path={}: {}", path, e.toString());
            return null;
        }
    }
}

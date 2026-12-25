package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.taobao.search.model.ApiResponse;
import com.taobao.search.model.ImageSearchRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** 原生拍立淘请求形状、图片重编码和嵌套结果适配。 */
class ImageSearchServiceTest {

    private ImageSearchService service;
    private FakeMtop mtop;

    @BeforeEach
    void setUp() throws Exception {
        service = new ImageSearchService();
        mtop = new FakeMtop();
        set(service, "mtop", mtop);
        set(service, "imageSignBackend", "unidbg");
        set(service, "maxDimension", 1600);
        set(service, "defaultPssource", "sy");
        set(service, "defaultPhotofrom", "album");
        set(service, "appVersion", "10.69.10");
    }

    @Test
    void httpSearchDoesNotConsultDeviceEvenWithLegacyCookieSetting() throws Exception {
        NativeSearchClient bridge = mock(NativeSearchClient.class);
        set(service, "nativeSearch", bridge);
        set(service, "imageTransport", "http");
        set(service, "appCookieEnabled", true);
        mtop.response = ApiResponse.fail("fixture", "fixture", "offline");
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(8, 8));
        assertSame(mtop.response, service.search(req));
        verifyNoInteractions(bridge);
    }

    @Test
    void localCatalogSearchIgnoresAccountAndDeviceAndReportsItsScope() throws Exception {
        NativeSearchClient bridge = mock(NativeSearchClient.class);
        LoginSession session = mock(LoginSession.class);
        VisualImageClient catalog = mock(VisualImageClient.class);
        set(service, "nativeSearch", bridge);
        set(service, "loginSession", session);
        set(service, "visualImage", catalog);
        set(service, "provider", "local-visual");
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(10, 10));
        ApiResponse result = ApiResponse.ok("catalog-image-search", "SUCCESS", "local-chinese-clip", null,
                new LinkedHashMap<>(), items(item("42", "快照", "5", "")));
        when(catalog.search(req.getImageBase64())).thenReturn(result);
        assertEquals(false, service.status().get("loginRequired"));
        assertEquals(result.getSignBackend(), service.status().get("signBackend"));
        assertSame(result, service.search(req));
        assertNull(mtop.api);
        verifyNoInteractions(bridge, session);
    }

    @Test
    void nativeRequestWrapsParamsAndNormalizesNestedItems() throws Exception {
        mtop.response = ApiResponse.ok("api", "SUCCESS::ok", "unidbg", "url",
                new LinkedHashMap<String, Object>(), items(
                        item("1001", "苹果手机壳", "19.90", "//img.alicdn.com/a.jpg"),
                        item("1001", "重复商品", "19.90", "//img.alicdn.com/a.jpg")));

        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(32, 16));
        req.setHuman(false);
        req.setPage(1);
        req.setPageSize(120);
        ApiResponse r = service.search(req);

        assertTrue(r.isSuccess(), r.getError());
        assertEquals("https://acs.m.taobao.com/gw/", null == mtop.url ? null : mtop.url);
        assertEquals("mtop.relationrecommend.PailitaoRecommend.recommend", mtop.api);
        assertEquals("unidbg", mtop.backend);
        assertEquals(1, r.getItems().size());
        assertEquals("1001", r.getItems().get(0).get("itemId"));
        assertEquals("https://item.taobao.com/item.htm?id=1001", r.getItems().get(0).get("auctionURL"));
        assertEquals("https://img.alicdn.com/a.jpg", r.getItems().get(0).get("picUrl"));
        assertEquals("taobao-native", r.getItems().get(0).get("source"));

        JSONObject outer = JSON.parseObject(JSON.toJSONString(mtop.biz));
        assertEquals("21834", outer.getString("appId"));
        JSONObject p = JSON.parseObject(outer.getString("params"));
        assertFalse(p.containsKey("appId"));
        assertEquals("1", p.getString("page"));
        assertEquals("60", p.getString("n"));
        assertEquals("0,32,0,16", p.getString("region"));
        assertEquals("0,32,0,16", p.getString("full_region_size"));
        assertEquals("face,floatBar1,icons,poplayer,tjbIcon,atmosphere,resultPoplayer",
                p.getString("busiKey"));
        assertTrue(p.getString("extraParams").contains("pssource:sy;"));
        assertTrue(p.getString("extraParams").contains("region:0,32,0,16;"));

        byte[] jpeg = Base64.getDecoder().decode(p.getString("strimg"));
        BufferedImage decoded = ImageIO.read(new java.io.ByteArrayInputStream(jpeg));
        assertNotNull(decoded);
        assertEquals(32, decoded.getWidth());
        assertEquals(16, decoded.getHeight());
    }

    @Test
    void paginationSlicesNormalizedItems() throws Exception {
        mtop.response = ApiResponse.ok("api", "SUCCESS::ok", "unidbg", "url",
                new LinkedHashMap<String, Object>(), items(
                        item("1001", "第一页", "1", "//img/1.jpg"),
                        item("1002", "第二页", "2", "//img/2.jpg"),
                        item("1003", "第三页", "3", "//img/3.jpg")));
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(8, 8));
        req.setPage(2);
        req.setPageSize(1);
        ApiResponse r = service.search(req);
        assertTrue(r.isSuccess(), r.getError());
        assertEquals(1, r.getItems().size());
        assertEquals("1002", r.getItems().get(0).get("itemId"));
    }

    @Test
    void urlInputUsesSearchimgAndZeroRegion() {
        mtop.response = ApiResponse.ok("api", "SUCCESS::ok", "unidbg", "url",
                new LinkedHashMap<String, Object>(), items(item("2", "鞋", "99", "//img/b.jpg")));
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageUrl("https://img.alicdn.com/source.jpg");
        req.setHuman(false);
        assertTrue(service.search(req).isSuccess());
        JSONObject p = JSON.parseObject(JSON.parseObject(JSON.toJSONString(mtop.biz)).getString("params"));
        assertEquals("https://img.alicdn.com/source.jpg", p.getString("searchimg"));
        assertEquals("0,0,0,0", p.getString("region"));
        assertFalse(p.containsKey("strimg"));
    }

    @Test
    void successfulButEmptyBodyIsNotReportedAsData() throws Exception {
        mtop.response = ApiResponse.ok("api", "SUCCESS::ok", "unidbg", "url",
                new LinkedHashMap<String, Object>(), new ArrayList<Map<String, Object>>());
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(8, 8));
        ApiResponse r = service.search(req);
        assertFalse(r.isSuccess());
        assertEquals("EMPTY", r.getGatewayRet());
    }

    @Test
    void appSearchRejectsH5Signer() throws Exception {
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageBase64(png(8, 8));
        req.setSignBackend("h5");
        ApiResponse r = service.search(req);
        assertFalse(r.isSuccess());
        assertTrue(r.getError().contains("rpc 或 unidbg"));
        assertNull(mtop.api);
    }

    @Test
    void invalidRegionAndUrlFailBeforeGateway() {
        ImageSearchRequest req = new ImageSearchRequest();
        req.setImageUrl("ftp://x/y.jpg");
        assertTrue(service.search(req).getError().contains("http(s)"));

        req.setImageUrl("https://x/y.jpg");
        req.setRegion("1,2,3");
        assertTrue(service.search(req).getError().contains("l,r,t,b"));
    }

    private static String png(int w, int h) throws Exception {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(img, "png", out);
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    private static List<Map<String, Object>> items(Map<String, Object>... values) {
        List<Map<String, Object>> list = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> v : values) list.add(v);
        return list;
    }

    private static Map<String, Object> item(String id, String title, String price, String pic) {
        Map<String, Object> card = new LinkedHashMap<String, Object>();
        card.put("title", title);
        Map<String, Object> priceShow = new LinkedHashMap<String, Object>();
        priceShow.put("price", price);
        card.put("priceShow", priceShow);
        card.put("picUrl", pic);
        card.put("targetUrl", "https://item.taobao.com/item.htm?id=" + id);
        Map<String, Object> object = new LinkedHashMap<String, Object>();
        object.put("itemId", id);
        object.put("showCardInfo", card);
        Map<String, Object> top = new LinkedHashMap<String, Object>();
        top.put("objectData", object);
        return top;
    }

    private static final class FakeMtop extends MtopHttpClient {
        ApiResponse response;
        String api;
        String backend;
        Map<String, Object> biz;
        String url = "https://acs.m.taobao.com/gw/";

        @Override
        public ApiResponse callApp(String api, String version, Map<String, Object> bizParams,
                                   String backend, boolean simulate, String injectToken, String injectCookie) {
            this.api = api;
            this.backend = backend;
            this.biz = bizParams;
            return response;
        }
    }

    private static void set(Object target, String field, Object value) throws Exception {
        java.lang.reflect.Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }
}

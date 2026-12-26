package com.taobao.search.model;

/**
 * 图片搜索（拍立淘）请求。
 * 支持三种图片输入：base64 / 公网 URL / 本地文件路径（服务端读取后转 base64）。
 */
public class ImageSearchRequest {
    private String imageBase64;   // 纯 base64（不含 data: 前缀）
    private String imageUrl;      // 已上传图片的 URL（走 searchimg 参数 + region 路径）
    private String imagePath;     // 服务端本地路径
    private String region;        // 框选区域 "l,r,t,b"，默认全图
    private String signBackend;   // unidbg / rpc
    private boolean human = true;
    private int quality = 70;     // JPEG 压缩质量，对应 BitmapUtil.encodeBitmap(bmp, JPEG, 70)

    // ===== BYO 合法凭据（可选）=====
    private String token;
    private String cookie;
    /** 官方验证完成后当次透传的短时效 x5secdata 挑战 Cookie，不写入持久化缓存。 */
    private String challengeCookie;

    // ===== 原生拍立淘分页与场景 =====
    private int page = 1;
    private int pageSize = 60;
    private String pssource = "sy";
    private String photofrom = "album";
    private String psfrom = "";
    private String appId = "21834";
    private String sellerId = "";
    private String shopId = "";

    public String getImageBase64() { return imageBase64; }
    public void setImageBase64(String imageBase64) { this.imageBase64 = imageBase64; }
    public String getImageUrl() { return imageUrl; }
    public void setImageUrl(String imageUrl) { this.imageUrl = imageUrl; }
    public String getImagePath() { return imagePath; }
    public void setImagePath(String imagePath) { this.imagePath = imagePath; }
    public String getRegion() { return region; }
    public void setRegion(String region) { this.region = region; }
    public String getSignBackend() { return signBackend; }
    public void setSignBackend(String signBackend) { this.signBackend = signBackend; }
    public boolean isHuman() { return human; }
    public void setHuman(boolean human) { this.human = human; }
    public int getQuality() { return quality; }
    public void setQuality(int quality) { this.quality = quality; }
    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public String getCookie() { return cookie; }
    public void setCookie(String cookie) { this.cookie = cookie; }
    public String getChallengeCookie() { return challengeCookie; }
    public void setChallengeCookie(String challengeCookie) { this.challengeCookie = challengeCookie; }
    public int getPage() { return page; }
    public void setPage(int page) { this.page = page; }
    public int getPageSize() { return pageSize; }
    public void setPageSize(int pageSize) { this.pageSize = pageSize; }
    public String getPssource() { return pssource; }
    public void setPssource(String pssource) { this.pssource = pssource; }
    public String getPhotofrom() { return photofrom; }
    public void setPhotofrom(String photofrom) { this.photofrom = photofrom; }
    public String getPsfrom() { return psfrom; }
    public void setPsfrom(String psfrom) { this.psfrom = psfrom; }
    public String getAppId() { return appId; }
    public void setAppId(String appId) { this.appId = appId; }
    public String getSellerId() { return sellerId; }
    public void setSellerId(String sellerId) { this.sellerId = sellerId; }
    public String getShopId() { return shopId; }
    public void setShopId(String shopId) { this.shopId = shopId; }
}

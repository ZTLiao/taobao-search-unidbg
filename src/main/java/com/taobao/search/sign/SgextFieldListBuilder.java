package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.parser.Feature;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 续八十九：_N_ 字段列表补环境生成器。
 *
 * 真机 SG_BufferAppend so+0x14dc40 抓到 70102 窗口内 _N_ 表字段列表为 550B/23 字段，
 * 而 unidbg 同位置仅 183B/8 静态字段。本类按真机设备画像组装完整字段列表，
 * 供 SecurityGuardEngine 在 SG_BufferAppend 入口替换静态模板，使下游 XOR/base64
 * 与 c434 链路承载真机量级 TLV。
 *
 * 注意：其中 {ts} 时间戳由当前上下文注入；_28_/_29_/_31_/_32_/_34_ 加密 nonce
 * 目前为同源设备画像回放，SG native 的从零生成算法仍待还原。
 */
public final class SgextFieldListBuilder {

    private static final String DEFAULT_CONFIG = "config/sgext-device-fields.json";

    private final JSONObject fields;
    private final List<String> ids;

    public SgextFieldListBuilder() throws IOException {
        String path = System.getProperty("sg.sgext.fields.config", DEFAULT_CONFIG);
        String text = new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);
        JSONObject root = JSON.parseObject(text, Feature.OrderedField);
        this.fields = root.getJSONObject("fields");
        if (this.fields == null || this.fields.isEmpty()) {
            throw new IOException("empty sgext fields config: " + path);
        }
        // 真机字段列表并非按 ID 数值序排列（如 _33_ 在 _28_ 前，_31_ 在 _29_ 前），
        // fastjson JSONObject 底层为 LinkedHashMap，保持配置中的原始采集顺序。
        this.ids = new ArrayList<String>(this.fields.keySet());
    }

    public byte[] build() {
        String ts = currentEpochSeconds();
        StringBuilder sb = new StringBuilder(640);
        for (int i = 0; i < ids.size(); i++) {
            String id = ids.get(i);
            String v = fields.getString(id);
            if (v == null) v = "";
            if (v.contains("{ts}")) v = v.replace("{ts}", ts);
            if (i > 0) sb.append('_');
            sb.append(id).append('_').append(v);
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String currentEpochSeconds() {
        String ms = System.getProperty("sg.fixed.time.ms", "");
        if (ms != null && !ms.trim().isEmpty()) {
            try { return String.valueOf(Long.parseLong(ms.trim()) / 1000L); }
            catch (NumberFormatException ignored) { }
        }
        return String.valueOf(System.currentTimeMillis() / 1000L);
    }

    public static void main(String[] args) throws Exception {
        byte[] b = new SgextFieldListBuilder().build();
        System.out.println("len=" + b.length + " fields=" + new SgextFieldListBuilder().ids.size());
        System.out.println(new String(b, StandardCharsets.ISO_8859_1));
    }
}

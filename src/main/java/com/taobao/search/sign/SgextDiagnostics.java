package com.taobao.search.sign;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Read-only structural diagnostics; never constructs or modifies signing factors. */
public final class SgextDiagnostics {
    private SgextDiagnostics() {}

    public static Map<String, Object> inspect(String encoded) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sourceVerified", false);
        if (encoded == null || encoded.trim().isEmpty()) {
            result.put("status", "MISSING_X_SGEXT");
            return result;
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(encoded.trim());
        } catch (IllegalArgumentException e) {
            result.put("status", "INVALID_BASE64");
            return result;
        }
        result.put("byteLength", raw.length);
        if (raw.length < 32 || raw[0] != 0x24) {
            result.put("status", "INVALID_BLOB");
            return result;
        }
        result.put("headerCount", raw[1] & 0xff);
        // Each possible marker determines exactly one alternating XOR key.
        // Count candidates in O(n), rather than decoding 65536 complete bodies.
        int[] scores = new int[65536];
        int best = -1, bestScore = 0, ties = 0;
        for (int at = 31; at + 4 < raw.length; at++) {
            int a = (raw[at] ^ 0x1e) & 0xff;
            int b = (raw[at + 1] ^ 0x6e) & 0xff;
            if (((raw[at + 4] ^ a) & 0xff) != 0x7c) continue;
            int key = ((at - 31) & 1) == 0 ? (a << 8) | b : (b << 8) | a;
            scores[key]++;
        }
        for (int key = 0; key < scores.length; key++) {
            if (scores[key] > bestScore) {
                best = key;
                bestScore = scores[key];
                ties = 1;
            } else if (scores[key] > 0 && scores[key] == bestScore) {
                ties++;
            }
        }
        result.put("recognizedRecords", bestScore);
        if (bestScore < 2 || ties != 1) {
            result.put("status", "INCONCLUSIVE_DECODE");
            return result;
        }
        byte[] body = new byte[raw.length - 31];
        for (int i = 0; i < body.length; i++) {
            body[i] = (byte) (raw[i + 31] ^ ((i & 1) == 0 ? best >> 8 : best & 0xff));
        }
        List<Integer> markers = new ArrayList<>();
        for (int i = 0; i + 4 < body.length; i++) {
            if (body[i] == 0x1e && body[i + 1] == 0x6e && body[i + 4] == 0x7c) {
                markers.add(i);
            }
        }
        boolean id00 = false, id07 = false;
        boolean shape00 = false, shape07 = false;
        List<Map<String, Object>> records = new ArrayList<>();
        int dataEnd = body.length >= 2 && body[body.length - 2] == 0x1e
                && body[body.length - 1] == 0x6e ? body.length - 2 : body.length;
        for (int i = 0; i < markers.size(); i++) {
            int at = markers.get(i), start = at + 5;
            int end = i + 1 < markers.size() ? markers.get(i + 1) : dataEnd;
            int type = body[at + 2] & 0xff, id = body[at + 3] & 0xff;
            int length = end - start;
            Map<String, Object> record = new LinkedHashMap<>();
            record.put("type", String.format("%02x", type));
            record.put("id", String.format("%02x", id));
            record.put("length", length);
            records.add(record);
            if (type == 0x10 && id == 0) {
                id00 = true;
                shape00 = length == 11 && body[start] == 0x70 && body[start + 4] == 0x70;
            }
            if (type == 0x12 && id == 7) {
                id07 = true;
                boolean sixE = false, sevenC = false;
                for (int j = start; j < end; j++) {
                    sixE |= body[j] == 0x6e;
                    sevenC |= body[j] == 0x7c;
                }
                shape07 = length >= 135 && sixE && sevenC && (raw[1] & 0xff) == 0x14;
            }
        }
        result.put("records", records);
        result.put("id00Present", id00);
        result.put("id07Present", id07);
        result.put("id00ShapeMatches", shape00);
        result.put("id07ShapeMatches", shape07);
        List<String> missing = new ArrayList<>();
        if (!id00) missing.add("10/00 (observed 11B)");
        if (!id07) missing.add("12/07 (conditional, observed >=135B)");
        result.put("missingObservedRecords", missing);
        // id=07 is conditional: its absence alone is not an invalid signature.
        result.put("status", !id00 ? "MISSING_OBSERVED_ID00"
                : !shape00 || (id07 && !shape07) ? "UNEXPECTED_FIELD_SHAPE"
                : id07 ? "OBSERVED_SHAPES_PRESENT" : "ID07_NOT_OBSERVED_CONDITIONAL");
        result.put("hint", "结构识别不证明来源或验签通过；缺失输入应在 native 初始化/采集缓存链路核实，禁止拼接或替换输出。");
        return result;
    }
}

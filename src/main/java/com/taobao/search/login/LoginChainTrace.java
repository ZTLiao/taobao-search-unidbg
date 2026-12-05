package com.taobao.search.login;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 登录链路追踪：把同一请求经过的每一层串成一个可读事件序列。
 *
 * 只记录长度、哈希、分类和状态，不保存手机号、验证码、Cookie、签名原文或 token 原文，
 * 因此可以直接通过 /api/login/trace 暴露给本地/受控环境排查。
 */
public final class LoginChainTrace {
    private static final int MAX_RECENT = 20;

    private static final ThreadLocal<Map<String, Object>> CURRENT =
            new ThreadLocal<Map<String, Object>>();
    private static final Deque<Map<String, Object>> RECENT = new ArrayDeque<Map<String, Object>>();

    private LoginChainTrace() { }

    /** 开始一条追踪；同一线程内后续 step 自动归属到它。 */
    public static synchronized String begin(String api) {
        Map<String, Object> trace = new LinkedHashMap<String, Object>();
        String id = UUID.randomUUID().toString().substring(0, 8);
        trace.put("traceId", id);
        trace.put("api", api == null ? "" : api);
        trace.put("startMs", System.currentTimeMillis());
        trace.put("events", new ArrayList<Map<String, Object>>());
        CURRENT.set(trace);
        return id;
    }

    /** 若上层已经为本次业务调用开过追踪则复用，否则新建；避免 WUA 阶段丢失。 */
    public static synchronized String beginIfAbsent(String api) {
        Map<String, Object> trace = CURRENT.get();
        if (trace != null) return String.valueOf(trace.get("traceId"));
        return begin(api);
    }

    /** 记录一层；字段由调用方保证已脱敏。 */
    public static void step(String layer, Map<String, Object> fields) {
        Map<String, Object> trace = CURRENT.get();
        if (trace == null) return;
        Map<String, Object> event = new LinkedHashMap<String, Object>();
        event.put("layer", layer == null ? "unknown" : layer);
        event.put("atMs", System.currentTimeMillis() - ((Long) trace.get("startMs")).longValue());
        if (fields != null) event.putAll(fields);
        List<Map<String, Object>> events = eventsOf(trace);
        synchronized (events) { events.add(event); }
    }

    /** 结束当前追踪并放入最近记录。 */
    public static synchronized void end(String ret, int http) {
        Map<String, Object> trace = CURRENT.get();
        if (trace == null) return;
        step("result", fieldsOf("ret", ret == null ? "" : ret, "http", http));
        trace.put("endMs", System.currentTimeMillis());
        CURRENT.remove();
        RECENT.addFirst(trace);
        while (RECENT.size() > MAX_RECENT) RECENT.removeLast();
    }

    /** 返回最近若干条追踪的快照，避免调用方修改内部状态。 */
    public static synchronized List<Map<String, Object>> recent(int limit) {
        int n = limit <= 0 ? 10 : Math.min(limit, MAX_RECENT);
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> trace : RECENT) {
            if (out.size() >= n) break;
            Map<String, Object> copy = new LinkedHashMap<String, Object>(trace);
            copy.put("events", new ArrayList<Map<String, Object>>(eventsOf(trace)));
            out.add(copy);
        }
        return out;
    }

    /** 仅供测试隔离使用。 */
    public static synchronized void clear() {
        CURRENT.remove();
        RECENT.clear();
    }

    /** 构造脱敏字段对的便捷方法；调用方只传长度/摘要/分类，不传原文。 */
    public static Map<String, Object> fieldsOf(Object... keyValues) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            m.put(String.valueOf(keyValues[i]), keyValues[i + 1]);
        }
        return m;
    }

    public static int length(String s) { return s == null ? 0 : s.length(); }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> eventsOf(Map<String, Object> trace) {
        return (List<Map<String, Object>>) trace.get("events");
    }
}

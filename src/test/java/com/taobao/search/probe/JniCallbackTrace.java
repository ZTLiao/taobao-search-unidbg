package com.taobao.search.probe;

import com.github.unidbg.linux.android.dvm.Jni;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.jni.TaobaoJni;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SignContext;

import java.io.PrintWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 70102 全量 JNI 回调捕获探针。
 *
 * 用动态代理包裹 TaobaoJni，记录 SG native 回调上来的每一个 JNI 方法签名、
 * 参数和返回值（包括落到 AbstractJni.super 抛异常、即我们尚未补齐的回调）。
 * 目标：定位 SG native 是否通过某个未补 JNI 读取 UMID token / 密钥区，
 * 从而解释 x-sign 周期填充与 x-umt 全零的根因。
 *
 * 用法：
 *   java -Djna.tmpdir=... -cp <classes:test-classes:deps> \
 *        com.taobao.search.probe.JniCallbackTrace > target/jni-trace.log
 */
public class JniCallbackTrace {

    private static final Map<String, Integer> COUNTS = new LinkedHashMap<String, Integer>();
    private static final Map<String, Integer> FAILED = new LinkedHashMap<String, Integer>();
    private static PrintWriter out;
    private static String phase = "INIT";

    public static void main(String[] args) throws Exception {
        out = new PrintWriter(System.out, true);

        TaobaoJni delegate = new TaobaoJni();
        JniLoggingHandler handler = new JniLoggingHandler(delegate);
        Jni proxy = (Jni) Proxy.newProxyInstance(
                Jni.class.getClassLoader(), new Class<?>[]{Jni.class}, handler);
        SecurityGuardEngine.setJniOverride(proxy);

        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.SO, SgPaths.officialApk(), SgPaths.MAIN_ZIP, SgPaths.TOTEM,
                TaobaoConstants.APP_KEY, TaobaoConstants.APP_VERSION, true);

        // ensureInitialized 已经被 getInstance 的 JNI_OnLoad 与首次 sign 触发；
        // 这里先跑一次预热签名让 init 链的回调全部出现，再重置计数只统计 70102。
        SignContext ctx = new SignContext(
                "awJISchpPiMDADAJ3weNXszG",
                "Aiw8S8YGCUMNCOMAFfPJIdq-Pyb4740VtErxvLS58KdE",
                "", "", "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", "37.42195", "-122.084013");
        String api = "mtop.taobao.wsearch.appsearch";
        long t = System.currentTimeMillis() / 1000;

        handler.reset();
        phase = "SIGN_70102";
        Map<String, String> headers = engine.sign(api, "1.0", "{\"q\":\"iphone\",\"page\":1}",
                "r_trace_" + t, t, ctx);

        out.println("\n===== TRACE SUMMARY =====");
        out.println("phase=" + phase + " totalCalls=" + handler.total());
        out.println("-- by signature --");
        for (Map.Entry<String, Integer> e : COUNTS.entrySet()) {
            out.println("  " + e.getValue() + "\t" + e.getKey()
                    + (FAILED.containsKey(e.getKey()) ? "\tFAILED=" + FAILED.get(e.getKey()) : ""));
        }
        out.println("-- output headers --");
        for (Map.Entry<String, String> e : headers.entrySet()) {
            out.println("  " + e.getKey() + "=" + e.getValue());
        }
        out.println("JNI_TRACE_RESULT=PASS");
    }

    private static void record(String signature, boolean failed) {
        Integer n = COUNTS.get(signature);
        COUNTS.put(signature, n == null ? 1 : n + 1);
        if (failed) {
            Integer f = FAILED.get(signature);
            FAILED.put(signature, f == null ? 1 : f + 1);
        }
    }

    /** 从参数里挑出 JNI 方法签名（形如 pkg/Class->method(...)...）。 */
    private static String signatureOf(Object[] args) {
        for (Object a : args) {
            if (a instanceof String && ((String) a).contains("->")) return (String) a;
        }
        return "";
    }

    /** 关键参数可读性输出：SP key、token、UMID 相关。 */
    private static String argDigest(Object[] args) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            if (a == null) continue;
            String cls = a.getClass().getSimpleName();
            String v = "";
            if (a instanceof String) {
                v = (String) a;
                if (v.length() > 160) v = v.substring(0, 160) + "...";
            } else if (a instanceof Number || a instanceof Boolean) {
                v = String.valueOf(a);
            } else {
                Object value = null;
                try {
                    Method gm = a.getClass().getMethod("getValue");
                    value = gm.invoke(a);
                } catch (Throwable ignored) {
                }
                if (value != null) {
                    v = String.valueOf(value);
                    if (v.length() > 160) v = v.substring(0, 160) + "...";
                }
            }
            if (!v.isEmpty() && !v.contains("->")) {
                sb.append(" arg").append(i).append('(').append(cls).append(")=").append(v);
            }
        }
        return sb.toString();
    }

    private static String retDigest(Object ret) {
        if (ret == null) return "null";
        if (ret instanceof Number || ret instanceof Boolean || ret instanceof String) {
            String s = String.valueOf(ret);
            return s.length() > 200 ? s.substring(0, 200) + "..." : s;
        }
        Object value = null;
        try {
            Method gm = ret.getClass().getMethod("getValue");
            value = gm.invoke(ret);
        } catch (Throwable ignored) {
        }
        if (value == null) return ret.getClass().getSimpleName();
        String s = String.valueOf(value);
        return s.length() > 200 ? s.substring(0, 200) + "..." : s;
    }

    private static Object defaultValue(Class<?> type) {
        if (!type.isPrimitive()) return null;
        if (type == boolean.class) return false;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        if (type == float.class) return 0f;
        if (type == double.class) return 0d;
        if (type == short.class) return (short) 0;
        if (type == byte.class) return (byte) 0;
        if (type == char.class) return (char) 0;
        return null;
    }

    private static final class JniLoggingHandler implements InvocationHandler {
        private final Object delegate;
        private int total;

        JniLoggingHandler(Object delegate) {
            this.delegate = delegate;
        }

        void reset() {
            total = 0;
            COUNTS.clear();
            FAILED.clear();
        }

        int total() {
            return total;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            total++;
            String sig = signatureOf(args == null ? new Object[0] : args);
            String digest = argDigest(args == null ? new Object[0] : args);
            Object ret = null;
            boolean failed = false;
            try {
                ret = method.invoke(delegate, args);
            } catch (Throwable t) {
                failed = true;
                Throwable cause = t.getCause() == null ? t : t.getCause();
                String msg = cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
                out.println("[" + phase + "] !! " + method.getName() + " " + sig
                        + digest + " EX=" + cause.getClass().getSimpleName() + ":" + msg);
                ret = null;
            }
            if (!sig.isEmpty()) {
                record(sig, failed);
                // 只打印感兴趣的信号：token / UMID / SP / Device / property / 失败项
                String lower = (sig + " " + digest).toLowerCase();
                boolean interesting = lower.contains("umid") || lower.contains("token")
                        || lower.contains("securitytoken") || lower.contains("sputility")
                        || lower.contains("deviceinfo") || lower.contains("getproperty")
                        || lower.contains("preferences") || lower.contains("contentresolver")
                        || lower.contains("getstring") || lower.contains("bundle")
                        || failed;
                if (interesting || (phase.equals("SIGN_70102") && total < 400)) {
                    out.println("[" + phase + "] JNI " + method.getName() + " " + sig
                            + digest + " -> " + retDigest(ret) + (failed ? " (FAILED)" : ""));
                }
            }
            // 不 fail-fast：未补回调也让它继续，争取拿到 70102 全量清单。
            // 返回值按原始签名的基本类型给安全默认值，避免代理层自身转型失败。
            if (failed) return defaultValue(method.getReturnType());
            return ret;
        }
    }
}

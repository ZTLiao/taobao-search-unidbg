package com.taobao.search.probe;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.linux.android.dvm.Jni;
import com.taobao.search.config.DeviceEnvironment;
import com.taobao.search.config.TaobaoConstants;
import com.taobao.search.jni.TaobaoJni;
import com.taobao.search.login.RealDeviceProfile;
import com.taobao.search.sign.SgPaths;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SignContext;

import java.io.File;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 环境审计探针（只读）：量化 unidbg 环境相对真机的缺口。
 *
 * 覆盖三个维度：
 *   1. 70102 + init 链期间全部 JNI 回调：调用次数、异常、null/空串返回；
 *   2. build.prop 与真机常见键的差集；
 *   3. 签名四头的存在性/长度（只记录长度，不落敏感值）。
 *
 * 用法：
 *   mvn dependency:build-classpath -Dmdep.outputFile=target/test-cp.txt
 *   java -cp "target/classes;target/test-classes;<deps>" com.taobao.search.probe.EnvironmentAuditProbe
 */
public final class EnvironmentAuditProbe {

    private static final String REPORT = "target/environment-audit.json";
    private static final Object[] EMPTY = new Object[0];

    private static final Map<String, Stat> STATS = new LinkedHashMap<String, Stat>();
    private static final List<String> EXCEPTIONS = new ArrayList<String>();

    private EnvironmentAuditProbe() {
    }

    public static void main(String[] args) throws Exception {
        SecurityGuardEngine.resetForProbe();

        TaobaoJni delegate = new TaobaoJni();
        AuditHandler handler = new AuditHandler(delegate);
        Jni proxy = (Jni) Proxy.newProxyInstance(Jni.class.getClassLoader(),
                new Class<?>[]{Jni.class}, handler);
        SecurityGuardEngine.setJniOverride(proxy);

        try {
            SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                    SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                    SgPaths.totemPath(), TaobaoConstants.APP_KEY,
                    TaobaoConstants.APP_VERSION, true);

            String profilePath = System.getProperty("device.profile", "config/simulated-device.json");
            RealDeviceProfile profile = RealDeviceProfile.load(profilePath);
            DeviceEnvironment.instance().configure(profile);
            SignContext ctx = new SignContext(
                    profile == null ? "awJISchpPiMDADAJ3weNXszG" : profile.utdid,
                    profile == null ? "Aiw8S8YGCUMNCOMAFfPJIdq-Pyb4740VtErxvLS58KdE" : profile.deviceId,
                    profile == null ? "" : profile.sid,
                    profile == null ? "" : profile.uid,
                    profile == null ? "231200@taobao_android_10.69.10" : profile.ttid,
                    profile == null ? "openappkey=DEFAULT_AUTH" : profile.extdata,
                    profile == null ? "27" : profile.xFeatures,
                    "37.42195", "-122.084013");
            long t = System.currentTimeMillis() / 1000;

            handler.reset();
            Map<String, String> headers = engine.sign("mtop.taobao.wsearch.appsearch", "1.0",
                    "{\"q\":\"audit\"}", "r_audit_" + t, t, ctx);
            writeReport(headers, handler.total());
            System.out.println("AUDIT_RESULT=PASS report=" + REPORT
                    + " jniCalls=" + handler.total() + " signatures=" + STATS.size());
        } finally {
            SecurityGuardEngine.setJniOverride(null);
        }
    }

    private static String signatureOf(Object[] args) {
        for (Object a : args) {
            if (a instanceof String && ((String) a).contains("->")) return (String) a;
        }
        return "";
    }

    private static String category(String sig) {
        String s = sig.toLowerCase(Locale.ROOT);
        if (s.contains("deviceinfo") || s.contains("utdid") || s.contains("imei")
                || s.contains("serial") || s.contains("hardwareaddress")
                || s.contains("android/os/build")) return "device";
        if (s.contains("systemproperties") || s.contains("getproperty")) return "property";
        if (s.contains("packagemanager") || s.contains("getpackageinfo")
                || s.contains("getpackagename")) return "package";
        if (s.contains("preferences") || s.contains("settings")) return "settings";
        if (s.contains("wifi") || s.contains("network") || s.contains("connectivity")
                || s.contains("inetaddress") || s.contains("netlink")) return "network";
        if (s.contains("sensor") || s.contains("battery") || s.contains("location")
                || s.contains("telephony") || s.contains("activity")) return "framework";
        return "other";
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

    private static void writeReport(Map<String, String> headers, int totalCalls) throws Exception {
        JSONObject root = new JSONObject(true);
        root.put("generatedAt", new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.ROOT).format(new Date()));
        root.put("unidbgVersion", "0.9.8-taobao1");
        root.put("scope", "SecurityGuardEngine init chain + 70102");
        root.put("totalJniCalls", totalCalls);

        JSONObject byCategory = new JSONObject(true);
        for (String cat : new String[]{"device", "property", "package", "settings",
                "network", "framework", "other"}) {
            JSONObject c = new JSONObject(true);
            int calls = 0, exceptions = 0, nulls = 0, empties = 0, signatures = 0;
            for (Map.Entry<String, Stat> e : STATS.entrySet()) {
                if (!cat.equals(e.getValue().category)) continue;
                signatures++;
                calls += e.getValue().calls;
                exceptions += e.getValue().exceptions;
                nulls += e.getValue().nullReturns;
                empties += e.getValue().emptyReturns;
            }
            c.put("signatures", signatures);
            c.put("calls", calls);
            c.put("exceptions", exceptions);
            c.put("nullReturns", nulls);
            c.put("emptyReturns", empties);
            byCategory.put(cat, c);
        }
        root.put("byCategory", byCategory);

        JSONArray sigs = new JSONArray();
        for (Map.Entry<String, Stat> e : STATS.entrySet()) {
            Stat s = e.getValue();
            JSONObject o = new JSONObject(true);
            o.put("signature", e.getKey());
            o.put("category", s.category);
            o.put("calls", s.calls);
            o.put("exceptions", s.exceptions);
            o.put("nullReturns", s.nullReturns);
            o.put("emptyReturns", s.emptyReturns);
            sigs.add(o);
        }
        root.put("jniSignatures", sigs);

        JSONArray ex = new JSONArray();
        ex.addAll(EXCEPTIONS);
        root.put("jniExceptions", ex);
        root.put("buildProp", auditBuildProp());
        root.put("environment", DeviceEnvironment.instance().audit());

        JSONObject out = new JSONObject(true);
        if (headers != null) {
            for (Map.Entry<String, String> e : headers.entrySet()) {
                out.put(e.getKey(), e.getValue() == null ? 0 : e.getValue().length());
            }
        }
        root.put("outputHeaderLengths", out);

        Files.createDirectories(Paths.get("target"));
        Files.write(Paths.get(REPORT), JSON.toJSONString(root, true).getBytes(StandardCharsets.UTF_8));
    }

    private static JSONObject auditBuildProp() {
        File bp = DeviceEnvironment.instance().buildPropFile();
        if (bp == null || !bp.isFile()) bp = new File("target/fake-build.prop");
        JSONObject o = new JSONObject(true);
        o.put("source", bp.getPath());
        o.put("exists", bp.isFile());
        List<String> present = new ArrayList<String>();
        if (bp.isFile()) {
            try {
                for (String line : Files.readAllLines(bp.toPath(), StandardCharsets.UTF_8)) {
                    int i = line.indexOf('=');
                    if (i > 0) present.add(line.substring(0, i).trim());
                }
            } catch (Exception ignored) {
            }
        }
        String[] expected = DeviceEnvironment.EXPECTED_BUILD_PROP_KEYS;
        List<String> missing = new ArrayList<String>();
        for (String key : expected) {
            if (!present.contains(key)) missing.add(key);
        }
        o.put("keyCount", present.size());
        o.put("missingCommonKeys", missing);
        return o;
    }

    private static final class Stat {
        String category;
        int calls;
        int exceptions;
        int nullReturns;
        int emptyReturns;
    }

    private static final class AuditHandler implements InvocationHandler {
        private final Object delegate;
        private int total;

        AuditHandler(Object delegate) {
            this.delegate = delegate;
        }

        void reset() {
            total = 0;
            STATS.clear();
            EXCEPTIONS.clear();
        }

        int total() {
            return total;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            total++;
            Object[] a = args == null ? EMPTY : args;
            String sig = signatureOf(a);
            Object ret = null;
            boolean failed = false;
            try {
                ret = method.invoke(delegate, args);
            } catch (Throwable t) {
                failed = true;
                Throwable cause = t.getCause() == null ? t : t.getCause();
                if (!sig.isEmpty()) {
                    EXCEPTIONS.add(sig + " -> " + cause.getClass().getSimpleName() + ": "
                            + String.valueOf(cause.getMessage()));
                }
            }

            if (!sig.isEmpty()) {
                Stat st = STATS.get(sig);
                if (st == null) {
                    st = new Stat();
                    st.category = category(sig);
                    STATS.put(sig, st);
                }
                st.calls++;
                if (failed) {
                    st.exceptions++;
                } else if (ret == null && method.getReturnType() != void.class
                        && !method.getReturnType().isPrimitive()) {
                    st.nullReturns++;
                } else if (ret instanceof String && ((String) ret).isEmpty()) {
                    st.emptyReturns++;
                }
            }

            if (failed) return defaultValue(method.getReturnType());
            return ret;
        }
    }
}

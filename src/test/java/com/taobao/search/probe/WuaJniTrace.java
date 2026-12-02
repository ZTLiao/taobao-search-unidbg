package com.taobao.search.probe;

import com.github.unidbg.linux.android.dvm.Jni;
import com.taobao.search.jni.TaobaoJni;
import com.taobao.search.sign.SecurityGuardEngine;
import com.taobao.search.sign.SgPaths;

import java.lang.reflect.*;

/** 抓取 SG 20102 WUA 命令的 JNI 回调，定位 ClassCastException 来源。 */
public class WuaJniTrace {
    public static void main(String[] args) {
        TaobaoJni delegate = new TaobaoJni();
        Jni proxy = (Jni) Proxy.newProxyInstance(Jni.class.getClassLoader(),
                new Class<?>[]{Jni.class}, new InvocationHandler() {
                    @Override public Object invoke(Object p, Method m, Object[] a) throws Throwable {
                        Object ret;
                        try { ret = m.invoke(delegate, a); }
                        catch (Throwable t) {
                            System.out.println("[WJNI] EX " + m.getName() + " " + sig(a) + " -> " + t.getCause());
                            return defaultValue(m.getReturnType());
                        }
                        String s = sig(a);
                        if (!s.isEmpty() && shouldLog(s)) {
                            System.out.println("[WJNI] " + m.getName() + " " + s + " -> " + type(ret));
                        }
                        return ret;
                    }
                });
        SecurityGuardEngine.setJniOverride(proxy);
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine e = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                "21646297", "10.69.10", false);
        String wua = e.getWua(String.valueOf(System.currentTimeMillis()), 0);
        System.out.println("[WUA] len=" + (wua==null?0:wua.length()));
    }
    static boolean shouldLog(String s) {
        String l = s.toLowerCase();
        return l.contains("securitybody") || l.contains("string") || l.contains("hashmap")
                || l.contains("get") || l.contains("sputility") || l.contains("device");
    }
    static String sig(Object[] a) {
        if (a == null) return "";
        for (Object x : a) if (x instanceof String && ((String) x).contains("->")) return (String) x;
        return "";
    }
    static String type(Object o) {
        if (o == null) return "null";
        String v = "";
        try { Object q = o.getClass().getMethod("getValue").invoke(o); v = String.valueOf(q); }
        catch (Throwable t) { v = String.valueOf(o); }
        return o.getClass().getSimpleName() + "{" + v.substring(0, Math.min(80, v.length())) + "}";
    }
    static Object defaultValue(Class<?> t) {
        if (!t.isPrimitive()) return null;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == boolean.class) return false;
        if (t == float.class) return 0f;
        if (t == double.class) return 0d;
        return null;
    }
}

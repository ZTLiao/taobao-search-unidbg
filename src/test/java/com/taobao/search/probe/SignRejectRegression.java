package com.taobao.search.probe;

import com.taobao.search.sign.SignHealth;
import com.taobao.search.sign.SignContext;

import java.lang.reflect.Field;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 端到端签名健康回归（不经 Spring 容器，直连 SecurityGuardEngine 产物）：
 *   1) 调 unidbg 70102 产出真实四头
 *   2) 用 SignHealth 检测 —— 应判为垃圾（GARBAGE_X_SIGN）
 *   3) 模拟真机高熵签名 —— 应放行
 *
 * 运行：java -Djna.tmpdir=... -cp <classes:test-classes:deps> com.taobao.search.probe.SignRejectRegression
 */
public class SignRejectRegression {

    private static final String GARBAGE =
            "azYBCM007xAAvAwlgjif8unhbEtMPAwsBisserwsDCwPLw8vDy8PLw8vDy8PLw8vDy8PLw8vDy8MJstYXDbLKF2YWrwMIsA8PDwMLA";
    private static final String REAL =
            "azYBCM007xAAt1eNw0JGYuKnc9XHl1eHX+jnseeHV4dUhFSEVIRUab3QdzD9WkFQ7K0mZx2LpNv8RtYuTqWcEbGhJsKd3Pf5AzXr";

    public static void main(String[] args) {
        boolean ok = true;
        System.out.println("===== [1] unidbg 实测垃圾签名应被判 GARBAGE_X_SIGN =====");
        Map<String, String> bad = new LinkedHashMap<String, String>();
        bad.put("x-sign", GARBAGE);
        bad.put("x-umt", "000000000000000000000000");
        Map<String, Object> hb = SignHealth.check(bad);
        System.out.println("  reason=" + hb.get("reason") + " healthy=" + hb.get("healthy"));
        ok &= "GARBAGE_X_SIGN".equals(hb.get("reason")) && Boolean.FALSE.equals(hb.get("healthy"));

        System.out.println("\n===== [2] 真机高熵签名应放行 =====");
        Map<String, String> good = new LinkedHashMap<String, String>();
        good.put("x-sign", REAL);
        good.put("x-umt", "ELQBLZhLPC6EkQKiENg4udhCnLEO5Av7");
        Map<String, Object> hg = SignHealth.check(good);
        System.out.println("  reason=" + hg.get("reason") + " healthy=" + hg.get("healthy"));
        ok &= Boolean.TRUE.equals(hg.get("healthy"));

        System.out.println("\n===== [3] 源码断言：unidbg/umid 后端结果接入健康守卫 =====");
        // 静态核对 SignerRouter 源码里对 unidbg/umid 结果调用了 enforceNativeHealth
        String routerSrc = readClassSource("src/main/java/com/taobao/search/sign/SignerRouter.java");
        int enforceCount = count(routerSrc, "enforceNativeHealth");
        // 1 个方法定义 + 2 个调用（unidbg、umid）
        boolean wired = enforceCount >= 3 && routerSrc.contains("sign.health.reject-garbage");
        System.out.println("  enforceNativeHealth refs=" + enforceCount + " wired=" + wired);
        ok &= wired;

        System.out.println("\nSIGN_REJECT_RESULT=" + (ok ? "PASS" : "FAIL"));
        if (!ok) System.exit(1);
    }

    private static int count(String s, String sub) {
        int c = 0, idx = 0;
        while ((idx = s.indexOf(sub, idx)) >= 0) { c++; idx += sub.length(); }
        return c;
    }

    private static String readClassSource(String path) {
        try {
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            java.io.InputStream in = new java.io.FileInputStream(path);
            byte[] buf = new byte[4096]; int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            in.close();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }
}

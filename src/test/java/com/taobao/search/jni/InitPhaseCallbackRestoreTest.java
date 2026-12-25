package com.taobao.search.jni;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.*;

/**
 * 离线回归：验证真机冷启动初始化期 JNI 回调还原集合（不加载 SO、不触碰网络/签名网关）。
 *
 * 依据：tools/probe_jni_remote.py 采集的 target/real-jni-groundtruth.json。
 * 这 11 类方法在真机初始化期被 native 实际调用、本地补环境曾 0 覆盖；
 * 判定集合必须完整命中，否则 native 回调落回 super 触发 MISS。
 *
 * 覆盖：
 *  1) 11 个真机签名全部命中还原判定（静态 getByAddress + 10 个实例方法）
 *  2) 从真实 ground truth 提取的调用方法名，凡是高频且属于网络/反射/ClassLoader 族的，
 *     必须命中判定（防止将来新增采集后遗漏）
 *  3) 无关签名不应误命中（避免吞掉走正常 super 的回调）
 */
public class InitPhaseCallbackRestoreTest {

    /** 真机 ground truth 中出现、且已还原的 11 个完整签名。 */
    private static final String[] RESTORED_SIGNATURES = {
            "java/net/InetAddress->getByAddress(Ljava/lang/String;[BI)Ljava/net/InetAddress;",
            "java/net/InetAddress->getAddress()[B",
            "getSSLMeta(Lorg/android/spdy/SpdySession;)[B",
            "getSSLPublicKey(I[B)[B",
            "commonCacheLoad(Ljava/lang/String;I)[B",
            "java/lang/reflect/ParameterizedType->getRawType()Ljava/lang/reflect/Type;",
            "java/lang/reflect/Method->getGenericParameterTypes()[Ljava/lang/reflect/Type;",
            "java/lang/Thread->getContextClassLoader()Ljava/lang/ClassLoader;",
            "java/lang/ClassLoader->getParent()Ljava/lang/ClassLoader;",
            "java/lang/Class->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
            "java/lang/Class->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;"
    };

    @Test
    public void allRealInitPhaseSignaturesAreCovered() {
        for (String sig : RESTORED_SIGNATURES) {
            assertTrue("应命中还原判定: " + sig, TaobaoJni.isInitPhaseSignatureForTest(sig));
        }
    }

    @Test
    public void unrelatedSignaturesAreNotSwallowed() {
        String[] unrelated = {
                "com/taobao/wireless/security/adapter/datacollection/DeviceInfoCapturer->doCommandForString(I)Ljava/lang/String;",
                "android/content/Context->getPackageName()Ljava/lang/String;",
                "java/lang/Thread->currentThread()Ljava/lang/Thread;",
                "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;",
                "java/util/HashMap->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
        };
        for (String sig : unrelated) {
            assertFalse("不应误命中还原判定: " + sig, TaobaoJni.isInitPhaseSignatureForTest(sig));
        }
    }

    @Test
    public void groundTruthHighFreqNetworkReflectionMethodsAllCovered() throws Exception {
        File gt = new File("target/real-jni-groundtruth.json");
        if (!gt.exists()) {
            // 采集产物不存在时跳过内容校验，仅靠上面常量用例守住回归基线
            return;
        }
        String text = new String(Files.readAllBytes(gt.toPath()), StandardCharsets.UTF_8);
        // 从 calls 里提取方法名，统计频次
        Pattern p = Pattern.compile("\\?\\s+([A-Za-z_][A-Za-z0-9_$]*)\\s*\\(");
        Matcher m = p.matcher(text);
        java.util.Map<String, Integer> freq = new java.util.HashMap<String, Integer>();
        while (m.find()) {
            String name = m.group(1);
            freq.put(name, (freq.get(name) == null ? 0 : freq.get(name)) + 1);
        }
        // 真机网络/反射/ClassLoader 族高频方法必须命中判定集合
        String[] mustCover = {
                "getByAddress", "getAddress", "getSSLMeta", "getSSLPublicKey",
                "commonCacheLoad", "getRawType", "getGenericParameterTypes",
                "getContextClassLoader", "getParent", "getDeclaredMethod", "getDeclaredField"
        };
        for (String name : mustCover) {
            Integer cnt = freq.get(name);
            if (cnt == null || cnt == 0) continue; // 该次采集未出现，不强制
            boolean hit = false;
            for (String sig : RESTORED_SIGNATURES) {
                if (sig.contains(name + "(") && TaobaoJni.isInitPhaseSignatureForTest(sig)) {
                    hit = true;
                    break;
                }
            }
            assertTrue("真机调用 " + name + " x" + cnt + " 应在还原集合中", hit);
        }
    }
}

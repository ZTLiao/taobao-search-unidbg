package com.taobao.search.probe;

import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;

import java.util.Map;

/**
 * 实测 UMID 初始化链路（反编译 DeviceSecuritySDKImpl 命令号）：
 *   22303 setOnlineHost("ynuf.aliapp.org")
 *   22301 initUMID(env=0)          -> native 生成/拉取 token
 *   22302 getSecurityToken(env,flag) -> String token（32/24 位）
 *   70102 前后对比 x-umt 是否被 native 态改变
 *
 * 用法：java com.taobao.search.probe.UmidChainProbe
 */
public class UmidChainProbe {

    public static void main(String[] args) throws Exception {
        SgProbe.build("unicorn");
        System.out.println("[UMID] build done");

        // 走标准 init 链（10102/10101/10103/10104）
        SgProbe.initChain();
        System.out.println("[UMID] initChain done");

        // 1) 读 token（初始化前）
        DvmObject<?> t0 = SgProbe.doCommand(22302, new ArrayObject(
                DvmInteger.valueOf(SgProbe.vm, 0), DvmBoolean.valueOf(SgProbe.vm, true)));
        System.out.println("[UMID] 22302 BEFORE init -> " + (t0 == null ? "null" : t0.getValue()));

        // 2) 设置 host
        try {
            SgProbe.doCommand(22303, new ArrayObject(
                    new StringObject(SgProbe.vm, "ynuf.aliapp.org")));
            System.out.println("[UMID] 22303 setHost OK");
        } catch (Throwable e) {
            System.out.println("[UMID] 22303 EX=" + e);
        }

        // 3) 初始化
        try {
            DvmObject<?> r = SgProbe.doCommand(22301, new ArrayObject(
                    DvmInteger.valueOf(SgProbe.vm, 0)));
            System.out.println("[UMID] 22301 init -> " + (r == null ? "null" : r.getValue()));
        } catch (Throwable e) {
            System.out.println("[UMID] 22301 EX=" + e);
        }

        // 4) 读 token（初始化后）
        DvmObject<?> t1 = SgProbe.doCommand(22302, new ArrayObject(
                DvmInteger.valueOf(SgProbe.vm, 0), DvmBoolean.valueOf(SgProbe.vm, true)));
        String token = t1 == null ? null : String.valueOf(t1.getValue());
        System.out.println("[UMID] 22302 AFTER init -> " + token
                + " (len=" + (token == null ? -1 : token.length()) + ")");

        // 5) 对比 70102 的 x-umt
        try {
            DvmObject<?> sign = SgProbe.doCommand(70102, new ArrayObject(
                    new StringObject(SgProbe.vm, "21646297"),
                    new StringObject(SgProbe.vm, "appkey&t&data&placeholder"),
                    DvmBoolean.valueOf(SgProbe.vm, false),
                    DvmInteger.valueOf(SgProbe.vm, 0),
                    new StringObject(SgProbe.vm, "mtop.test"),
                    new StringObject(SgProbe.vm, ""),
                    null, null, null,
                    new StringObject(SgProbe.vm, "r_umid_probe"),
                    DvmInteger.valueOf(SgProbe.vm, 0),
                    DvmInteger.valueOf(SgProbe.vm, 0)));
            if (sign != null && sign.getValue() instanceof Map) {
                Map m = (Map) sign.getValue();
                Object umt = m.get("x-umt");
                System.out.println("[UMID] 70102 x-umt=" + umt
                        + " (len=" + (umt == null ? -1 : String.valueOf(umt).length()) + ")");
            }
        } catch (Throwable e) {
            System.out.println("[UMID] 70102 EX=" + e);
        }

        // 6) AMDC 签名实测：doCommand(10401, [paramMap, appKey, requestType=3, authCode, TRUE])
        try {
            java.util.LinkedHashMap<String, Object> realMap = new java.util.LinkedHashMap<String, Object>();
            realMap.put("INPUT", "21646297&amdc.m.taobao.com&test");
            DvmObject<?> paramMap = SgProbe.vm.resolveClass("java/util/HashMap").newObject(realMap);
            DvmObject<?> amdcSign = SgProbe.doCommand(10401, new ArrayObject(
                    paramMap,
                    new StringObject(SgProbe.vm, "21646297"),
                    DvmInteger.valueOf(SgProbe.vm, 3),
                    new StringObject(SgProbe.vm, "12574478"),
                    DvmBoolean.valueOf(SgProbe.vm, true)));
            System.out.println("[UMID] AMDC 10401 sign -> "
                    + (amdcSign == null ? "null" : amdcSign.getValue()));
        } catch (Throwable e) {
            System.out.println("[UMID] AMDC 10401 EX=" + e);
        }

        System.out.println("[UMID] DONE");
    }
}

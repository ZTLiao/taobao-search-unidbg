package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 纯服务端 dt 消费现场探针（在 10101 init 期即时挂钩，而非 70102 复签期）。
 *
 * 目的：捕获 SG native 在硬件上报响应 (cdn.ynuf.aliapp.org/u6vr/g9m6/... 与
 * mum.alibabachengdun.com/repTg.json) 返回后，谁读取了 dt / ck 明文，
 * 以及读取 PC/LR 与周边内存，从而定位 dt -> eeid -> 长 wua 分支开关。
 * 零真机依赖。
 */
public class PureLongWuaDtConsumerProbe {

    static final String APP_KEY = "21646297";
    static final Pattern DT_PAT = Pattern.compile("\"dt\"\\s*:\\s*\"([^\"]+)\"");
    static final List<String> DTS = new ArrayList<>();
    static long base;
    static Backend backend;
    static int hookSeq = 0;
    static volatile int ffiBudget = 0;

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.trace.net", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        base = engine.module().base;
        backend = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);

        // 在 FFI 闭包返回响应瞬间（so+0x1b0af0..0x1b0b00）抓 x0/x1 指向的明文缓冲
        backend.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (ffiBudget <= 0) return;
                ffiBudget--;
                try {
                    long x0 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                    String h0 = x0 > 0x10000L ? readable(bk.mem_read(x0, 96)) : "";
                    String h1 = x1 > 0x10000L ? readable(bk.mem_read(x1, 96)) : "";
                    System.out.println("[DT_FFI] so+0x" + Long.toHexString(address - base)
                            + " x0=0x" + Long.toHexString(x0) + " x1=0x" + Long.toHexString(x1)
                            + " h0=" + h0.substring(0, Math.min(72, h0.length()))
                            + " h1=" + h1.substring(0, Math.min(72, h1.length())));
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x1b0af0L, base + 0x1b0b00L, "dt-ffi-consumer");

        TaobaoJni.SG_NET_RESP_PROBE = (url, response) -> {
            ffiBudget = 8;
            Matcher m = DT_PAT.matcher(response);
            while (m.find()) {
                String dt = m.group(1);
                int di = DTS.size();
                DTS.add(dt);
                System.out.println("[DT_ARM] #" + di + " len=" + dt.length()
                        + " head=" + dt.substring(0, Math.min(24, dt.length()))
                        + " url=" + url.substring(0, Math.min(64, url.length())));
                byte[] ascii = dt.getBytes(StandardCharsets.US_ASCII);
                byte[] raw = Base64.getDecoder().decode(dt + "=".repeat((-dt.length()) & 3));
                armHit("dt#" + di + "-ascii", ascii);
                armHit("dt#" + di + "-raw", raw);
            }
        };

        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data,
                "7i6b2e2e", t, ctx);
        System.out.println("[DT_RESULT] miniLen=" + h.get("x-mini-wua").length()
                + " miniHead=" + h.get("x-mini-wua").substring(0, 24)
                + " dtCount=" + DTS.size() + " hookCount=" + hookSeq);

        // 2) 在 dt 明文已落地的地址上挂 ReadHook，再复跑 10101 初始化，抓真正 consumer PC
        for (int di = 0; di < DTS.size(); di++) {
            String dt = DTS.get(di);
            byte[] ascii = dt.getBytes(StandardCharsets.US_ASCII);
            byte[] raw = Base64.getDecoder().decode(dt + "=".repeat((-dt.length()) & 3));
            armHit("reinit-dt#" + di + "-ascii", ascii);
            armHit("reinit-dt#" + di + "-raw", raw);
        }
        System.out.println("[DT_REINIT] arming 10101 re-run with " + hookSeq + " read hooks");
        com.github.unidbg.linux.android.dvm.VM vm = engine.probeVm();
        Object reinit = engine.probeDoCommand(10101, new com.github.unidbg.linux.android.dvm.DvmObject<?>[]{
                vm.resolveClass("android/content/Context").newObject(null),
                com.github.unidbg.linux.android.dvm.wrapper.DvmInteger.valueOf(vm, 3),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, ""),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, "/data/user/0/com.taobao.taobao/app_SGLib"),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, ""),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, "com.taobao.taobao"),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, profile.getString("appVersion")),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, "12"),
                new com.github.unidbg.linux.android.dvm.StringObject(vm, "com.taobao.taobao"),
                com.github.unidbg.linux.android.dvm.wrapper.DvmInteger.valueOf(vm, 1),
                vm.resolveClass("com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin").newObject(null)
        });
        TaobaoJni.SG_NET_RESP_PROBE = null;
        System.out.println("[DT_REINIT] ret=" + reinit + " dtCount=" + DTS.size());
    }

    static void armHit(String tag, byte[] needle) {
        long start = 0x40000000L, end = 0x42400000L, chunk = 0x100000L;
        int hits = 0;
        for (long addr = start; addr < end; addr += chunk) {
            byte[] mem;
            try { mem = backend.mem_read(addr, chunk); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + needle.length <= mem.length; off++) {
                int i = 0;
                while (i < needle.length && mem[off + i] == needle[i]) i++;
                if (i != needle.length) continue;
                long hit = addr + off;
                hits++;
                if (hits > 4) continue;
                hookSeq++;
                final long addrHit = hit;
                final String htag = tag + "@0x" + Long.toHexString(hit);
                System.out.println("[DT_ARM_HIT] " + htag + " len=" + needle.length);
                backend.hook_add_new(new ReadHook() {
                    int cnt = 0;
                    @Override public void hook(Backend bk, long address, int size, Object user) {
                        if (cnt++ >= 8) return;
                        try {
                            long pc = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_PC).longValue();
                            long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                            int sz = Math.min(size, 32);
                            byte[] val = bk.mem_read(address, sz);
                            System.out.printf("[DT_READ] %s off=0x%x size=%d pc=0x%x(rel=0x%x) lr=0x%x(rel=0x%x) val=%s%n",
                                    htag, address - addrHit, size, pc, pc - base, lr, lr - base, toHex(val, 16));
                        } catch (Throwable ex) {
                            System.out.println("[DT_READ_ERR] " + htag + " " + ex);
                        }
                    }
                    @Override public void onAttach(UnHook h) { }
                    @Override public void detach() { }
                }, hit, hit + needle.length, htag);
            }
        }
        System.out.println("[DT_ARM_SCAN] " + tag + " hits=" + hits);
    }

    static String readable(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte c : data) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }

    static String toHex(byte[] data, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, data.length); i++) sb.append(String.format("%02x", data[i] & 0xff));
        return sb.toString();
    }
}

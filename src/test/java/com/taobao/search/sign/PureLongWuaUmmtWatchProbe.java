package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 定位 us-ummt.alibaba.com / repEd / eeid_%d 这几个 eeid 签发相关字符串
 * 在 guest 中的实际地址，并观察 70102 及扩展命令是否读取它们。
 */
public class PureLongWuaUmmtWatchProbe {
    static final String APP_KEY = "21646297";

    static long find(Backend bk, String needle) {
        byte[] nb = needle.getBytes(StandardCharsets.US_ASCII);
        for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
            byte[] mem;
            try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
            for (int off = 0; off + nb.length <= mem.length; off++) {
                boolean ok = true;
                for (int i = 0; i < nb.length; i++) {
                    if (mem[off + i] != nb[i]) { ok = false; break; }
                }
                if (ok) return addr + off;
            }
        }
        return -1;
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        long base = engine.module().base;
        Backend bk = engine.emulator().getBackend();
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[UMMTW] BASE miniLen=" + h.get("x-mini-wua").length());

        String[] needles = {"us-ummt.alibaba.com", "repEd", "eeid_%d", "rmdata", "gs_uri", "e1011", "us-mum.alibabachengdun.com"};
        final List<String> found = new ArrayList<String>();
        for (String needle : needles) {
            long a = find(bk, needle);
            System.out.println("[UMMTW] FIND " + needle + " = 0x" + Long.toHexString(a));
            if (a > 0) {
                found.add(needle);
                final String nn = needle;
                final long addr = a;
                bk.hook_add_new(new ReadHook() {
                    @Override public void hook(Backend b, long address, int size, Object user) {
                        if (address > addr || address + size <= addr) return;
                        long pc = b.reg_read(260).longValue();
                        long lr = b.reg_read(2).longValue();
                        System.out.println("[UMMTW] READ " + nn + " @0x" + Long.toHexString(address)
                                + " size=" + size + " pc=so+0x" + Long.toHexString(pc - base)
                                + " lr=so+0x" + Long.toHexString(lr - base));
                    }
                    @Override public void onAttach(com.github.unidbg.arm.backend.UnHook h) { }
                    @Override public void detach() { }
                }, addr, addr + needle.length(), nn);
            }
        }

        // 再跑一次 70102 观察读取
        Map<String, String> h2 = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        System.out.println("[UMMTW] 70102#2 miniLen=" + h2.get("x-mini-wua").length());

        // 可选：探测一批命令号
        String cmdRange = System.getProperty("ummt.cmds", "");
        if (!cmdRange.isEmpty()) {
            String[] parts = cmdRange.split("-");
            int lo = Integer.parseInt(parts[0]), hi = Integer.parseInt(parts[1]);
            for (int cmd = lo; cmd <= hi; cmd++) {
                try {
                    Object r = engine.probeDoCommand(cmd, new com.github.unidbg.linux.android.dvm.DvmObject<?>[0]);
                    System.out.println("[UMMTW] CMD " + cmd + " -> " + (r == null ? "null" : String.valueOf(r).substring(0, Math.min(80, String.valueOf(r).length()))));
                } catch (Throwable ex) {
                    System.out.println("[UMMTW] CMD " + cmd + " ERR " + ex.getClass().getSimpleName());
                }
            }
        }
        if (Boolean.getBoolean("ummt.dump.pool")) {
            try {
                Files.write(Paths.get("target/ummt-pool.bin"), bk.mem_read(0x41b40000L, 0x4000L));
            } catch (Throwable ignored) { }
            // 扫描指向 0x41b40000..0x41b44000 的 8 字节指针数组
            int arrs = 0;
            for (long addr = 0x40000000L; addr < 0x42400000L; addr += 8) {
                long v;
                try {
                    byte[] p = bk.mem_read(addr, 8);
                    v = 0;
                    for (int i = 0; i < 8; i++) v |= (p[i] & 0xffL) << (8 * i);
                } catch (Throwable ignore) { continue; }
                if (v >= 0x41b40000L && v < 0x41b44000L) {
                    long v2;
                    try {
                        byte[] p = bk.mem_read(addr + 8, 8);
                        v2 = 0;
                        for (int i = 0; i < 8; i++) v2 |= (p[i] & 0xffL) << (8 * i);
                    } catch (Throwable ignore) { continue; }
                    if (v2 >= 0x41b40000L && v2 < 0x41b44000L) {
                        arrs++;
                        if (arrs <= 10) {
                            System.out.println("[UMMTW] PTRARR @0x" + Long.toHexString(addr)
                                    + " [0]=0x" + Long.toHexString(v) + " [1]=0x" + Long.toHexString(v2));
                        }
                    }
                }
            }
            System.out.println("[UMMTW] PTRARR total=" + arrs);
            StringBuilder sb = new StringBuilder();
            for (int k = 0; k < 160; k++) {
                long v;
                try {
                    byte[] p = bk.mem_read(0x41b482e8L + k * 8L, 8);
                    v = 0;
                    for (int i = 0; i < 8; i++) v |= (p[i] & 0xffL) << (8 * i);
                } catch (Throwable ignore) { break; }
                if (v < 0x41b40000L || v >= 0x41b44000L) break;
                byte[] s = bk.mem_read(v, 64);
                int e = 0;
                while (e < s.length && s[e] != 0) e++;
                sb.append("[").append(k).append("]=").append(new String(s, 0, e, StandardCharsets.US_ASCII)).append(" ");
            }
            System.out.println("[UMMTW] PTRTABLE " + sb);
            // 找出指向 us-ummt / repEd / rmdata 的指针槽
            long[] targets = {0x41b42f85L, 0x41b41c17L, 0x41b43311L, 0x41b4274fL};
            String[] tnames = {"us-ummt", "repEd", "rmdata", "us-mum"};
            for (int ti = 0; ti < targets.length; ti++) {
                byte[] nb = new byte[8];
                for (int i = 0; i < 8; i++) nb[i] = (byte) ((targets[ti] >>> (8 * i)) & 0xff);
                for (long addr = 0x40000000L; addr < 0x42400000L; addr += 8) {
                    byte[] mem;
                    try { mem = bk.mem_read(addr, 8); } catch (Throwable ignore) { continue; }
                    boolean ok = true;
                    for (int i = 0; i < 8; i++) if (mem[i] != nb[i]) { ok = false; break; }
                    if (ok) {
                        System.out.println("[UMMTW] PTRSLOT " + tnames[ti] + " @0x" + Long.toHexString(addr)
                                + " (tableBase=0x41b482e8 idx=" + ((addr - 0x41b482e8L) / 8) + ")");
                    }
                }
            }
        }
        if (Boolean.getBoolean("ummt.scan.off")) {
            for (int off : new int[]{0x2f85, 0x1c17, 0x3311}) {
                int hits = 0;
                byte[] nb = new byte[]{(byte) (off & 0xff), (byte) ((off >> 8) & 0xff), 0, 0};
                for (long addr = 0x40000000L; addr < 0x42400000L; addr += 0x100000L) {
                    byte[] mem;
                    try { mem = bk.mem_read(addr, 0x100000L); } catch (Throwable ignore) { continue; }
                    for (int p = 0; p + 4 <= mem.length; p++) {
                        if (mem[p] == nb[0] && mem[p + 1] == nb[1] && mem[p + 2] == 0 && mem[p + 3] == 0) {
                            hits++;
                            if (hits <= 12) {
                                System.out.println("[UMMTW] OFF 0x" + Integer.toHexString(off)
                                        + " @0x" + Long.toHexString(addr + p));
                            }
                        }
                    }
                }
                System.out.println("[UMMTW] OFF total 0x" + Integer.toHexString(off) + "=" + hits);
            }
        }
        System.out.println("[UMMTW] DONE");
    }
}

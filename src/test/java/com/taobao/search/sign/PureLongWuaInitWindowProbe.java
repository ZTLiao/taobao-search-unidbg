package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.taobao.search.jni.TaobaoJni;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 冷启动 init 窗口热点函数数据流探针（零真机依赖）。
 *
 * 仅对响应解析 / 白盒 AES / AVMP 主循环所在的小范围代码段挂 CodeHook，
 * 在 repTg.json 响应返回后的指令窗口中匹配 dt / ck / 内部 token 特征，
 * 定位 dt(368B) -> stid45-0(48B) + sdfsd-0(128B) 的归约函数。
 *
 * 运行：
 *   java -cp "target/test-classes;target/classes;$(cat target/cp.txt)" \
 *     -Dexport.profile=config/pure-server-device.json \
 *     -Dexport.data=target/pure-server-data-sim.json \
 *     -Dwin.budget=6000 -Dwin.hits=80 -Dwin.only-reptg=true \
 *     com.taobao.search.sign.PureLongWuaInitWindowProbe
 */
public class PureLongWuaInitWindowProbe {

    static final String APP_KEY = "21646297";
    static final Pattern DT_PAT = Pattern.compile("\"dt\"\\s*:\\s*\"([^\"]+)\"");
    static final Pattern CK_PAT = Pattern.compile("\"ck\"\\s*:\\s*\"([^\"]+)\"");
    static final long[][] HOT_RANGES = {
            {0x151000L, 0x151c00L}, // HTTP 响应 JSON 解析/拷贝
            {0x1ba000L, 0x1bab00L}, // HTTP 响应消费
            {0x17d000L, 0x17d800L}, // 白盒 AES / T-table 主循环热点
            {0x182000L, 0x182c00L}, // AVMP / 白盒主循环热点
            {0x11b000L, 0x11c000L}, // 文章标记 x1 消费区
            {0x1b0a00L, 0x1b0c00L}  // syscall/FFI 包装
    };
    static final long[] FOCUS = {0x11b7c8L, 0x11b888L, 0x11ba74L, 0x1b0afcL};
    static final long[] FOCUS_HITS = new long[FOCUS.length];
    static final Map<Long, Integer> PC_HIST = new HashMap<>();
    static final Map<Long, Integer> DUMP_COUNT = new HashMap<>();
    static final List<String> NEEDLES = new ArrayList<>();
    static long base;
    static volatile int windowBudget = 0;
    static int windows = 0, winHits = 0, winHitLimit = 80, regDumps = 0, regDumpLimit = 40;
    static final boolean DUMP_REGS = Boolean.getBoolean("win.dump.regs");
    static final long[] DUMP_PCS = {0x17d420L, 0x17d440L, 0x1827c0L, 0x1827e0L, 0x182300L, 0x182320L};

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));
        int budget = Integer.parseInt(System.getProperty("win.budget", "6000"));
        winHitLimit = Integer.parseInt(System.getProperty("win.hits", "80"));

        NEEDLES.add("009&2d0916bf");
        NEEDLES.add("Wzz+Np6sme8Z+");
        NEEDLES.add("/9KHvMIk/Km1Whr");
        NEEDLES.add("YrK+LexysLgT2yw");
        NEEDLES.add("FobZrEAzrpUFhhd");
        NEEDLES.add("56KgHYcgSPFMZco5");

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        base = engine.module().base;
        Backend backend = engine.emulator().getBackend();
        System.out.println("[WIN] so base=0x" + Long.toHexString(base)
                + " hotRanges=" + HOT_RANGES.length + " budget=" + budget);
        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));

        for (int r = 0; r < HOT_RANGES.length; r++) {
            final int idx = r;
            backend.hook_add_new(new CodeHook() {
                @Override public void hook(Backend bk, long address, int size, Object user) {
                    if (windowBudget <= 0) return;
                    windowBudget--;
                    long rel = address - base;
                    long bucket = rel & ~0x1fL;
                    Integer old = PC_HIST.get(bucket);
                    PC_HIST.put(bucket, old == null ? 1 : old + 1);
                    for (int i = 0; i < FOCUS.length; i++) {
                        if (rel >= FOCUS[i] && rel < FOCUS[i] + 8) FOCUS_HITS[i]++;
                    }
                    if (DUMP_REGS && regDumps < regDumpLimit) {
                        for (long dp : DUMP_PCS) {
                            if (rel < dp || rel >= dp + 0x20L) continue;
                            Integer dc = DUMP_COUNT.get(dp);
                            int n = dc == null ? 0 : dc;
                            DUMP_COUNT.put(dp, n + 1);
                            if (n >= 2) break;
                            regDumps++;
                            StringBuilder line = new StringBuilder("[WIN_REG] so+0x" + Long.toHexString(rel)
                                    + " #" + n + " lr=so+0x" + Long.toHexString(
                                            bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue() - base));
                            int[] rr = {unicorn.Arm64Const.UC_ARM64_REG_X0, unicorn.Arm64Const.UC_ARM64_REG_X1,
                                    unicorn.Arm64Const.UC_ARM64_REG_X2, unicorn.Arm64Const.UC_ARM64_REG_X3};
                            for (int k = 0; k < rr.length; k++) {
                                long p = bk.reg_read(rr[k]).longValue();
                                line.append(" x").append(k).append("=0x").append(Long.toHexString(p));
                                if (p >= 0x40000000L && p <= 0x50000000L) {
                                    try {
                                        byte[] m = bk.mem_read(p, 48);
                                        line.append("[").append(toHex(m, 16)).append("|")
                                                .append(readable(m, 24)).append("]");
                                    } catch (Throwable ignore) { }
                                }
                            }
                            System.out.println(line);
                            break;
                        }
                    }
                    if (winHits >= winHitLimit) return;
                    int[] regs = {unicorn.Arm64Const.UC_ARM64_REG_X0, unicorn.Arm64Const.UC_ARM64_REG_X1,
                            unicorn.Arm64Const.UC_ARM64_REG_X2};
                    for (int reg : regs) {
                        long p = bk.reg_read(reg).longValue();
                        if (p < 0x40000000L || p > 0x50000000L) continue;
                        byte[] mem;
                        try { mem = bk.mem_read(p, 192); } catch (Throwable ignore) { continue; }
                        String s = new String(mem, StandardCharsets.ISO_8859_1);
                        for (String nd : NEEDLES) {
                            if (s.contains(nd)) {
                                winHits++;
                                if (winHits <= winHitLimit) {
                                    System.out.println("[WIN_HIT] R" + idx + " so+0x" + Long.toHexString(rel)
                                            + " x" + (reg == unicorn.Arm64Const.UC_ARM64_REG_X0 ? 0
                                            : reg == unicorn.Arm64Const.UC_ARM64_REG_X1 ? 1 : 2)
                                            + "=0x" + Long.toHexString(p) + " needle=" + nd
                                            + " hex=" + toHex(mem, 48)
                                            + " head=" + readable(mem, 80));
                                }
                                break;
                            }
                        }
                        if (winHits >= winHitLimit) return;
                    }
                }
                @Override public void onAttach(UnHook h) { }
                @Override public void detach() { }
            }, base + HOT_RANGES[r][0], base + HOT_RANGES[r][1], "init-hot-" + r);
        }

        // 对已知 dt 明文落地地址提前挂 ReadHook（地址来自 PureLongWuaDtProbe 实测），
        // 避免响应瞬间扫描命中 0 而错过冷启动首次 init 的消费窗口。
        String readAddrs = System.getProperty("win.read.addr", "");
        if (!readAddrs.isEmpty()) {
            for (String tok : readAddrs.split(",")) {
                final long addr = Long.decode(tok.trim());
                backend.hook_add_new(new com.github.unidbg.arm.backend.ReadHook() {
                    int cnt = 0;
                    @Override public void hook(Backend bk, long address, int size, Object user) {
                        if (cnt++ >= 8) return;
                        try {
                            long pc = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_PC).longValue();
                            long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                            byte[] val = bk.mem_read(address, Math.min(size, 32));
                            System.out.println("[WIN_READ] @0x" + Long.toHexString(address)
                                    + " off=0x" + Long.toHexString(address - addr)
                                    + " size=" + size + " pc=so+0x" + Long.toHexString(pc - base)
                                    + " lr=so+0x" + Long.toHexString(lr - base)
                                    + " val=" + toHex(val, 16) + " '" + readable(val, 24) + "'");
                        } catch (Throwable ignore) { }
                    }
                    @Override public void onAttach(UnHook h) { }
                    @Override public void detach() { }
                }, addr, addr + 64L, "dt-read@" + tok.trim());
                System.out.println("[WIN_READ] armed 0x" + Long.toHexString(addr));
            }
        }

        // 对定位到的 dt 消费调用者 PC 下精确钩子，dump 寄存器与缓冲
        String hookPcs = System.getProperty("win.hook.pc", "");
        if (!hookPcs.isEmpty()) {
            for (String tok : hookPcs.split(",")) {
                final long off = Long.decode(tok.trim());
                final int[] cnt = {0};
                final long flo = Long.decode(System.getProperty("win.filter.lo", "0x0"));
                final long fhi = Long.decode(System.getProperty("win.filter.hi", "0x0"));
                final int minLen = Integer.parseInt(System.getProperty("win.min.len", "0"));
                final boolean inWindow = Boolean.getBoolean("win.pc.inwindow");
                backend.hook_add_new(new CodeHook() {
                    @Override public void hook(Backend bk, long address, int size, Object user) {
                        if ((inWindow && windowBudget <= 0) || cnt[0] >= 300) return;
                        if (minLen > 0) {
                            long x2 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X2).longValue();
                            if (x2 < minLen) return;
                        }
                        if (flo != 0) {
                            long x1 = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X1).longValue();
                            if (x1 < flo || x1 > fhi) return;
                        }
                        cnt[0]++;
                        long lr = bk.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X30).longValue();
                        StringBuilder line = new StringBuilder("[WIN_PC] so+0x" + Long.toHexString(off)
                                + " #" + cnt[0] + " lr=so+0x" + Long.toHexString(lr - base));
                        int[] rr = {unicorn.Arm64Const.UC_ARM64_REG_X0, unicorn.Arm64Const.UC_ARM64_REG_X1,
                                unicorn.Arm64Const.UC_ARM64_REG_X2, unicorn.Arm64Const.UC_ARM64_REG_X3,
                                unicorn.Arm64Const.UC_ARM64_REG_X4, unicorn.Arm64Const.UC_ARM64_REG_X5};
                        for (int k = 0; k < rr.length; k++) {
                            long p = bk.reg_read(rr[k]).longValue();
                            line.append(" x").append(k).append("=0x").append(Long.toHexString(p));
                            if (p >= 0x40000000L && p <= 0x50000000L) {
                                try {
                                    byte[] m = bk.mem_read(p, 32);
                                    line.append("[").append(toHex(m, 12)).append("|")
                                            .append(readable(m, 20)).append("]");
                                } catch (Throwable ignore) { }
                            }
                        }
                        System.out.println(line);
                    }
                    @Override public void onAttach(UnHook h) { }
                    @Override public void detach() { }
                }, base + off, base + off + 4L, "dt-pc@" + tok.trim());
                System.out.println("[WIN_PC] armed so+0x" + Long.toHexString(off));
            }
        }

        final boolean onlyReptg = Boolean.getBoolean("win.only-reptg");
        TaobaoJni.SG_NET_RESP_PROBE = (url, response) -> {
            windows++;
            if (onlyReptg && !url.contains("repTg.json")) return;
            windowBudget = budget;
            DUMP_COUNT.clear();
            Matcher dm = DT_PAT.matcher(response);
            while (dm.find()) {
                String dt = dm.group(1);
                if (dt.length() > 100 && !NEEDLES.contains(dt.substring(0, 24))) {
                    NEEDLES.add(dt.substring(0, 24));
                }
                System.out.println("[WIN_RESP] #" + windows + " dtLen=" + dt.length()
                        + " head=" + dt.substring(0, 24) + " url=" + url.substring(0, Math.min(72, url.length())));
            }
            Matcher cm = CK_PAT.matcher(response);
            if (cm.find()) {
                String ck = cm.group(1);
                if (!NEEDLES.contains(ck)) NEEDLES.add(ck);
                System.out.println("[WIN_RESP] #" + windows + " ck=" + ck);
            }
        };

        Map<String, String> h = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data,
                "7i6b2e2e", t, ctx);
        TaobaoJni.SG_NET_RESP_PROBE = null;
        System.out.println("[WIN_RESULT] miniLen=" + h.get("x-mini-wua").length()
                + " windows=" + windows + " histBuckets=" + PC_HIST.size() + " winHits=" + winHits);
        for (int i = 0; i < FOCUS.length; i++) {
            System.out.println("[WIN_FOCUS] so+0x" + Long.toHexString(FOCUS[i]) + " hits=" + FOCUS_HITS[i]);
        }
        List<Map.Entry<Long, Integer>> top = new ArrayList<>(PC_HIST.entrySet());
        top.sort(Comparator.<Map.Entry<Long, Integer>>comparingInt(Map.Entry::getValue).reversed());
        for (int i = 0; i < Math.min(25, top.size()); i++) {
            System.out.printf("[WIN_TOP] #%02d so+0x%x count=%d%n", i + 1, top.get(i).getKey(), top.get(i).getValue());
        }
    }

    static String readable(byte[] data, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, data.length); i++) {
            byte c = data[i];
            sb.append((c >= 32 && c < 127) ? (char) c : '.');
        }
        return sb.toString();
    }

    static String toHex(byte[] data, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, data.length); i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        return sb.toString();
    }
}

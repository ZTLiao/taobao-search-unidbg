package com.taobao.search.sign;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * 纯服务端 x-sign 生成器：直接执行从 AVMP 现场符号归约得到的直线 PROG 资产。
 *
 * 算法链路（与 tools/xsign/pure_xsign_generator.py 严格一致）：
 *   a1        = utdid&uid&reqbiz-ext&appKey&md5(data)&t&api&v&sid&ttid&deviceId
 *               &lat&lng&extdata&x-features&&&&&&&
 *   appended  = '&' + x-mini-wua + '&&' + x-sgext
 *   c434      = md5(a1 || appended)
 *   x-sign    = PROG(input) + OUT 填槽 + XTMPL
 *
 * PROG 资产由 tools/xsign/avmp_prog_extract.py 从同 JVM、固定熵的 A/B 设备 trace
 * 做符号切片与设备 GPR 对齐后抽取；资产内自带 signtab(TBL)、输出槽(OUT)和
 * 模板(XTMPL)，因此执行期不调用 libsgmain，也不依赖设备现场。
 *
 * 注意：PROG 是特定静态态（固定设备态/计数/sgext 形态）的常量折叠结果；
 * 静态态变化时须重新抽取对应资产，否则签出的 x-sign 不会被网关认可。
 */
@Component
public class XsignProgSigner {

    private static final Logger log = LoggerFactory.getLogger(XsignProgSigner.class);
    private static final long MASK64 = 0xFFFFFFFFFFFFFFFFL;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Value("${login.xsign.prog:target/xsign-prog-full16.json}")
    private String progPath;

    @Value("${login.xsign.prog.enabled:true}")
    private boolean enabled;

    private volatile Asset asset;

    public boolean isEnabled() {
        return enabled;
    }

    public String assetPath() {
        return progPath;
    }

    /** 读取并缓存 PROG 资产；signature_ready!=true 时拒绝签发。 */
    public synchronized Asset asset() {
        if (asset != null) return asset;
        File f = new File(progPath);
        if (!f.isFile()) {
            throw new IllegalStateException("PROG 资产不存在: " + f.getAbsolutePath());
        }
        try {
            JsonNode root = MAPPER.readTree(f);
            if (!root.path("signature_ready").asBoolean(false)) {
                throw new IllegalStateException("PROG 资产尚未闭环 signature_ready=false: " + progPath
                        + " reason=" + root.path("reason").asText());
            }
            Asset a = new Asset();
            a.inputMode = root.path("input_mode").asText("digest_input");
            a.inputLen = root.path("input_len").asInt(0);
            a.expectedAppendedSha256 = root.path("expected_appended_sha256").asText("");
            a.expectedT = root.path("expected_t").asLong(0L);
            a.tblBase = parseLong(root.path("tbl_base").asText("0x41fd4000"));
            String tblHex = root.path("tbl").asText("");
            a.tbl = hex(tblHex);
            a.xtmpl = root.path("xtmpl").asText("");
            JsonNode prog = root.path("prog");
            a.prog = new ArrayList<Step>(prog.size());
            for (JsonNode n : prog) {
                Step s = new Step();
                s.op = n.path("op").asText();
                s.width = n.path("width").asInt(64);
                JsonNode args = n.path("args");
                for (JsonNode arg : args) {
                    s.args.add(arg);
                }
                a.prog.add(s);
            }
            JsonNode out = root.path("out");
            for (JsonNode e : out) {
                int node = e.get(0).asInt();
                int byteIndex = e.size() >= 3 ? e.get(1).asInt() : 0;
                int signIndex = e.size() >= 3 ? e.get(2).asInt() : e.get(1).asInt();
                a.out.add(new Out(node, byteIndex, signIndex));
            }
            a.stepCount = a.prog.size();
            asset = a;
            log.info("PROG 资产就绪 path={} steps={} inputs={} mode={} out={}",
                    progPath, a.stepCount, countInputs(a), a.inputMode, a.out.size());
            return a;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("加载 PROG 资产失败: " + progPath, e);
        }
    }

    private static int countInputs(Asset a) {
        int n = 0;
        for (Step s : a.prog) if ("in".equals(s.op)) n++;
        return n;
    }

    /** 计算 c434 = md5(a1 || '&' + x-mini-wua + '&&' + x-sgext)。 */
    public static byte[] c434(String a1, String xMiniWua, String xSgext) {
        String appended = "&" + nvl(xMiniWua) + "&&" + nvl(xSgext);
        return md5((nvl(a1) + appended).getBytes(StandardCharsets.UTF_8));
    }

    /** 按 PROG 资产生成完整 102 字符 x-sign（不做 t 校验，供离线校验使用）。 */
    public String sign(String a1, String xMiniWua, String xSgext) {
        return sign(a1, xMiniWua, xSgext, 0L);
    }

    /**
     * 按 PROG 资产生成完整 102 字符 x-sign，并执行文章同源约束校验：
     *   APPENDED = '&' + x-mini-wua + '&&' + x-sgext 决定 c434 与静态 90 字符；
     *   x-sgext 内含时间戳/加密 nonce，必须与 a1 的 t 同一次签名、同源生成。
     * 任一守卫失败即快速报错，杜绝静默签发必被网关 ILEGAL 拒绝的过期头组合。
     */
    public String sign(String a1, String xMiniWua, String xSgext, long t) {
        Asset a = asset();
        String appended = "&" + nvl(xMiniWua) + "&&" + nvl(xSgext);
        byte[] digestInput = (nvl(a1) + appended).getBytes(StandardCharsets.UTF_8);
        byte[] c434 = md5(digestInput);
        boolean c434Mode = !"digest_input".equals(a.inputMode);
        int actualInputLen = c434Mode ? c434.length : digestInput.length;
        if (a.inputLen > 0 && actualInputLen != a.inputLen) {
            throw new IllegalStateException("PROG 输入长度不匹配: expected=" + a.inputLen
                    + " actual=" + actualInputLen + " mode=" + a.inputMode
                    + " asset=" + progPath
                    + " (检查 a1 前缀/utdid/APPENDED 是否与抽取现场一致)");
        }
        if (a.expectedAppendedSha256 != null && !a.expectedAppendedSha256.isEmpty()) {
            String actual = sha256Hex(appended.getBytes(StandardCharsets.UTF_8));
            if (!a.expectedAppendedSha256.equalsIgnoreCase(actual)) {
                throw new IllegalStateException("APPENDED 与 PROG 提取现场不一致: expected="
                        + a.expectedAppendedSha256 + " actual=" + actual + " asset=" + progPath
                        + " (x-mini-wua 或 x-sgext 漂移；两者必须与 c434 同一次签名)");
            }
        }
        if (a.expectedT > 0L && t > 0L && t != a.expectedT) {
            throw new IllegalStateException("请求 t 与 PROG 提取现场的 x-sgext 时间戳不匹配: expected="
                    + a.expectedT + " actual=" + t + " asset=" + progPath
                    + " (冻结 x-sgext 不能配不同 t；须按同一 t 重新抽取 PROG)");
        }
        byte[] inp = c434Mode ? c434 : digestInput;

        long[] vals = new long[a.prog.size()];
        for (int i = 0; i < a.prog.size(); i++) {
            Step s = a.prog.get(i);
            vals[i] = evalStep(s, vals, c434, inp, a.tbl, a.tblBase);
        }
        char[] chars = a.xtmpl.toCharArray();
        for (Out o : a.out) {
            if (o.node < 0 || o.node >= vals.length) {
                throw new IllegalStateException("OUT 节点越界: " + o.node);
            }
            if (o.signIndex < 0 || o.signIndex >= chars.length) {
                throw new IllegalStateException("OUT 槽越界: " + o.signIndex);
            }
            chars[o.signIndex] = (char) ((vals[o.node] >>> (8 * o.byteIndex)) & 0xFFL);
        }
        return new String(chars);
    }

    /** 与 tools/xsign/pure_xsign_generator.py::eval_step 逐条等价。 */
    private static long evalStep(Step s, long[] vals, byte[] c434, byte[] inp,
                                 byte[] tbl, long tblBase) {
        long mask = s.width == 32 ? 0xFFFFFFFFL : MASK64;
        int bits = s.width;
        List<JsonNode> args = s.args;
        switch (s.op) {
            case "in": {
                JsonNode a = arg(args, 0);
                if (a.isObject() && a.has("in")) {
                    int idx = a.path("in").asInt();
                    int size = a.path("size").asInt(1);
                    return readLe(inp, idx, size);
                }
                int idx = (int) resolve(a, vals);
                return idx >= 0 && idx < inp.length ? inp[idx] & 0xFFL : 0L;
            }
            case "memld": {
                long addr = resolve(arg(args, 0), vals) - tblBase;
                int size = args.size() > 1 ? (int) resolve(arg(args, 1), vals) : 8;
                if (addr < 0 || addr + size > tbl.length) return 0L;
                return readLe(tbl, (int) addr, size);
            }
            case "extract": {
                long x = resolve(arg(args, 0), vals) & mask;
                long lsb = resolve(arg(args, 1), vals);
                long w = resolve(arg(args, 2), vals);
                return (x >>> lsb) & (w >= 64 ? MASK64 : ((1L << w) - 1L));
            }
            case "combine": {
                JsonNode shNode = arg(args, 1);
                long sh = shNode.isObject() ? shNode.path("shift").asLong()
                        : resolve(shNode, vals);
                long av = resolve(arg(args, 0), vals);
                long bv = resolve(arg(args, 2), vals);
                long low = sh >= 64 ? av : (av & ((1L << sh) - 1L));
                return low | (bv << sh);
            }
            case "add":
                return (resolve(arg(args, 0), vals) + resolve(arg(args, 1), vals)) & mask;
            case "sub":
                return (resolve(arg(args, 0), vals) - resolve(arg(args, 1), vals)) & mask;
            case "and":
                return (resolve(arg(args, 0), vals) & resolve(arg(args, 1), vals)) & mask;
            case "orr":
                return (resolve(arg(args, 0), vals) | resolve(arg(args, 1), vals)) & mask;
            case "eor":
                return (resolve(arg(args, 0), vals) ^ resolve(arg(args, 1), vals)) & mask;
            case "lsl": {
                long sh = resolve(arg(args, 1), vals) & (bits - 1);
                return ((resolve(arg(args, 0), vals) & mask) << sh) & mask;
            }
            case "lsr": {
                long sh = resolve(arg(args, 1), vals) & (bits - 1);
                return (resolve(arg(args, 0), vals) & mask) >>> sh;
            }
            case "ror": {
                long x = resolve(arg(args, 0), vals) & mask;
                int r = (int) (resolve(arg(args, 1), vals) & (bits - 1));
                return r == 0 ? x : ((x >>> r) | (x << (bits - r))) & mask;
            }
            case "mul":
                return resolve(arg(args, 0), vals) * resolve(arg(args, 1), vals);
            case "udiv": {
                long b = resolve(arg(args, 1), vals);
                return b == 0 ? 0L : Long.divideUnsigned(resolve(arg(args, 0), vals), b);
            }
            case "sdiv": {
                long b = resolve(arg(args, 1), vals);
                return b == 0 ? 0L : resolve(arg(args, 0), vals) / b;
            }
            case "mvn":
                return ~resolve(arg(args, 0), vals);
            case "sxtb":
                return signExtend(resolve(arg(args, 0), vals), 8);
            case "sxth":
                return signExtend(resolve(arg(args, 0), vals), 16);
            case "sxtw":
                return signExtend(resolve(arg(args, 0), vals), 32);
            case "uxtb":
                return resolve(arg(args, 0), vals) & 0xFFL;
            case "uxth":
                return resolve(arg(args, 0), vals) & 0xFFFFL;
            case "asr": {
                long v = resolve(arg(args, 0), vals);
                int sh = (int) (resolve(arg(args, 1), vals) & 63);
                return ((v >> sh) | (sh == 0 ? 0L : (~0L << (64 - sh))));
            }
            case "eon":
                return resolve(arg(args, 0), vals) & ~resolve(arg(args, 1), vals);
            case "bic":
                return resolve(arg(args, 0), vals) & ~resolve(arg(args, 1), vals);
            case "orn":
                return resolve(arg(args, 0), vals) | ~resolve(arg(args, 1), vals);
            case "neg":
                return -resolve(arg(args, 0), vals);
            default:
                throw new IllegalStateException("不支持的 PROG op: " + s.op);
        }
    }

    private static JsonNode arg(List<JsonNode> args, int i) {
        return i < args.size() ? args.get(i) : null;
    }

    private static long resolve(JsonNode arg, long[] vals) {
        if (arg == null || arg.isNull()) return 0L;
        if (arg.isObject() && arg.has("v")) return vals[arg.path("v").asInt()];
        if (arg.isTextual()) {
            String t = arg.asText();
            if (t.startsWith("v")) return vals[Integer.parseInt(t.substring(1))];
            return parseLong(t);
        }
        if (arg.isArray() && arg.size() == 1) return vals[arg.get(0).asInt()];
        return arg.asLong();
    }

    private static long readLe(byte[] buf, int off, int size) {
        long v = 0;
        for (int i = 0; i < size; i++) {
            int idx = off + i;
            if (idx >= 0 && idx < buf.length) {
                v |= (buf[idx] & 0xFFL) << (8 * i);
            }
        }
        return v;
    }

    private static long signExtend(long v, int width) {
        long mask = (1L << width) - 1L;
        v &= mask;
        long sign = 1L << (width - 1);
        return (v & sign) != 0 ? v - (1L << width) : v;
    }

    private static long parseLong(String s) {
        String t = s.trim();
        if (t.startsWith("0x") || t.startsWith("0X")) return Long.parseUnsignedLong(t.substring(2), 16);
        return Long.parseLong(t);
    }

    private static byte[] hex(String s) {
        String t = s.replace(" ", "").replace("\n", "");
        byte[] out = new byte[t.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(t.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static byte[] md5(byte[] b) {
        try {
            return MessageDigest.getInstance("MD5").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException("MD5 不可用", e);
        }
    }

    private static String sha256Hex(byte[] b) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(b);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte x : d) sb.append(String.format("%02x", x & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    private static String nvl(String s) {
        return s == null ? "" : s;
    }

    public static final class Asset {
        public String inputMode;
        public int inputLen;
        public String expectedAppendedSha256;
        public long expectedT;
        public long tblBase;
        public byte[] tbl;
        public String xtmpl;
        public List<Step> prog;
        public List<Out> out = new ArrayList<Out>();
        public int stepCount;
    }

    public static final class Step {
        public String op;
        public int width = 64;
        public final List<JsonNode> args = new ArrayList<JsonNode>();
    }

    public static final class Out {
        public final int node;
        public final int byteIndex;
        public final int signIndex;

        public Out(int node, int byteIndex, int signIndex) {
            this.node = node;
            this.byteIndex = byteIndex;
            this.signIndex = signIndex;
        }
    }
}

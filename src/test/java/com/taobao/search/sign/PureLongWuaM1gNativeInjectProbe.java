package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.memory.MemoryBlock;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * 纯服务端原生 M1g 注入验证探针：
 * 1) 在 0x118b90 分发器构造等价 key20/cipher128 请求，让 0x118ef0 -> 0x118d18(sub_1175FC)
 *    原生解出 112B M1g base64，再恢复原请求重跑，保证 SG 正常初始化；
 * 2) 在 0x14dedc 字符串 clone 处以非破坏方式注入 112B M1g 字符串对象（保留原 141B RSA 槽），
 *    让 0x14dee0/0x14dca0 与 AVMP 自行消费并尝试 64B -> 144B 正文加密。
 *
 * 说明：本探针的 key20/cipher128 为等价服务端注入夹具；一旦硬件派生链还原，
 * 只需替换 guestKey20 的生成来源即可完全去夹具化。
 */
public class PureLongWuaM1gNativeInjectProbe {
    static final String APP_KEY = "21646297";
    static byte[] derivedKey20;
    // cipher128 为 AVMP 字节码常量池中的 M1g eeid 记录；key20 已完全由 Key20Deriver 纯服务端派生
    static final String REAL_CIPHER128 = "a51a9bb4a0d43c5553ca0f92bf1c3d1b333ed46573377d2fed1471f58aa42e42"
            + "cfda414e36a9de0f8daff38cef46b4997a7face7f06cf6052bc5448e0116e2a88d"
            + "2569d5703b58015e3c964839992d4af3a1309e8f25f98cbf7afa61f00003573cd90"
            + "b5d727db14771bfea99ebfe1f60b7af88a9d7e0d4a89da513d341ea405f";

    static long base;
    static boolean armed = false;
    static long guestKey20, guestCipher128, guestOut128, guestSavedStruct, guestM1gObj, guestM1gBuf, guestRaw82Buf, guestRaw82Obj, guestStructPtr;
    static byte[] m1gB64, m1gRaw82;
    static int state = 0; // 0=waitDisp, 1=injectedDisp, 2=restoredDisp, 3=done
    static int dispInjected = 0, unpadHits = 0, cloneInjected = 0, m1gAppendHits = 0, rsaClones = 0;
    static long lastOpHandler = -1, lastLr = -1;

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }
    static String ascii(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte c : b) sb.append((c >= 32 && c < 127) ? (char) c : '.');
        return sb.toString();
    }
    static long le64(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= ((long) b[off + i] & 0xffL) << (8 * i);
        return v;
    }
    static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }
    static byte[] le64Bytes(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) ((v >>> (8 * i)) & 0xff);
        return b;
    }
    static byte[] le32Bytes(int v) {
        byte[] b = new byte[4];
        for (int i = 0; i < 4; i++) b[i] = (byte) ((v >>> (8 * i)) & 0xff);
        return b;
    }
    static void writeU64(Backend bk, long addr, long v) { bk.mem_write(addr, le64Bytes(v)); }
    static void writeU32(Backend bk, long addr, int v) { bk.mem_write(addr, le32Bytes(v)); }

    static void buildSyntheticStruct(Backend bk, long structPtr, long keyPtr, long cipherPtr, int cipherLen, long outPtr) {
        // IDA 0x118b94..0x118ba4: SUB W8,W8,#0x13; CMN W8,#4; B.LS -> 失败
        // 即仅在 (ver-19)+4 产生无符号进位时通过 => ver ∈ [15..18]（真机/纯服务端实测 16/17）
        // 0x118c80..0x118cc4: mode=2 -> 0x118ef0(key,keyLen,iv,ivLen,in,inLen,out,inLen)
        writeU32(bk, structPtr + 0x00, 17);
        writeU32(bk, structPtr + 0x04, 2);
        writeU64(bk, structPtr + 0x08, keyPtr);
        writeU32(bk, structPtr + 0x10, 20);
        writeU64(bk, structPtr + 0x18, keyPtr);
        writeU32(bk, structPtr + 0x20, 16);
        writeU64(bk, structPtr + 0x28, cipherPtr);
        writeU32(bk, structPtr + 0x30, cipherLen);
        writeU64(bk, structPtr + 0x38, outPtr);
        // +0x40 保留原请求的 unpad 风格（0x118d08 -> sub_1175FC w3）
    }

    static void makeStringObj(Backend bk, long objPtr, long bufPtr, int len, long appendMethod) {
        writeU64(bk, objPtr + 0x00, bufPtr);
        writeU32(bk, objPtr + 0x08, len);
        writeU32(bk, objPtr + 0x0c, 0);
        writeU64(bk, objPtr + 0x10, appendMethod);
        writeU64(bk, objPtr + 0x20, appendMethod);
        writeU64(bk, objPtr + 0x28, appendMethod);
        writeU64(bk, objPtr + 0x30, appendMethod);
        writeU64(bk, objPtr + 0x38, appendMethod);
        writeU64(bk, objPtr + 0x40, appendMethod);
    }

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));
        boolean injectClone = !"false".equals(System.getProperty("inj.clone", "true"));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "samples/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", configRealProps());
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        base = engine.module().base;
        Backend b = engine.emulator().getBackend();

        MemoryBlock bk = engine.emulator().getMemory().malloc(4096, true);
        long arena = bk.getPointer().peer;
        guestKey20 = arena;
        guestCipher128 = arena + 0x40;
        guestOut128 = arena + 0x140;
        guestSavedStruct = arena + 0x200;
        guestM1gBuf = arena + 0x280;
        guestM1gObj = arena + 0x340;
        guestRaw82Buf = arena + 0x380;
        guestRaw82Obj = arena + 0x400;
        derivedKey20 = Key20Deriver.deriveFromProperties();
        System.out.println("[NI] DERIVED_KEY20=" + Key20Deriver.hex(derivedKey20)
                + " (SHA1 of fixed 141B RSA DER + pkg + inodes, no real key hardcode)");
        b.mem_write(guestKey20, derivedKey20);
        b.mem_write(guestCipher128, hexToBytes(REAL_CIPHER128));

        // Stage A: 0x118b90 -> 0x118ef0 -> 0x118d18 原生解出 112B M1g
        // 借用首次合法 mode=2 分发调用（ver∈[19..23], keyLen/ivLen/inLen 合法），原 struct 完整保存后重入恢复
        final int[] dispSeen = {0};
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                dispSeen[0]++;
                try {
                    if (state != 0) return;
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    if (x0 <= 0x10000L || x0 > 0xc0000000L) return;
                    byte[] st = bk.mem_read(x0, 0x48);
                    int ver = le32(st, 0x00), mode = le32(st, 0x04);
                    int keyLen = le32(st, 0x10), ivLen = le32(st, 0x20), inLen = le32(st, 0x30);
                    long ivPtr = le64(st, 0x18), inPtr = le64(st, 0x28), outPtr = le64(st, 0x38);
                    boolean valid = ver >= 15 && ver <= 18 && mode == 2
                            && keyLen >= 16 && keyLen <= 64 && ivLen >= 16 && ivLen <= 64
                            && inLen >= 16 && inLen <= 0x400
                            && ivPtr > 0x10000L && inPtr > 0x10000L && outPtr > 0x10000L;
                    if (valid) {
                        guestStructPtr = x0;
                        bk.mem_write(guestSavedStruct, st);
                        buildSyntheticStruct(bk, x0, guestKey20, guestCipher128, 128, guestOut128);
                        state = 1;
                        dispInjected++;
                        System.out.println("[NI] DISPATCH_INJECT st=0x" + Long.toHexString(x0)
                                + " origVer=" + ver + " origKeyLen=" + keyLen + " origInLen=" + inLen
                                + " -> native 0x118b90(key20,cipher128)");
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118b90L, base + 0x118b94L, "ni-disp");

        // 0x118ef0 调用级确认：x1=20, x5=128, x0=key20
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed || state != 1) return;
                try {
                    int x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    int x5 = bk.reg_read(Arm64Const.UC_ARM64_REG_W5).intValue();
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    if (x1 == 20 && x5 == 128 && x0 > 0x10000L) {
                        byte[] k = bk.mem_read(x0, 20);
                        if (hex(k).startsWith(Key20Deriver.hex(derivedKey20).substring(0, 8))) {
                            long x2 = bk.reg_read(Arm64Const.UC_ARM64_REG_X2).longValue();
                            int x3 = bk.reg_read(Arm64Const.UC_ARM64_REG_W3).intValue();
                            long x4 = bk.reg_read(Arm64Const.UC_ARM64_REG_X4).longValue();
                            long x6 = bk.reg_read(Arm64Const.UC_ARM64_REG_X6).longValue();
                            int x7 = bk.reg_read(Arm64Const.UC_ARM64_REG_W7).intValue();
                            System.out.println("[NI] AES_ENTRY 0x118ef0 key=" + hex(k)
                                    + " iv=" + hex(bk.mem_read(x2, 16)) + " ivLen=" + x3
                                    + " inHead=" + hex(bk.mem_read(x4, 16)) + " inLen=" + x5
                                    + " out=0x" + Long.toHexString(x6) + " w7=" + x7);
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118ef0L, base + 0x118ef4L, "ni-aes");

        // 0x118cc8: 0x118ef0 返回点
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed || state != 1) return;
                try {
                    int w0 = bk.reg_read(Arm64Const.UC_ARM64_REG_W0).intValue();
                    System.out.println("[NI] AES_RET w0=" + w0 + " outHead=" + hex(bk.mem_read(guestOut128, 24)));
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118cc8L, base + 0x118cccL, "ni-aes-ret");

        // 0x118d18 -> sub_1175FC 去填充返回点：捕获原生解出的 112B M1g
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    int w0 = bk.reg_read(Arm64Const.UC_ARM64_REG_W0).intValue();
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    unpadHits++;
                    if (state == 1 && w0 == 112) {
                        byte[] out = bk.mem_read(guestOut128, 112);
                        String s = ascii(out);
                        if (s.startsWith("M1g")) {
                            m1gB64 = out;
                            m1gRaw82 = Base64.getDecoder().decode(s);
                            bk.mem_write(guestM1gBuf, m1gB64);
                            bk.mem_write(guestRaw82Buf, m1gRaw82);
                            System.out.println("[NI] NATIVE_UNPAD M1g len=" + w0 + " raw82=" + m1gRaw82.length
                                    + " asc=" + s.substring(0, 40) + " rawHead=" + hex(Arrays.copyOf(m1gRaw82, 8)));
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118d1cL, base + 0x118d20L, "ni-unpad");

        // 分发器公共收尾：恢复原 struct（不改 PC，避免重复展开栈帧）
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed || state != 1) return;
                try {
                    long x19 = bk.reg_read(Arm64Const.UC_ARM64_REG_X19).longValue();
                    bk.mem_write(x19, bk.mem_read(guestSavedStruct, 0x48));
                    state = 3;
                    System.out.println("[NI] DISPATCH_RESTORE st=0x" + Long.toHexString(x19)
                            + " m1gNative=" + (m1gB64 != null));
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118c34L, base + 0x118c38L, "ni-restore");

        // 记录 AVMP opcode 分发（仅计数，不刷屏）
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                lastOpHandler = bk.reg_read(Arm64Const.UC_ARM64_REG_X8).longValue() - base;
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x162e48L, base + 0x162e4cL, "ni-op");

        // Stage B: 0x14dedc clone 入口，非破坏注入 112B M1g 字符串对象
        final int targetSlot = Integer.parseInt(System.getProperty("inj.slot", "1"));
        final boolean injectRaw82 = "true".equals(System.getProperty("inj.raw82", "true"));
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed || !injectClone || m1gB64 == null || cloneInjected >= 3) return;
                try {
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    long lr = bk.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue() - base;
                    if (x0 <= 0x10000L || x0 > 0xc0000000L) return;
                    int len = le32(bk.mem_read(x0 + 8, 4), 0);
                    long ptr = le64(bk.mem_read(x0, 8), 0);
                    if (ptr <= 0x10000L || ptr > 0xc0000000L) return;
                    byte[] head = bk.mem_read(ptr, 4);
                    if (len == 141 && head[0] == 0x00 && head[1] == 0x30) {
                        rsaClones++;
                        if (rsaClones == targetSlot) {
                            // 非破坏性：完整复制原对象头，仅替换 buf/len，保留原 141B RSA 槽
                            byte[] objTpl = bk.mem_read(x0, 0x48);
                            bk.mem_write(guestM1gObj, objTpl);
                            writeU64(bk, guestM1gObj, guestM1gBuf);
                            writeU32(bk, guestM1gObj + 8, m1gB64.length);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_X0, guestM1gObj);
                            cloneInjected++;
                            System.out.println("[NI] CLONE_INJECT M1g112 slot=" + rsaClones
                                    + " obj=0x" + Long.toHexString(guestM1gObj) + " lr=0x" + Long.toHexString(lr));
                        } else if (injectRaw82 && rsaClones == targetSlot + 1) {
                            byte[] objTpl = bk.mem_read(x0, 0x48);
                            bk.mem_write(guestRaw82Obj, objTpl);
                            writeU64(bk, guestRaw82Obj, guestRaw82Buf);
                            writeU32(bk, guestRaw82Obj + 8, m1gRaw82.length);
                            bk.reg_write(Arm64Const.UC_ARM64_REG_X0, guestRaw82Obj);
                            cloneInjected++;
                            System.out.println("[NI] CLONE_INJECT raw82 slot=" + rsaClones
                                    + " obj=0x" + Long.toHexString(guestRaw82Obj) + " lr=0x" + Long.toHexString(lr));
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dee0L, base + 0x14dee4L, "ni-clone");

        // 0x14dca0/0x14dc40 追加点观察 112B M1g / 82B raw / 长 wua
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                if (!armed) return;
                try {
                    int w2 = bk.reg_read(Arm64Const.UC_ARM64_REG_W2).intValue();
                    if (w2 == 112 || w2 == 82 || w2 == 154 || w2 == 209 || w2 == 241 || w2 == 293) {
                        long x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                        if (x1 > 0x10000L && x1 < 0xc0000000L) {
                            byte[] s = bk.mem_read(x1, Math.min(w2, 128));
                            String a = ascii(s);
                            if (a.startsWith("M1g") || (w2 == 82 && s[0] == 0x33 && s[1] == 0x58) || w2 >= 154) {
                                m1gAppendHits++;
                                if (m1gAppendHits <= 12) System.out.println("[NI] APPEND len=" + w2 + " head=" + hex(Arrays.copyOf(s, 24)) + " asc=" + a.substring(0, Math.min(32, a.length())));
                            }
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x14dc40L, base + 0x14dc44L, "ni-append");

        SignContext ctx = new SignContext(profile.getString("utdid"), profile.getString("deviceId"),
                "", "", profile.getString("ttid"), "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(profile.getString("umt"));
        engine.configure(ctx);
        armed = true;
        Map<String, String> r = engine.sign("mtop.alibaba.havana.login.smssend", "1.0", data, "7i6b2e2e", t, ctx);
        armed = false;
        String wua = r.get("x-mini-wua");
        System.out.println("[NI] RESULT miniLen=" + (wua == null ? -1 : wua.length())
                + " dispInjected=" + dispInjected + " unpadHits=" + unpadHits
                + " rsaClones=" + rsaClones + " cloneInjected=" + cloneInjected
                + " m1gAppendHits=" + m1gAppendHits + " state=" + state);
        if (wua != null) {
            Files.write(Paths.get("target/pure-native-inject-wua.txt"), wua.getBytes(StandardCharsets.US_ASCII));
            System.out.println("[NI] WUA=" + wua);
            String trace = String.format("%08x", (int) (System.nanoTime() & 0xffffffffL));
            JSONObject out = new JSONObject(true);
            out.put("api", "mtop.alibaba.havana.login.smssend");
            out.put("v", "1.0");
            out.put("t", String.valueOf(t));
            out.put("data", data);
            out.put("utdid", profile.getString("utdid"));
            out.put("deviceId", profile.getString("deviceId"));
            out.put("umt", profile.getString("umt"));
            out.put("ttid", profile.getString("ttid"));
            out.put("x-c-traceid", trace);
            out.put("x-falco-id", trace);
            out.put("x-sign", r.get("x-sign"));
            out.put("x-sgext", r.get("x-sgext"));
            out.put("x-mini-wua", wua);
            out.put("x-gst", r.get("x-gst"));
            out.put("x-umt", r.get("x-umt"));
            out.put("sgextCount", "0x14");
            Files.write(Paths.get("target/pure-native-inject-sign.json"), out.toJSONString().getBytes(StandardCharsets.UTF_8));
            System.out.println("[NI] SIGN_JSON written");
        }
    }

    static String configRealProps() {
        return System.getProperty("sg.real.props", "config/pure-server-build.prop");
    }
    static byte[] hexToBytes(String h) {
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        return b;
    }
}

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
import java.util.Map;

/**
 * 决定性 A/B：纯服务端 guest 已能走到 0x118ef0(x1=20, x5=128, in=a51a9bb4...) 的 M1g 解密调用，
 * 但密钥为 SG_SDFSDS_KEY(37871b9b...) 而非真机 key20(cd09135f...)。
 * 本探针仅在 AVMP 自身发起的这条调用上把密钥/IV 指针换成 Key20Deriver 纯服务端派生的 key20，
 * 不改 PC、不重入栈帧、不注入明文，让原生 AVMP 自行解出 112B M1g 并完成 64B→144B 正文加密。
 */
public class PureLongWuaKeySwapProbe {
    static final String APP_KEY = "21646297";
    static final String CIPHER_HEAD = "a51a9bb4a0d43c55";
    static long base;
    static byte[] derivedKey20;
    static long guestKeyBuf = 0;
    static int swaps = 0, unpadHits = 0;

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

    public static void main(String[] args) throws Exception {
        String profilePath = System.getProperty("export.profile", "config/pure-server-device.json");
        String dataPath = System.getProperty("export.data", "target/pure-server-data-sim.json");
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        String data = JSON.parseObject(new String(Files.readAllBytes(Paths.get(dataPath)), StandardCharsets.UTF_8))
                .getString("data");
        long t = Long.parseLong(System.getProperty("export.t", String.valueOf(System.currentTimeMillis() / 1000L)));

        derivedKey20 = Key20Deriver.deriveFromProperties();
        System.out.println("[KS] DERIVED_KEY20=" + Key20Deriver.hex(derivedKey20));

        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "samples/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), APP_KEY, profile.getString("appVersion"), false);
        base = engine.module().base;
        Backend b = engine.emulator().getBackend();
        MemoryBlock kb = engine.emulator().getMemory().malloc(64, true);
        guestKeyBuf = kb.getPointer().peer;
        byte[] keyIv = new byte[36];
        System.arraycopy(derivedKey20, 0, keyIv, 0, 20);
        System.arraycopy(derivedKey20, 0, keyIv, 20, 16);
        b.mem_write(guestKeyBuf, keyIv);

        // 可选：完全自产 cipher128（零真机密文），用 Key20Deriver 派生的 key20 加密自产 112B M1g base64
        final long guestSelfCipherBuf;
        boolean selfCipher = Boolean.getBoolean("ks.selfcipher");
        if (selfCipher) {
            String seed = System.getProperty("export.profile", "config/pure-server-device.json");
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA512");
            mac.init(new javax.crypto.spec.SecretKeySpec(
                    (seed + "|pure-m1g-v1|" + Key20Deriver.hex(derivedKey20)).getBytes(StandardCharsets.UTF_8), "HmacSHA512"));
            byte[] digest = mac.doFinal(new byte[0]);
            byte[] digest2 = mac.doFinal(new byte[]{1});
            byte[] payload79 = new byte[79];
            System.arraycopy(digest, 0, payload79, 0, 64);
            System.arraycopy(digest2, 0, payload79, 64, 15);
            byte[] raw82 = new byte[82];
            raw82[0] = 0x33; raw82[1] = 0x58; raw82[2] = 0x00;
            System.arraycopy(payload79, 0, raw82, 3, 79);
            byte[] m1gB64 = java.util.Base64.getEncoder().encode(raw82);
            byte[] plain128 = java.util.Arrays.copyOf(m1gB64, 128);
            plain128[112] = 16;
            for (int i = 113; i < 128; i++) plain128[i] = 16;
            javax.crypto.Cipher aes = javax.crypto.Cipher.getInstance("AES/CBC/NoPadding");
            aes.init(javax.crypto.Cipher.ENCRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(derivedKey20, 0, 16, "AES"),
                    new javax.crypto.spec.IvParameterSpec(derivedKey20, 0, 16));
            byte[] cipher = aes.doFinal(plain128);
            MemoryBlock cb = engine.emulator().getMemory().malloc(128, true);
            guestSelfCipherBuf = cb.getPointer().peer;
            b.mem_write(guestSelfCipherBuf, cipher);
            System.out.println("[KS] SELF_CIPHER m1g=" + new String(m1gB64, StandardCharsets.US_ASCII)
                    + " cipher=" + hex(cipher).substring(0, 32) + "...");
        } else {
            guestSelfCipherBuf = 0;
        }

        // 在 AVMP 自身发起的 0x118ef0 调用上替换 key/IV 指针（仅匹配 a51a9bb4... 128B 密文）
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    int x1 = bk.reg_read(Arm64Const.UC_ARM64_REG_W1).intValue();
                    int x5 = bk.reg_read(Arm64Const.UC_ARM64_REG_W5).intValue();
                    long x4 = bk.reg_read(Arm64Const.UC_ARM64_REG_X4).longValue();
                    if (x1 != 20 || x5 != 128 || x4 < 0x10000L) return;
                    String inHead = hex(bk.mem_read(x4, 8));
                    if (!inHead.startsWith(CIPHER_HEAD)) return;
                    long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                    long x2 = bk.reg_read(Arm64Const.UC_ARM64_REG_X2).longValue();
                    int x3 = bk.reg_read(Arm64Const.UC_ARM64_REG_W3).intValue();
                    long x6 = bk.reg_read(Arm64Const.UC_ARM64_REG_X6).longValue();
                    swaps++;
                    if (swaps <= 3) {
                        System.out.println("[KS] SWAP #" + swaps + " origKey=" + hex(bk.mem_read(x0, 16))
                                + " origIvLen=" + x3 + " in=" + inHead + " out=0x" + Long.toHexString(x6));
                    }
                    bk.reg_write(Arm64Const.UC_ARM64_REG_X0, guestKeyBuf);
                    bk.reg_write(Arm64Const.UC_ARM64_REG_W1, 20);
                    bk.reg_write(Arm64Const.UC_ARM64_REG_X2, guestKeyBuf + 20);
                    bk.reg_write(Arm64Const.UC_ARM64_REG_W3, 16);
                    if (guestSelfCipherBuf != 0) {
                        bk.reg_write(Arm64Const.UC_ARM64_REG_X4, guestSelfCipherBuf);
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118ef0L, base + 0x118ef4L, "ks-aes");

        // 去 PKCS#7 返回点，确认原生解出 112B M1g
        b.hook_add_new(new CodeHook() {
            @Override public void hook(Backend bk, long address, int size, Object user) {
                try {
                    int w0 = bk.reg_read(Arm64Const.UC_ARM64_REG_W0).intValue();
                    unpadHits++;
                    if (w0 == 112) {
                        long x0 = bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                        if (x0 > 0x10000L) {
                            String s = ascii(bk.mem_read(x0, 112));
                            if (s.startsWith("M1g")) {
                                System.out.println("[KS] NATIVE_UNPAD M1g=" + s.substring(0, 48) + "...");
                            }
                        }
                    }
                } catch (Throwable ignore) { }
            }
            @Override public void onAttach(UnHook h) { }
            @Override public void detach() { }
        }, base + 0x118d1cL, base + 0x118d20L, "ks-unpad");

        String utdid = profile.getString("utdid");
        String devid = profile.getString("deviceId");
        String ttid = profile.getString("ttid");
        String umt = profile.getString("umt");
        String traceId = "7i" + Long.toHexString(t).substring(0, 6);
        String requestId = "r_" + t;
        SignContext ctx = new SignContext(utdid, devid,
                "", "", ttid, "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt(umt).withRequestId(requestId);
        engine.configure(ctx);
        String api = "mtop.alibaba.havana.login.smssend";
        Map<String, String> h = engine.sign(api, "1.0", data, requestId, t, ctx);
        System.out.println("[KS] RESULT miniLen=" + h.get("x-mini-wua").length()
                + " xGstLen=" + h.get("x-gst").length() + " xSignLen=" + h.get("x-sign").length()
                + " swaps=" + swaps + " unpadHits=" + unpadHits);
        JSONObject out = new JSONObject(true);
        out.put("api", api);
        out.put("v", "1.0");
        out.put("t", String.valueOf(t));
        out.put("data", data);
        out.put("utdid", utdid);
        out.put("deviceId", devid);
        out.put("umt", umt);
        out.put("ttid", ttid);
        out.put("x-c-traceid", traceId);
        out.put("x-falco-id", traceId);
        out.put("x-mini-wua", h.get("x-mini-wua"));
        out.put("x-gst", h.get("x-gst"));
        out.put("x-sign", h.get("x-sign"));
        out.put("x-sgext", h.get("x-sgext"));
        out.put("x-umt", h.get("x-umt"));
        out.put("source", "pure-server Key20Deriver + AVMP keyswap (no M1g plaintext injection)");
        Files.write(Paths.get(System.getProperty("ks.out", "target/pure-long-wua-keyswap.json")),
                out.toJSONString().getBytes(StandardCharsets.UTF_8));
    }
}

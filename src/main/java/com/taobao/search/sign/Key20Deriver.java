package com.taobao.search.sign;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 纯服务端 key20 确定性派生器（零真机密钥硬编码）。
 *
 * 逆向实证（research/logs/sh.log，so+0xe4c48 -> 0xe4df4 -> 0x1135f8）：
 *   key20 = SHA1(SG_RSA_DER_141 + "&com.taobao.taobao&" + ino(app_data_dir)
 *                + "&" + ino(files_dir) + "&\0")
 * 其中 SG_RSA_DER_141 为 libsgmain.so 内固定 141B RSA 公钥 DER；
 * 两个 inode 为应用数据目录与 files 子目录的 st_ino，清空 app_SGLib 后仍稳定。
 * 前 16B 同时作为 0x118ef0 AES-128-CBC 的 K=IV。
 */
public final class Key20Deriver {
    public static final byte[] SG_RSA_DER_141 = hex(
            "00308189028181008406125f369fde2720f7264923a63dc48e1243c1d9783ed44d"
          + "8c276602d2d570073d92c155b81d5899e9a8a97e06353ac4b044d07ca3e2333677"
          + "d199e0969c96489f6323ed5368e1760731704402d0112c002ccd09a06d27946269a"
          + "438fe4b0216b718b658eed9d165023f24c6ddaec0af6f47ada8306ad0c4f0fcd80"
          + "d9b69110203010001");
    public static final String PKG = "com.taobao.taobao";
    public static final long DEFAULT_INO_DATA = 6521468L;
    public static final long DEFAULT_INO_FILES = 6520921L;

    private Key20Deriver() { }

    public static byte[] derive(long inoData, long inoFiles) {
        return derive(PKG, inoData, inoFiles, SG_RSA_DER_141);
    }

    public static byte[] derive(String pkg, long inoData, long inoFiles, byte[] rsaDer141) {
        if (rsaDer141 == null || rsaDer141.length != 141) {
            throw new IllegalArgumentException("SG_RSA_DER_141 must be 141 bytes");
        }
        String suffix = "&" + pkg + "&" + inoData + "&" + inoFiles + "&\0";
        byte[] suffixBytes = suffix.getBytes(StandardCharsets.UTF_8);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            md.update(rsaDer141);
            md.update(suffixBytes);
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }

    public static byte[] deriveFromProperties() {
        long inoData = Long.getLong("sg.key20.ino.data", DEFAULT_INO_DATA);
        long inoFiles = Long.getLong("sg.key20.ino.files", DEFAULT_INO_FILES);
        return derive(inoData, inoFiles);
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte c : b) sb.append(String.format("%02x", c & 0xff));
        return sb.toString();
    }

    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    public static void main(String[] args) {
        byte[] k = deriveFromProperties();
        System.out.println("key20=" + hex(k));
        System.out.println("aesKeyIv=" + hex(k).substring(0, 32));
    }
}

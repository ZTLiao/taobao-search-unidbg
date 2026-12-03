package com.taobao.search.login;

import javax.crypto.Cipher;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * 复刻 com.ali.user.mobile.rpc.safe.Rsa.encrypt：
 * RSA/ECB/PKCS1Padding + X509 公钥 + Base64，按块加密。
 *
 * 公钥为 RSAKey.DEFAULT_RSA_KEY（反编译常量），密码只在本机加密后发往淘宝网关，
 * 不落盘。与 App 的差异：App 按 Cipher.getBlockSize()=128 切块，1024 位 PKCS#1
 * 单块上限实际是 117 字节；这里按 117 切块，普通长度密码结果一致，长密码更稳。
 */
public final class PasswordCipher {

    /** RSAKey.DEFAULT_RSA_KEY，1024 位 X509。 */
    static final String DEFAULT_RSA_PUBLIC_KEY =
            "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC8H6Gp7XP6UvEQzvUgGnt9nPX4exn1aNlmeylo"
            + "Ml6g2rEggeTNMp7I3iLPzQDbt6yedCru971fducKc2DgF/y2CcwAdqaKdxm0dSI2Zs4QLNYbKw"
            + "WJ65wkgUh8+TJBnk+PGTgoxZ2wzvhJyRGjGhsFvLmZkUYPPxAPSNfjB3+/4wIDAQAB";

    private static final int MAX_PLAIN_CHUNK = 117;

    private PasswordCipher() { }

    public static String encrypt(String plain) {
        if (plain == null || plain.isEmpty()) return "";
        try {
            byte[] der = Base64.getDecoder().decode(DEFAULT_RSA_PUBLIC_KEY);
            PublicKey key = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] input = plain.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (int offset = 0; offset < input.length; offset += MAX_PLAIN_CHUNK) {
                int length = Math.min(MAX_PLAIN_CHUNK, input.length - offset);
                out.write(cipher.doFinal(input, offset, length));
            }
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (Exception e) {
            throw new IllegalStateException("RSA 密码加密失败", e);
        }
    }
}

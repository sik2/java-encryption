package com;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class PhoneEncryptor {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LEN = 12;           // GCM 권장 12바이트
    private static final int TAG_LEN_BIT = 128;     // 태그 128비트

    // 🔑 32바이트(256bit) 키를 코드에 고정
    // 문자열 길이 32 글자 -> 32바이트 (UTF-8 기준)
    private static final byte[] KEY =
            "0123456789ABCDEF0123456789ABCDEF".getBytes(StandardCharsets.UTF_8);

    private static final SecureRandom RNG = new SecureRandom();

    /** 평문 전화번호 -> 암호문(Base64) 리턴 */
    public static String encrypt(String rawPhone) {
        try {
            String normalized = normalizePhone(rawPhone);   // 선택: 숫자만 남기기
            byte[] iv = new byte[IV_LEN];
            RNG.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(KEY, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LEN_BIT, iv);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

            byte[] cipherText = cipher.doFinal(normalized.getBytes(StandardCharsets.UTF_8));

            // [IV][CipherText||Tag] 붙이기
            byte[] packed = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(cipherText, 0, packed, iv.length, cipherText.length);

            // Base64 문자열로 리턴 (DB 컬럼에 저장하기 좋게)
            return Base64.getEncoder().encodeToString(packed);
        } catch (Exception e) {
            throw new RuntimeException("전화번호 암호화 실패", e);
        }
    }

    /** 암호문(Base64) -> 평문 전화번호 */
    public static String decrypt(String base64Cipher) {
        try {
            byte[] packed = Base64.getDecoder().decode(base64Cipher);
            if (packed.length < IV_LEN + 16) {
                throw new IllegalArgumentException("암호문 형식이 잘못되었습니다.");
            }

            byte[] iv = new byte[IV_LEN];
            byte[] cipherText = new byte[packed.length - IV_LEN];
            System.arraycopy(packed, 0, iv, 0, IV_LEN);
            System.arraycopy(packed, IV_LEN, cipherText, 0, cipherText.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(KEY, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LEN_BIT, iv);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);

            byte[] plainBytes = cipher.doFinal(cipherText);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (AEADBadTagException e) {
            // 키/IV가 틀리거나 암호문이 변조되었을 때
            throw new SecurityException("무결성 검증 실패 (키/IV 불일치 또는 데이터 변조)", e);
        } catch (Exception e) {
            throw new RuntimeException("전화번호 복호화 실패", e);
        }
    }

    /** 전화번호에서 숫자만 추출 (010-1234-5678 -> 01012345678) */
    private static String normalizePhone(String raw) {
        if (raw == null) return null;
        return raw.replaceAll("\\D+", "");
    }
}

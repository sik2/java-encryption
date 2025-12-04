package com;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class HmacSha256Util {

    private static final String HMAC_ALGO = "HmacSHA256";

    // 🔑 HMAC용 비밀키 (예제용, 반드시 변경하세요!)
    // 길이는 자유지만 충분히 랜덤하고 긴 값 권장 (여기선 32바이트 예시)
    private static final byte[] HMAC_KEY =
            "HMAC-SECRET-KEY-0123456789ABCDEF".getBytes(StandardCharsets.UTF_8);

    /**
     * 일반 문자열 -> HMAC-SHA256 -> Base64 문자열
     */
    public static String hmacBase64(String message) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            SecretKeySpec keySpec = new SecretKeySpec(HMAC_KEY, HMAC_ALGO);
            mac.init(keySpec);

            byte[] digest = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (Exception e) {
            throw new RuntimeException("HMAC-SHA256 계산 실패", e);
        }
    }

    /**
     * 일반 문자열 -> HMAC-SHA256 -> Hex 문자열
     * (DB를 BINARY로 안 쓰고, 문자열로 저장하고 싶을 때 유용)
     */
    public static String hmacHex(String message) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            SecretKeySpec keySpec = new SecretKeySpec(HMAC_KEY, HMAC_ALGO);
            mac.init(keySpec);

            byte[] digest = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
            return toHex(digest);
        } catch (Exception e) {
            throw new RuntimeException("HMAC-SHA256 계산 실패", e);
        }
    }

    /**
     * 전화번호 전용:
     *  - 010-1234-5678 처럼 들어와도 숫자만 남겨서 HMAC
     *  - 결과는 Base64
     */
    public static String phoneHmacBase64(String rawPhone) {
        String normalized = normalizePhone(rawPhone);
        return hmacBase64(normalized);
    }

    /**
     * 전화번호 전용 (Hex 버전)
     */
    public static String phoneHmacHex(String rawPhone) {
        String normalized = normalizePhone(rawPhone);
        return hmacHex(normalized);
    }

    // ====== 내부 유틸 ======

    /** 전화번호에서 숫자만 남김: 010-1234-5678 -> 01012345678 */
    private static String normalizePhone(String raw) {
        if (raw == null) return null;
        return raw.replaceAll("\\D+", "");
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

}


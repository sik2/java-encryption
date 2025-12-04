package com;

import static com.HmacSha256Util.*;

public class Main {
    public static void main(String[] args) {

        String phone = "010-1234-5678";
        String enc = PhoneEncryptor.encrypt("010-1234-5678");  // 암호문(Base64)
        System.out.println("AES 암호화 = " + enc);

        String dec = PhoneEncryptor.decrypt(enc);              // 복호화
        System.out.println("AES 복호화 = " + dec); // -> 01012345678 (숫자만)

        System.out.println("hmac = " + phoneHmacBase64(phone));
    }
}
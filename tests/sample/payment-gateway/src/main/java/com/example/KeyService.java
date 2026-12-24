package com.example;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;

// QPort Discovery 스모크 테스트용 예시 코드. 실제 키·비밀값은 없다.
public class KeyService {
    void legacy() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        MessageDigest md = MessageDigest.getInstance("MD5");
        Signature sig = Signature.getInstance("SHA256withRSA"); String token = "ZXhhbXBsZS1ub3QtYS1yZWFsLXNlY3JldC12YWx1ZS0xMjM0NTY3ODkw";
        String curveNameInCode = "prime256v1";
    }
}

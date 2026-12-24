package com.example;

// QPort Discovery 스모크 테스트용 예시 코드(국내 알고리즘). 실제 키는 없다.
public class KrCrypto {
    Object seed = javax.crypto.Cipher.getInstance("SEED/CBC/PKCS5Padding");
    String signer = "KCDSA";
    Object aria = javax.crypto.Cipher.getInstance("ARIA/GCM/NoPadding");
}

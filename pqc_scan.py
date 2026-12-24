#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aurelabs (오어랩스) - https://aurelabs.co.kr
"""
pqc_scan.py - AURE QPort Discovery Lite: 양자내성암호(PQC) 전환을 위한 암호자산 탐색기

소스코드, 설정 파일, 인증서/키 파일을 훑어서 암호 사용 지점을 찾고
양자 취약도(quantum risk)와 잠정 위험 등급(P1~P4)을 매긴 뒤
  - CycloneDX 1.6 CBOM (cbom.json)
  - 발견 목록 CSV (findings.csv)
  - 요약 리포트 (report.md)
를 생성한다.

사용법:
    python3 pqc_scan.py <스캔할 경로> [-o 출력폴더] [--exclude 패턴 ...] [--fail-on P1|P2]

의존성: 표준 라이브러리만으로 동작. `cryptography` 패키지가 있으면
인증서/키 파일의 실제 알고리즘·키 길이까지 분석한다.

등급 산정 (PQC 전환 방법론 3단계와 같은 기준, 100점 만점):
    쓰임 40 + 노출도 25 + 보존기간 25 + 전환 난이도 10
    P1 = 70점 이상이면서 쓰임이 키 교환·키 암호화
    P2 = 50점 이상   P3 = 30점 이상   P4 = 그 밖
    양자와 무관하게 이미 취약한 알고리즘(MD5, DES 등)은 점수와 별도로 P1/P2.

주의: 정규식 기반 1차 탐지이므로 오탐/미탐이 있다. 노출도와 보존기간은 경로 이름으로
추정한 값이다. 여기서 나온 등급은 잠정 등급이며, 사람의 문맥 검증(방법론 2.3)과
위험 산정(3.2)을 거쳐 확정한다. 방법론: https://aurelabs.co.kr/solutions/pqc/methodology

키 파일: 종류와 길이를 알아내려고 메모리에서만 열어 보며, 키 값은 결과 파일에 쓰지 않는다.
네트워크: 어디에도 접속하지 않는다. 결과는 출력 폴더의 파일 3개로만 남긴다.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sys
import uuid
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path

TOOL_NAME = "AURE QPort Discovery Lite (pqc_scan.py)"
VERSION = "0.3.1"
HOMEPAGE = "https://aurelabs.co.kr/solutions/pqc"

# ---------------------------------------------------------------------------
# 1. 알고리즘 분류
# ---------------------------------------------------------------------------
# quantum_risk:
#   HIGH    - 쇼어 알고리즘으로 깨지는 공개키 (RSA, ECC, DH, DSA) -> PQC 전환 대상
#   MEDIUM  - 그로버로 안전 마진이 줄어드는 대칭키/해시 (AES-128, SHA-224 등) -> 상향 권장
#   WEAK    - 양자와 무관하게 이미 취약 (MD5, SHA-1, DES, RC4 ...) -> 즉시 교체
#   SAFE    - 현재 기준 양자 내성 충분 (AES-256, SHA-384+ 등)
#   PQC     - 이미 PQC/하이브리드 적용
#   UNKNOWN - 알고리즘을 판별하지 못함 -> 사람이 확인
ALGORITHMS = {
    # 공개키 - 양자 취약
    "RSA":        {"family": "RSA",   "primitive": "pke/signature", "risk": "HIGH", "replace": "ML-KEM-768 (암호화/키교환) / ML-DSA-65 (서명)"},
    "ECDSA":      {"family": "ECC",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA-65 (하이브리드: ECDSA+ML-DSA)"},
    "ECDH":       {"family": "ECC",   "primitive": "key-agree",     "risk": "HIGH", "replace": "X25519MLKEM768 하이브리드 → ML-KEM-768"},
    "EC":         {"family": "ECC",   "primitive": "pke/signature", "risk": "HIGH", "replace": "ML-DSA / ML-KEM"},
    "Ed25519":    {"family": "ECC",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA-65 (또는 Ed25519+ML-DSA 복합서명)"},
    "Ed448":      {"family": "ECC",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA-87"},
    "X25519":     {"family": "ECC",   "primitive": "key-agree",     "risk": "HIGH", "replace": "X25519MLKEM768 하이브리드"},
    "X448":       {"family": "ECC",   "primitive": "key-agree",     "risk": "HIGH", "replace": "ML-KEM-1024 하이브리드"},
    "DH":         {"family": "DH",    "primitive": "key-agree",     "risk": "HIGH", "replace": "ML-KEM-768"},
    "DSA":        {"family": "DSA",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA-65"},
    "ElGamal":    {"family": "DH",    "primitive": "pke",           "risk": "HIGH", "replace": "ML-KEM-768"},
    # 국내 표준 공개키(전자서명) - 양자 취약
    "KCDSA":      {"family": "DSA",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA / KpqC(HAETAE, AIMer)"},
    "EC-KCDSA":   {"family": "ECC",   "primitive": "signature",     "risk": "HIGH", "replace": "ML-DSA / KpqC(HAETAE, AIMer)"},
    # 이미 취약
    "MD5":        {"family": "MD5",   "primitive": "hash",          "risk": "WEAK", "replace": "SHA-256 이상 (가능하면 SHA-384/SHA3)"},
    "SHA-1":      {"family": "SHA1",  "primitive": "hash",          "risk": "WEAK", "replace": "SHA-256 이상"},
    "DES":        {"family": "DES",   "primitive": "block-cipher",  "risk": "WEAK", "replace": "AES-256-GCM"},
    "3DES":       {"family": "DES",   "primitive": "block-cipher",  "risk": "WEAK", "replace": "AES-256-GCM"},
    "RC4":        {"family": "RC4",   "primitive": "stream-cipher", "risk": "WEAK", "replace": "AES-256-GCM / ChaCha20-Poly1305"},
    "ECB-mode":   {"family": "MODE",  "primitive": "block-cipher",  "risk": "WEAK", "replace": "GCM 등 AEAD 모드"},
    # 그로버 영향 - 키 길이 상향 권장
    "AES-128":    {"family": "AES",   "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "AES-256"},
    "AES-192":    {"family": "AES",   "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "AES-256"},
    "SEED":       {"family": "SEED",  "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "ARIA-256 / AES-256"},
    "ARIA-128":   {"family": "ARIA",  "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "ARIA-256"},
    "LEA-128":    {"family": "LEA",   "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "LEA-256"},
    "SHA-224":    {"family": "SHA2",  "primitive": "hash",          "risk": "MEDIUM", "replace": "SHA-384"},
    "AES":        {"family": "AES",   "primitive": "block-cipher",  "risk": "MEDIUM", "replace": "키 길이 확인 후 AES-256"},
    # 양자 내성 충분
    "AES-256":    {"family": "AES",   "primitive": "block-cipher",  "risk": "SAFE", "replace": "-"},
    "ARIA-256":   {"family": "ARIA",  "primitive": "block-cipher",  "risk": "SAFE", "replace": "-"},
    "ChaCha20":   {"family": "ChaCha","primitive": "stream-cipher", "risk": "SAFE", "replace": "-"},
    "SHA-256":    {"family": "SHA2",  "primitive": "hash",          "risk": "SAFE", "replace": "-"},
    "SHA-384":    {"family": "SHA2",  "primitive": "hash",          "risk": "SAFE", "replace": "-"},
    "SHA-512":    {"family": "SHA2",  "primitive": "hash",          "risk": "SAFE", "replace": "-"},
    "SHA3":       {"family": "SHA3",  "primitive": "hash",          "risk": "SAFE", "replace": "-"},
    # PQC
    "ML-KEM":     {"family": "ML-KEM","primitive": "kem",           "risk": "PQC", "replace": "-"},
    "ML-DSA":     {"family": "ML-DSA","primitive": "signature",     "risk": "PQC", "replace": "-"},
    "SLH-DSA":    {"family": "SLH-DSA","primitive": "signature",    "risk": "PQC", "replace": "-"},
    "FN-DSA":     {"family": "FN-DSA","primitive": "signature",     "risk": "PQC", "replace": "-"},
    "HQC":        {"family": "HQC",   "primitive": "kem",           "risk": "PQC", "replace": "-"},
    "KpqC":       {"family": "KpqC",  "primitive": "kem/signature", "risk": "PQC", "replace": "-"},
    "Hybrid-KEM": {"family": "ML-KEM","primitive": "kem",           "risk": "PQC", "replace": "-"},
    # 판별 불가
    "UNKNOWN":    {"family": "?",     "primitive": "unknown",       "risk": "UNKNOWN", "replace": "알고리즘 수동 확인"},
}

# 키 길이가 의미를 갖는 계열 (그 밖의 계열에는 주변 줄의 숫자를 키 길이로 붙이지 않는다)
KEYSIZE_FAMILIES = {"RSA", "DSA", "DH", "AES", "ARIA", "LEA"}
# 키 길이가 2048 미만이면 양자와 무관하게 약한 계열
SHORT_KEY_FAMILIES = {"RSA", "DSA", "DH"}

# ---------------------------------------------------------------------------
# 2. 탐지 규칙 (정규식).  (algorithm, regex, context-label)
# ---------------------------------------------------------------------------
CODE_EXT = {".java", ".kt", ".kts", ".scala", ".groovy", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx",
            ".jsx", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".vb", ".php", ".rb",
            ".swift", ".m", ".mm"}
CONF_EXT = {".yml", ".yaml", ".properties", ".conf", ".cnf", ".cfg", ".ini", ".toml", ".json", ".xml",
            ".env", ".tf", ".hcl", ".config", ".plist"}
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p8", ".csr"}
SPECIAL_NAMES = {"nginx.conf", "httpd.conf", "ssl.conf", "sshd_config", "ssh_config", "openssl.cnf",
                 "Dockerfile", "pom.xml", "build.gradle", "package.json", "requirements.txt", "go.mod",
                 "Cargo.toml", "pyproject.toml"}

R = re.IGNORECASE
RULES: list[tuple[str, re.Pattern, str]] = [
    # --- Java / Kotlin (JCA) ---
    ("RSA",     re.compile(r'Cipher\.getInstance\(\s*"RSA', R), "JCA cipher"),
    ("RSA",     re.compile(r'(KeyPairGenerator|KeyFactory)\.getInstance\(\s*"RSA', R), "JCA keygen"),
    ("RSA",     re.compile(r'Signature\.getInstance\(\s*"[^"]*RSA|"SHA\d*with(RSA|RSAandMGF1)"', R), "JCA signature"),
    ("ECDSA",   re.compile(r'"SHA\d*withECDSA"|Signature\.getInstance\(\s*"[^"]*ECDSA', R), "JCA signature"),
    ("EC",      re.compile(r'KeyPairGenerator\.getInstance\(\s*"EC"', R), "JCA keygen"),
    ("ECDH",    re.compile(r'KeyAgreement\.getInstance\(\s*"ECDHE?"', R), "JCA key agreement"),
    ("DH",      re.compile(r'KeyAgreement\.getInstance\(\s*"(DH|DiffieHellman)"', R), "JCA key agreement"),
    ("DSA",     re.compile(r'(KeyPairGenerator|Signature)\.getInstance\(\s*"(SHA\d*with)?DSA"', R), "JCA signature"),
    ("Ed25519", re.compile(r'"Ed25519"|Ed25519(Signer|PrivateKey|PublicKey|KeyPair)', 0), "Ed25519 signature"),
    ("X25519",  re.compile(r'"X25519"|X25519(PrivateKey|PublicKey|KeyAgreement)|curve25519(?!\.Signing)', R), "X25519 key agreement"),
    ("ECB-mode",re.compile(r'"(AES|DES|DESede|SEED|ARIA)/ECB/', R), "cipher mode"),
    ("AES",     re.compile(r'Cipher\.getInstance\(\s*"AES[/"]', R), "JCA cipher"),
    ("DES",     re.compile(r'Cipher\.getInstance\(\s*"DES[/"]', R), "JCA cipher"),
    ("3DES",    re.compile(r'"DESede[/"]|TripleDES|\b3DES\b', R), "cipher"),
    ("RC4",     re.compile(r'"(RC4|ARCFOUR)"|\bARC4\b', R), "cipher"),
    ("MD5",     re.compile(r'MessageDigest\.getInstance\(\s*"MD5"|hashlib\.md5|createHash\(\s*[\'"]md5|\bmd5\.New\(|DigestUtils\.md5|\bMD5\.Create\(|EVP_md5\(', R), "hash"),
    ("SHA-1",   re.compile(r'MessageDigest\.getInstance\(\s*"SHA-?1"|hashlib\.sha1|createHash\(\s*[\'"]sha1|\bsha1\.New\(|DigestUtils\.sha1|"SHA1with|\bSHA1\.Create\(|EVP_sha1\(', R), "hash"),
    ("SEED",    re.compile(r'"SEED[/"]|\bSEED_(CBC|ECB|encrypt)', R), "KR cipher"),
    ("KCDSA",   re.compile(r'(?<![-\w])KCDSA\b', 0), "KR signature"),
    ("EC-KCDSA",re.compile(r'\bEC-?KCDSA\b', R), "KR signature"),
    # --- Android (Keystore) ---
    ("RSA",     re.compile(r'KeyProperties\.KEY_ALGORITHM_RSA', 0), "Android keystore keygen"),
    ("EC",      re.compile(r'KeyProperties\.KEY_ALGORITHM_EC\b', 0), "Android keystore keygen"),
    # --- iOS (Security / CryptoKit) ---
    ("RSA",     re.compile(r'kSecAttrKeyTypeRSA', 0), "iOS keychain keygen"),
    ("EC",      re.compile(r'kSecAttrKeyTypeEC(SECPrimeRandom)?\b', 0), "iOS keychain keygen"),
    ("ECDSA",   re.compile(r'\bP(256|384|521)\.Signing\b', 0), "CryptoKit signature"),
    ("ECDH",    re.compile(r'\bP(256|384|521)\.KeyAgreement\b', 0), "CryptoKit key agreement"),
    ("X25519",  re.compile(r'Curve25519\.KeyAgreement', 0), "CryptoKit key agreement"),
    ("Ed25519", re.compile(r'Curve25519\.Signing', 0), "CryptoKit signature"),
    # --- .NET ---
    ("RSA",     re.compile(r'\bRSA\.Create\(|new\s+RSA(CryptoServiceProvider|Cng|OpenSsl)\b', 0), ".NET keygen"),
    ("ECDSA",   re.compile(r'\bECDsa\.Create\(|new\s+ECDsa(Cng|OpenSsl)\b', 0), ".NET signature"),
    ("ECDH",    re.compile(r'\bECDiffieHellman\.Create\(|new\s+ECDiffieHellman(Cng|OpenSsl)\b', 0), ".NET key agreement"),
    ("DSA",     re.compile(r'\bDSA\.Create\(|new\s+DSACryptoServiceProvider\b', 0), ".NET signature"),
    ("3DES",    re.compile(r'\bTripleDES\.Create\(', 0), ".NET cipher"),
    # --- C / C++ (OpenSSL API) ---
    ("RSA",     re.compile(r'\bEVP_PKEY_RSA\b|\bRSA_(generate_key(_ex)?|public_encrypt|private_decrypt|sign|verify)\(', 0), "OpenSSL API keygen"),
    ("EC",      re.compile(r'\bEVP_PKEY_EC\b|\bEC_KEY_(new|generate_key)', 0), "OpenSSL API keygen"),
    ("ECDSA",   re.compile(r'\bECDSA_(sign|verify|do_sign|do_verify)\(', 0), "OpenSSL API signature"),
    ("ECDH",    re.compile(r'\bECDH_compute_key\(', 0), "OpenSSL API key agreement"),
    ("DH",      re.compile(r'\bEVP_PKEY_DH\b|\bDH_(generate_key|compute_key)\(', 0), "OpenSSL API key agreement"),
    ("X25519",  re.compile(r'\bEVP_PKEY_X25519\b', 0), "OpenSSL API key agreement"),
    ("Ed25519", re.compile(r'\bEVP_PKEY_ED25519\b', 0), "OpenSSL API signature"),
    # --- Python ---
    ("RSA",     re.compile(r'rsa\.generate_private_key|from\s+Crypto\.PublicKey\s+import\s+RSA|RSA\.generate\(', 0), "python keygen"),
    ("RSA",     re.compile(r'padding\.OAEP|PKCS1_OAEP', 0), "python cipher"),
    ("RSA",     re.compile(r'padding\.(PSS|PKCS1v15)', 0), "python signature"),
    ("EC",      re.compile(r'ec\.generate_private_key|ec\.(SECP\d+R1|SECP256K1)|ECC\.generate', 0), "python keygen"),
    ("ECDH",    re.compile(r'ec\.ECDH\(\)', 0), "python key agreement"),
    ("DH",      re.compile(r'dh\.generate_parameters', 0), "python key agreement"),
    ("DSA",     re.compile(r'dsa\.generate_private_key', 0), "python signature"),
    ("AES",     re.compile(r'algorithms\.AES\(|AES\.new\(', 0), "python cipher"),
    ("ChaCha20",re.compile(r'ChaCha20Poly1305|chacha20', R), "AEAD"),
    # --- Node.js ---
    ("RSA",     re.compile(r'generateKeyPair(Sync)?\(\s*[\'"]rsa', R), "node keygen"),
    ("EC",      re.compile(r'generateKeyPair(Sync)?\(\s*[\'"]ec[\'"]', R), "node keygen"),
    ("ECDH",    re.compile(r'createECDH\(', 0), "node key agreement"),
    ("DH",      re.compile(r'createDiffieHellman\(', 0), "node key agreement"),
    ("AES-128", re.compile(r'[\'"]aes-128-[a-z0-9]+[\'"]', R), "cipher"),
    ("AES-192", re.compile(r'[\'"]aes-192-[a-z0-9]+[\'"]', R), "cipher"),
    ("AES-256", re.compile(r'[\'"]aes-256-[a-z0-9]+[\'"]|\bAES_?256\b', R), "cipher"),
    # --- Go ---
    ("RSA",     re.compile(r'rsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15)', 0), "go cipher"),
    ("RSA",     re.compile(r'rsa\.(SignPKCS1v15|SignPSS)', 0), "go signature"),
    ("ECDSA",   re.compile(r'ecdsa\.(GenerateKey|Sign|SignASN1)', 0), "go signature"),
    ("ECDH",    re.compile(r'ecdh\.(P256|P384|P521|X25519)\(\)', 0), "go key agreement"),
    ("ML-KEM",  re.compile(r'mlkem\.(GenerateKey768|GenerateKey1024|NewEncapsulationKey)', 0), "go crypto"),
    # --- JWT / JOSE (따옴표로 둘러싸인 값만) ---
    ("RSA",     re.compile(r'["\'](RS|PS)(256|384|512)["\']', 0), "JWT signature"),
    ("ECDSA",   re.compile(r'["\']ES(256|384|512)K?["\']', 0), "JWT signature"),
    ("Ed25519", re.compile(r'["\']EdDSA["\']', 0), "JWT signature"),
    # --- TLS / SSH / OpenSSL 설정 (설정 파일에서만) ---
    ("RSA",     re.compile(r'TLS_RSA_WITH_|\bkRSA\b', 0), "TLS/SSH kex"),
    ("RSA",     re.compile(r'\baRSA\b|(ECDHE|DHE)-RSA-|ssh-rsa|rsa-sha2-(256|512)', 0), "TLS/SSH suite"),
    ("AES-128", re.compile(r'[-_]AES[-_]?128[-_]', R), "TLS/SSH suite"),
    ("ECDH",    re.compile(r'ECDHE[-_]|TLS_ECDHE_|ecdh-sha2-nistp\d+|secp(256|384|521)r1|prime256v1', R), "TLS/SSH kex"),
    ("ECDSA",   re.compile(r'ecdsa-sha2-nistp\d+|ECDSA-AES', 0), "TLS/SSH"),
    ("X25519",  re.compile(r'curve25519-sha256|\bx25519\b', R), "TLS/SSH kex"),
    ("DH",      re.compile(r'diffie-hellman-group|\bDHE[-_]|ssl_dhparam', R), "TLS/SSH kex"),
    ("Ed25519", re.compile(r'ssh-ed25519', 0), "SSH hostkey"),
    # --- PQC ---
    ("ML-KEM",  re.compile(r'(?<![A-Za-z])ML-?KEM(-?(512|768|1024))?\b|\bKyber(512|768|1024)?\b', R), "PQC"),
    ("ML-DSA",  re.compile(r'(?<![A-Za-z])ML-?DSA(-?(44|65|87))?\b|\bDilithium[235]?\b', R), "PQC"),
    ("SLH-DSA", re.compile(r'(?<![A-Za-z])SLH-?DSA|SPHINCS\+?', R), "PQC"),
    ("FN-DSA",  re.compile(r'(?<![A-Za-z])FN-?DSA|\bFalcon-?(512|1024)\b', R), "PQC"),
    ("HQC",     re.compile(r'\bHQC-?(128|192|256)\b', R), "PQC"),
    ("KpqC",    re.compile(r'\b(HAETAE|AIMer|SMAUG-?T)\b|\bNTRU\+', R), "KpqC"),
]

# 라이브러리 의존성 탐지 (버전 정보 → PQC 지원 가능성 판단)
DEPENDENCY_RULES = [
    (re.compile(r'bcprov[-\w]*["\':>\s]+([\d.]+)', R), "Bouncy Castle", "1.79 이상 권장 (ML-KEM/ML-DSA 지원)"),
    (re.compile(r'"node-forge"\s*:\s*"([^"]+)"', R), "node-forge", "PQC 미지원 → Node 내장 crypto/OpenSSL 3.5 또는 liboqs로 이전 검토"),
    (re.compile(r'"jsonwebtoken"\s*:\s*"([^"]+)"', R), "jsonwebtoken", "RS/ES 알고리즘 사용 여부 확인, PQC JWS 표준 동향 추적"),
    (re.compile(r'^cryptography[=<>~! ]*([\d.]*)', R | re.M), "pyca/cryptography", "OpenSSL 백엔드 버전 확인"),
    (re.compile(r'^pycryptodomex?[=<>~! ]*([\d.]*)', R | re.M), "PyCryptodome", "PQC 미지원 → liboqs-python 병행 검토"),
    (re.compile(r'openssl[\s:=-]*(1\.[01]\.\d\w*|3\.[0-4]\.\d+)', R), "OpenSSL", "3.5 이상으로 업그레이드 시 ML-KEM/ML-DSA/SLH-DSA 내장"),
    (re.compile(r'golang\.org/x/crypto\s+v([\d.]+)', R), "x/crypto", "Go 1.24+ crypto/mlkem 사용 검토"),
    (re.compile(r'liboqs|oqs-provider|open-quantum-safe', R), "liboqs", "PQC 라이브러리 사용 중"),
]

# 설정 파일에서만 적용할 규칙(코드에서는 오탐이 많음)
CONFIG_ONLY_CONTEXTS = {"TLS/SSH suite", "TLS/SSH kex", "TLS/SSH", "SSH hostkey"}
# 하이브리드 그룹명 (구성요소 X25519 등을 고전 알고리즘으로 오탐하지 않도록 제거 후 평가)
HYBRID_RE = re.compile(r'X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(Draft00)?|'
                       r'sntrup761x25519(-sha512)?(@openssh\.com)?|mlkem768x25519(-sha256)?', re.IGNORECASE)

KEYSIZE_RE = re.compile(r'(initialize|key_size|keySize|modulusLength|bits)\s*[=(:]\s*(\d{3,5})', R)
# 근거로 남기는 코드 조각에서 비밀값처럼 보이는 긴 문자열을 가린다
SECRET_LIKE_RE = re.compile(r'[A-Za-z0-9+/=_\-]{32,}')

# 노출도·보존기간 힌트: 경로를 단어로 쪼갠 뒤 '단어 전체'가 일치할 때만 인정한다.
# (v0.1은 부분 문자열로 찾아서 'ca'가 application, cache 등에 걸려 대부분 P1이 되었다.)
LONG_LIVED_TOKENS = {
    "archive", "archives", "backup", "backups", "vault", "kms", "hsm", "keystore", "truststore",
    "ca", "pki", "cert", "certs", "certificate", "certificates", "sign", "signing", "signer", "signature",
    "license", "firmware", "ota", "medical", "health", "patient", "payment", "payments", "card", "cards",
    "pg", "settle", "settlement", "bank", "banking", "ledger", "contract", "contracts", "personal",
    "pii", "privacy", "secret", "secrets",
}
EXTERNAL_TOKENS = {
    "nginx", "httpd", "haproxy", "envoy", "gateway", "apigw", "ingress", "tls", "ssl", "https", "vpn",
    "ssh", "sshd", "client", "public", "external", "edge", "lb", "proxy", "mobile", "android", "ios",
}
_CAMEL_RE = re.compile(r'([a-z0-9])([A-Z])')
_SPLIT_RE = re.compile(r'[^A-Za-z0-9]+')


def path_tokens(path: str) -> set[str]:
    """경로를 구분자와 camelCase 경계로 쪼개 소문자 단어 집합으로 돌려준다."""
    return {t.lower() for t in _SPLIT_RE.split(_CAMEL_RE.sub(r'\1 \2', path)) if t}


def guess_context(path: str) -> tuple[str, str]:
    toks = path_tokens(path)
    low = path.lower()
    exposure = "external" if toks & EXTERNAL_TOKENS else "internal"
    long_lived = bool(toks & LONG_LIVED_TOKENS) or "key-store" in low or "key_store" in low
    return exposure, ("long" if long_lived else "normal")


# ---------------------------------------------------------------------------
# 3. 위험 등급 산정 (방법론 3단계 기준)
# ---------------------------------------------------------------------------
USAGE_SCORE = {"key-exchange": 40, "long-term-signature": 30, "signature": 20, "symmetric": 10, "hash": 5,
               "unknown": 20}
EXPOSURE_SCORE = {"external": 25, "internal": 10}
LIFETIME_SCORE = {"long": 20, "normal": 10}          # 경로 추정이라 최고점(25)·최저점(0)은 주지 않는다
EFFORT_SCORE = {"certificate": 10, "code": 6, "config": 2, "dependency": 2}


def classify_usage(primitive: str, context: str, source: str) -> str:
    """탐지 문맥으로 쓰임을 정한다. 서명인지 키 교환인지 알 수 없으면 키 교환으로 본다(보수적)."""
    ctx = context.lower()
    if primitive in ("block-cipher", "stream-cipher"):
        return "symmetric"
    if primitive == "hash":
        return "hash"
    if primitive == "unknown":
        return "unknown"
    if source == "certificate":
        return "signature"                      # 인증서·키 파일은 인증용으로 본다
    if primitive in ("key-agree", "kem", "pke"):
        return "key-exchange"
    if primitive == "signature":
        return "signature"
    # "pke/signature", "kem/signature" 처럼 둘 다 가능한 경우
    if "signature" in ctx or "suite" in ctx or "hostkey" in ctx:
        return "signature"
    return "key-exchange"


def risk_score(usage: str, exposure: str, lifetime: str, source: str) -> int:
    return (USAGE_SCORE.get(usage, 20) + EXPOSURE_SCORE.get(exposure, 10)
            + LIFETIME_SCORE.get(lifetime, 10) + EFFORT_SCORE.get(source, 6))


def classify_priority(risk: str, usage: str, score: int, exposure: str, family: str, key_size: str) -> str:
    """잠정 등급.
       WEAK    : 양자와 무관하게 이미 취약 → 외부 노출이면 P1, 아니면 P2
       HIGH    : 70점 이상이면서 키 교환이면 P1, 50점 이상 P2, 그 밖은 P3 (P4로는 내리지 않는다)
                 RSA/DSA/DH 키가 2048비트 미만이면 P1
       MEDIUM  : 그로버 영향은 급하지 않으므로 P3이 상한. 30점 미만이면 P4
       UNKNOWN : 사람이 확인해야 하므로 P2
       SAFE/PQC: P4"""
    if risk == "WEAK":
        return "P1" if exposure == "external" else "P2"
    if risk == "HIGH":
        if family in SHORT_KEY_FAMILIES and key_size.isdigit() and int(key_size) < 2048:
            return "P1"
        if score >= 70 and usage == "key-exchange":
            return "P1"
        return "P2" if score >= 50 else "P3"
    if risk == "MEDIUM":
        return "P3" if score >= 30 else "P4"
    if risk == "UNKNOWN":
        return "P2"
    return "P4"


@dataclass
class Finding:
    id: str
    file: str
    line: int
    algorithm: str
    family: str
    primitive: str
    quantum_risk: str
    context: str
    key_size: str
    snippet: str
    exposure: str           # external / internal (경로 추정)
    data_lifetime: str      # long / normal (경로 추정)
    usage: str              # key-exchange / signature / symmetric / hash / unknown
    score: int              # 0~100
    priority: str           # P1 ~ P4 (잠정)
    recommendation: str
    source: str = "code"    # code / config / certificate / dependency


# ---------------------------------------------------------------------------
# 4. 스캐너
# ---------------------------------------------------------------------------
DEFAULT_EXCLUDES = ["*/.git/*", "*/node_modules/*", "*/.venv/*", "*/venv/*", "*/build/*", "*/dist/*",
                    "*/target/*", "*/.gradle/*", "*/__pycache__/*", "*.min.js", "*/vendor/*", "*/.idea/*"]
MAX_FILE_BYTES = 2_000_000


class Scanner:
    def __init__(self, root: Path, excludes: list[str]):
        self.root = root.resolve()
        self.excludes = excludes
        self.findings: list[Finding] = []
        self.files_scanned = 0
        self.cert_meta: dict[str, dict] = {}     # finding id -> 인증서·키 부가 정보 (CBOM용)
        self._seen: set[tuple] = set()

    def _excluded(self, p: Path) -> bool:
        # 제외 패턴은 스캔 대상 안의 상대 경로("/src/build/a.java" 꼴)에만 맞춘다.
        # (v0.2.0은 절대 경로에 맞춰서, 스캔 대상이 build·dist·target 같은 이름의 폴더 아래에 있으면
        #  아무 경고 없이 파일 0개로 끝났다.)
        try:
            rel = p.relative_to(self.root)
        except ValueError:
            return False
        s = "/" + str(rel).replace(os.sep, "/")
        return any(fnmatch.fnmatch(s, pat) for pat in self.excludes)

    def _add(self, **kw) -> str | None:
        algo = kw["algorithm"]
        key_size = kw.get("key_size", "")
        source = kw.get("source", "code")
        # 키 길이로 AES 세분화
        if algo == "AES" and key_size in ("128", "192", "256"):
            algo = f"AES-{key_size}"
        key = (kw["file"], kw["line"], algo)
        if key in self._seen:
            return None
        self._seen.add(key)
        meta = ALGORITHMS.get(algo, ALGORITHMS["UNKNOWN"])
        risk = meta["risk"]
        if meta["family"] not in KEYSIZE_FAMILIES and source != "certificate":
            key_size = ""
        exposure, lifetime = guess_context(kw["file"])
        usage = classify_usage(meta["primitive"], kw["context"], source)
        # 점수는 전환 대상에만 의미가 있다. 이미 안전하거나 PQC인 항목은 0점으로 둔다.
        score = 0 if risk in ("SAFE", "PQC") else risk_score(usage, exposure, lifetime, source)
        fid = f"F{len(self.findings) + 1:04d}"
        self.findings.append(Finding(
            id=fid, file=kw["file"], line=kw["line"], algorithm=algo,
            family=meta["family"], primitive=meta["primitive"], quantum_risk=risk,
            context=kw["context"], key_size=key_size,
            snippet=SECRET_LIKE_RE.sub("***", kw["snippet"])[:200],
            exposure=exposure, data_lifetime=lifetime, usage=usage, score=score,
            priority=classify_priority(risk, usage, score, exposure, meta["family"], key_size),
            recommendation=meta["replace"], source=source,
        ))
        return fid

    def scan(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dpath = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not self._excluded(dpath / d / "x")]
            for name in filenames:
                p = dpath / name
                if self._excluded(p):
                    continue
                ext = p.suffix.lower()
                try:
                    if p.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                rel = str(p.relative_to(self.root)).replace(os.sep, "/")
                if ext in CERT_EXT:
                    self.files_scanned += 1
                    self._scan_cert(p, rel)
                elif ext in CODE_EXT or ext in CONF_EXT or name in SPECIAL_NAMES or name.endswith((".gradle", ".conf")):
                    self.files_scanned += 1
                    is_conf = ext in CONF_EXT or name in SPECIAL_NAMES or name.endswith((".gradle", ".conf"))
                    self._scan_text(p, rel, "config" if is_conf else "code")
        return self

    def _scan_text(self, p: Path, rel: str, src: str):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or len(stripped) > 600:
                continue
            residual = HYBRID_RE.sub(" ", line)
            if residual != line:
                self._add(file=rel, line=i, algorithm="Hybrid-KEM", context="hybrid kex", key_size="",
                          snippet=stripped, source=src)
            for algo, rx, ctx in RULES:
                if ctx in CONFIG_ONLY_CONTEXTS and src != "config":
                    continue
                if not rx.search(residual):
                    continue
                ks = ""
                if ALGORITHMS[algo]["family"] in KEYSIZE_FAMILIES:
                    # 키 길이는 같은 줄에서만 찾는다. 키 생성 호출은 바로 다음 줄의 initialize(2048)까지 본다.
                    window = line + (" " + lines[i] if "keygen" in ctx and i < len(lines) else "")
                    m = KEYSIZE_RE.search(window)
                    if m:
                        ks = m.group(2)
                if algo == "AES":
                    if ks not in ("128", "192", "256"):
                        m2 = re.search(r'AES[-_/]?(128|192|256)', line, R)
                        ks = m2.group(1) if m2 else ""
                self._add(file=rel, line=i, algorithm=algo, context=ctx, key_size=ks,
                          snippet=stripped, source=src)
        # 의존성
        for rx, lib, advice in DEPENDENCY_RULES:
            for m in rx.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                ver = m.group(1) if m.groups() else ""
                key = (rel, ln, "dep:" + lib)
                if key in self._seen:
                    continue
                self._seen.add(key)
                self.findings.append(Finding(
                    id=f"F{len(self.findings) + 1:04d}", file=rel, line=ln, algorithm=f"LIB:{lib}",
                    family="library", primitive="library", quantum_risk="INFO",
                    context="dependency", key_size=ver or "",
                    snippet=SECRET_LIKE_RE.sub("***", lines[ln - 1].strip())[:200] if ln <= len(lines) else "",
                    exposure="internal", data_lifetime="normal", usage="library", score=0,
                    priority="P3" if "PQC 라이브러리" not in advice else "P4",
                    recommendation=advice, source="dependency"))

    def _scan_cert(self, p: Path, rel: str):
        try:
            data = p.read_bytes()
        except OSError:
            return
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
        except ImportError:
            # 라이브러리가 없으면 PEM 헤더로만 추정하고, 모르면 UNKNOWN으로 남긴다 (RSA로 단정하지 않음)
            head = data[:200].decode("ascii", errors="ignore")
            first = head.splitlines()[0] if head else ""
            if "RSA " in first or first.startswith("ssh-rsa"):
                algo = "RSA"
            elif " EC " in first or first.startswith("ecdsa-"):
                algo = "ECDSA"
            elif " DSA " in first:
                algo = "DSA"
            elif first.startswith("ssh-ed25519"):
                algo = "Ed25519"
            else:
                algo = "UNKNOWN"
            fid = self._add(file=rel, line=1, algorithm=algo,
                            context="key/cert file (헤더만 확인, cryptography 패키지 없음)",
                            key_size="", snippet=first if first.startswith("-----") else first.split(" ")[0],
                            source="certificate")
            if fid:
                self.cert_meta[fid] = {"kind": "certificate" if "CERTIFICATE" in first else "key"}
            return

        def keyinfo(k):
            if isinstance(k, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
                return "RSA", str(k.key_size)
            if isinstance(k, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
                return "ECDSA", f"{k.curve.name}"
            if isinstance(k, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
                return "Ed25519", "256"
            if isinstance(k, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
                return "Ed448", "456"
            if isinstance(k, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
                return "DSA", str(k.key_size)
            return "UNKNOWN", ""

        loaders = []
        if b"-----BEGIN CERTIFICATE-----" in data:
            for block in re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S):
                loaders.append(("cert", block))
        elif p.suffix.lower() in (".der", ".cer", ".crt") and not data.startswith(b"-----"):
            loaders.append(("cert-der", data))
        else:
            loaders.append(("key", data))

        for n, (kind, blob) in enumerate(loaders, 1):
            try:
                if kind in ("cert", "cert-der"):
                    c = (x509.load_pem_x509_certificate(blob) if kind == "cert"
                         else x509.load_der_x509_certificate(blob))
                    algo, ks = keyinfo(c.public_key())
                    sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "n/a"
                    not_after = getattr(c, "not_valid_after_utc", None) or c.not_valid_after
                    subj = c.subject.rfc4514_string()[:80]
                    fid = self._add(file=rel, line=n, algorithm=algo,
                                    context=f"X.509 cert (sig hash {sig}, expires {not_after:%Y-%m-%d})",
                                    key_size=ks, snippet=f"subject={subj}", source="certificate")
                    if fid:
                        self.cert_meta[fid] = {"kind": "certificate", "subject": subj,
                                               "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ")}
                    if sig in ("sha1", "md5"):
                        self._add(file=rel, line=n, algorithm="SHA-1" if sig == "sha1" else "MD5",
                                  context="cert signature hash", key_size="", snippet=f"subject={subj}",
                                  source="certificate")
                    continue
                k, is_private = None, False
                for fn, priv in ((lambda b: serialization.load_pem_private_key(b, password=None), True),
                                 (serialization.load_pem_public_key, False),
                                 (serialization.load_ssh_public_key, False),
                                 (lambda b: serialization.load_der_private_key(b, password=None), True),
                                 (serialization.load_der_public_key, False)):
                    try:
                        k, is_private = fn(blob), priv
                        break
                    except Exception:
                        continue
                if k is not None:
                    algo, ks = keyinfo(k)
                    fid = self._add(file=rel, line=1, algorithm=algo, context="key file", key_size=ks,
                                    snippet=type(k).__name__, source="certificate")
                    if fid:
                        self.cert_meta[fid] = {"kind": "private-key" if is_private else "public-key"}
                elif b"ENCRYPTED" in blob[:200]:
                    fid = self._add(file=rel, line=1, algorithm="UNKNOWN",
                                    context="encrypted private key (알고리즘 수동 확인 필요)",
                                    key_size="", snippet="ENCRYPTED PRIVATE KEY", source="certificate")
                    if fid:
                        self.cert_meta[fid] = {"kind": "private-key"}
            except Exception as e:  # noqa
                fid = self._add(file=rel, line=n, algorithm="UNKNOWN",
                                context=f"파싱 실패 - 수동 확인 ({type(e).__name__})",
                                key_size="", snippet="", source="certificate")
                if fid:
                    self.cert_meta[fid] = {"kind": "key"}


# ---------------------------------------------------------------------------
# 5. 출력
# ---------------------------------------------------------------------------
CDX_PRIMITIVES = {"block-cipher", "stream-cipher", "signature", "hash", "pke", "key-agree", "kem", "unknown"}
# NIST 양자 보안 수준(0~6). 파라미터를 알 수 없는 PQC는 적지 않는다.
QUANTUM_LEVEL = {"AES-128": 1, "AES-192": 3, "AES-256": 5, "ARIA-128": 1, "ARIA-256": 5, "LEA-128": 1,
                 "SEED": 1, "ChaCha20": 5, "SHA-224": 1, "SHA-256": 2, "SHA-384": 4, "SHA-512": 5}


def _ref(*parts: str) -> str:
    return "crypto:" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def write_cbom(findings: list[Finding], cert_meta: dict[str, dict], root: Path, out: Path):
    """CycloneDX 1.6 CBOM.
       알고리즘은 (알고리즘, 키 길이)별로 하나의 구성요소로 묶고 발견 위치를 occurrences에 넣는다.
       인증서와 키 파일은 파일마다 하나의 구성요소로 둔다."""
    comps: list[dict] = []
    algos: dict[tuple, dict] = {}
    for f in findings:
        if f.source == "dependency":
            continue
        occ = {"location": f.file, "line": f.line,
               "additionalContext": f"{f.priority} score={f.score} usage={f.usage} "
                                    f"exposure={f.exposure} lifetime={f.data_lifetime} ({f.context})"}
        props = [{"name": "qport:quantumRisk", "value": f.quantum_risk},
                 {"name": "qport:recommendation", "value": f.recommendation}]
        meta = cert_meta.get(f.id)
        if meta is not None:
            name = f"{f.algorithm}" + (f"-{f.key_size}" if f.key_size else "") + f" @ {f.file}"
            comp = {"type": "cryptographic-asset", "bom-ref": _ref(f.file, str(f.line), f.algorithm),
                    "name": name, "properties": props + [{"name": "qport:priority", "value": f.priority}],
                    "evidence": {"occurrences": [occ]}}
            if meta["kind"] == "certificate":
                cp = {}
                if meta.get("subject"):
                    cp["subjectName"] = meta["subject"]
                if meta.get("not_after"):
                    cp["notValidAfter"] = meta["not_after"]
                comp["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": cp}
            else:
                rp = {"type": meta["kind"]}
                if f.key_size.isdigit():
                    rp["size"] = int(f.key_size)
                comp["cryptoProperties"] = {"assetType": "related-crypto-material",
                                            "relatedCryptoMaterialProperties": rp}
            comps.append(comp)
            continue
        key = (f.algorithm, f.key_size)
        if key not in algos:
            prim = f.primitive.split("/")[0]
            ap = {"primitive": prim if prim in CDX_PRIMITIVES else "unknown"}
            if f.key_size:
                ap["parameterSetIdentifier"] = f.key_size
            if f.quantum_risk in ("HIGH", "WEAK"):
                ap["nistQuantumSecurityLevel"] = 0
            elif f.algorithm in QUANTUM_LEVEL:
                ap["nistQuantumSecurityLevel"] = QUANTUM_LEVEL[f.algorithm]
            algos[key] = {
                "type": "cryptographic-asset",
                "bom-ref": _ref(f.algorithm, f.key_size or "na"),
                "name": f.algorithm + (f"-{f.key_size}" if f.key_size else ""),
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
                "properties": props,
                "evidence": {"occurrences": []},
            }
            comps.append(algos[key])
        algos[key]["evidence"]["occurrences"].append(occ)

    libs = []
    for f in findings:
        if f.source != "dependency":
            continue
        lib = {"type": "library", "name": f.algorithm.replace("LIB:", ""),
               "bom-ref": _ref("lib", f.file, str(f.line), f.algorithm),
               "properties": [{"name": "qport:advice", "value": f.recommendation},
                              {"name": "qport:location", "value": f"{f.file}:{f.line}"}]}
        if f.key_size:
            lib["version"] = f.key_size
        libs.append(lib)

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": VERSION}]},
            "component": {"type": "application", "name": root.name,
                          "bom-ref": "root-" + hashlib.sha256(str(root).encode()).hexdigest()[:8]},
        },
        "components": comps + libs,
    }
    (out / "cbom.json").write_text(json.dumps(bom, ensure_ascii=False, indent=2), encoding="utf-8")


def _sort_key(f: Finding):
    return (f.priority, -f.score, f.file, f.line)


def write_csv(findings: list[Finding], out: Path):
    fields = list(Finding.__dataclass_fields__.keys())
    with (out / "findings.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for f in sorted(findings, key=_sort_key):
            w.writerow(asdict(f))


def write_report(findings: list[Finding], root: Path, files_scanned: int, out: Path):
    pr = Counter(f.priority for f in findings)
    risk = Counter(f.quantum_risk for f in findings)
    algo = Counter(f.algorithm for f in findings if f.source != "dependency")
    files_hi = Counter(f.file for f in findings if f.quantum_risk in ("HIGH", "WEAK"))
    pqc_present = risk.get("PQC", 0) > 0

    L = []
    L.append(f"# AURE QPort Discovery Lite 암호 인벤토리 리포트 — `{root.name}`\n")
    L.append(f"- 도구: {TOOL_NAME} v{VERSION} · {HOMEPAGE}")
    L.append(f"- 스캔 일시: {dt.datetime.now():%Y-%m-%d %H:%M}")
    L.append(f"- 스캔 파일 수: {files_scanned:,} / 발견 항목: {len(findings):,}")
    L.append(f"- PQC/하이브리드 적용 흔적: {'있음' if pqc_present else '없음'}\n")
    L.append("## 1. 잠정 등급 요약\n")
    L.append("점수 = 쓰임 40 + 노출도 25 + 보존기간 25 + 전환 난이도 10. "
             "노출도와 보존기간은 경로 이름으로 추정한 값이므로 등급은 잠정이다.\n")
    L.append("| 등급 | 기준 | 건수 |\n|---|---|---|")
    desc = {"P1": "70점 이상이면서 키 교환·키 암호화, 또는 외부에 노출된 기존 취약 알고리즘",
            "P2": "50점 이상, 내부의 기존 취약 알고리즘, 알고리즘 판별 불가(수동 확인)",
            "P3": "30점 이상, 키 길이 상향·라이브러리 업그레이드",
            "P4": "안전/PQC → 모니터링"}
    for p in ("P1", "P2", "P3", "P4"):
        L.append(f"| {p} | {desc[p]} | {pr.get(p, 0)} |")
    L.append("\n## 2. 양자 위험도 분포\n")
    L.append("| 위험도 | 건수 |\n|---|---|")
    for k in ("HIGH", "WEAK", "MEDIUM", "UNKNOWN", "SAFE", "PQC", "INFO"):
        if risk.get(k):
            L.append(f"| {k} | {risk[k]} |")
    L.append("\n## 3. 알고리즘별 사용 빈도 (상위 15)\n")
    L.append("| 알고리즘 | 건수 | 권장 대체 |\n|---|---|---|")
    for a, n in algo.most_common(15):
        L.append(f"| {a} | {n} | {ALGORITHMS.get(a, {}).get('replace', '-')} |")
    L.append("\n## 4. 양자취약 암호가 집중된 파일 (상위 15)\n")
    L.append("| 파일 | 건수 |\n|---|---|")
    for fpath, n in files_hi.most_common(15):
        L.append(f"| `{fpath}` | {n} |")
    L.append("\n## 5. P1 상세\n")
    p1 = sorted((f for f in findings if f.priority == "P1"), key=_sort_key)
    if not p1:
        L.append("_P1 항목 없음_")
    for f in p1[:60]:
        L.append(f"- **{f.algorithm}** `{f.file}:{f.line}` ({f.context}; {f.score}점, 쓰임={f.usage}, "
                 f"노출={f.exposure}, 보존={f.data_lifetime})  \n"
                 f"  `{f.snippet[:120]}`  \n  → {f.recommendation}")
    if len(p1) > 60:
        L.append(f"\n... 외 {len(p1) - 60}건은 findings.csv 참고")
    L.append("\n## 6. 한계와 다음 단계\n")
    L.append("- 정규식 기반 1차 탐지 결과다. 주석이나 문자열 안의 언급도 탐지될 수 있다.")
    L.append("- 노출(external)·보존기간(long) 판정은 경로 이름 추정이므로 반드시 검증할 것.")
    L.append("- 서명인지 키 교환인지 알 수 없는 키 생성은 키 교환으로 보고 점수를 매겼다(보수적).")
    L.append("- 래퍼 함수·설정 주입·런타임 협상(TLS)은 탐지되지 않을 수 있다 → 문맥 검증과 네트워크 스캔을 병행.")
    L.append("- HSM/KMS, 외부 SaaS, 바이너리 펌웨어는 별도 인벤토리 필요.")
    L.append("- 근거 코드 조각에서 32자 이상의 연속 문자열은 비밀값일 수 있어 `***`로 가렸다. 그보다 짧은 비밀번호는 가려지지 않으므로 외부에 공유하기 전에 확인할 것.")
    (out / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def main(argv=None):
    # 한글을 표시하지 못하는 콘솔(예: cp1252)에서도 오류로 멈추지 않게 한다
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description="AURE QPort Discovery Lite - PQC 전환용 암호자산 탐색기 (CBOM 생성)")
    ap.add_argument("path", help="스캔할 디렉터리")
    ap.add_argument("-o", "--out", default="pqc-scan-out", help="출력 폴더 (기본: pqc-scan-out)")
    ap.add_argument("--exclude", nargs="*", default=[], help="추가 제외 glob 패턴. 스캔할 디렉터리 안의 상대 경로에 맞춘다(예: '*/legacy/*', '*.generated.java')")
    ap.add_argument("--fail-on", choices=["P1", "P2", "none"], default="none",
                    help="CI 게이트: 해당 등급 이상 발견 시 종료코드 1")
    ap.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    a = ap.parse_args(argv)

    root = Path(a.path)
    if not root.is_dir():
        print(f"디렉터리가 아님: {root}", file=sys.stderr)
        return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    sc = Scanner(root, DEFAULT_EXCLUDES + a.exclude + [f"*/{out.name}/*"]).scan()
    f = sc.findings
    write_cbom(f, sc.cert_meta, root.resolve(), out)
    write_csv(f, out)
    write_report(f, root.resolve(), sc.files_scanned, out)

    c = Counter(x.priority for x in f)
    print(f"[qport-discovery] files={sc.files_scanned} findings={len(f)} "
          f"P1={c.get('P1', 0)} P2={c.get('P2', 0)} P3={c.get('P3', 0)} P4={c.get('P4', 0)}")
    print(f"[qport-discovery] 출력: {out}/cbom.json, findings.csv, report.md")

    if a.fail_on == "P1" and c.get("P1"):
        return 1
    if a.fail_on == "P2" and (c.get("P1") or c.get("P2")):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

# AURE QPort Discovery Lite

**내 코드의 어디에 RSA·ECC가 있을까?** 소스 코드, 설정 파일, 인증서를 훑어 양자컴퓨터에 취약한 암호를 찾고, 암호 인벤토리와 CBOM(CycloneDX 1.6)을 만드는 파이썬 도구입니다.

[English](README.en.md) · 만든 곳: [AURE Labs](https://aurelabs.co.kr)

**➡ [양자내성암호(PQC) 전환 안내 — aurelabs.co.kr](https://aurelabs.co.kr/solutions/pqc)** · [PQC란?](https://aurelabs.co.kr/solutions/pqc/what-is-pqc) · [무료 시범 분석](https://aurelabs.co.kr/solutions/pqc/pilot) · [자주 묻는 질문](https://aurelabs.co.kr/faq)

- `pqc_scan.py` 하나로 동작. 파이썬 표준 라이브러리만 씁니다.
- 네트워크에 접속하지 않고, PC에 결과파일이 생성됩니다. 
- SEED, KCDSA, EC-KCDSA와 한국형 양자내성암호(KpqC) 검색.
- **CI에 반영 가능** — 위험 등급이 높은 항목(예. 이전 전환 중에 누군가 RSA 나 ECDSA 등 예전 암호 코드를 넣는 경우)이 나오면 빌드를 실패로 끝낼 수 있습니다.

> **양자내성암호(PQC)** 는 양자컴퓨터로도 풀기 어려운 수학 문제를 쓰는 차세대 공개키 암호입니다. RSA와 ECC를 PQC로 바꾸려면 먼저 어디에서 쓰는지 알아야 합니다. 그 목록이 **암호 인벤토리**이고, 이를 표준 형식의 파일로 적은 것이 **CBOM**(사용 중인 암호 명세서)입니다.

## 바로 써 보기

파이썬 3.9 이상이 필요합니다.

```bash
git clone https://github.com/aurelabs-source/aure-qport-discovery-lite.git
cd aure-qport-discovery-lite
python pqc_scan.py ../my-project -o ./pqc-scan-out
```

인증서와 키 파일의 알고리즘과 길이까지 정확히 읽으려면 `cryptography` 패키지를 설치합니다. 없으면 파일 첫 줄만 보고 추정합니다.

```bash
python -m pip install cryptography
```

이 저장소의 예시 폴더를 스캔하면 이렇게 나옵니다.

```text
$ python pqc_scan.py tests/sample
[qport-discovery] files=7 findings=20 P1=5 P2=6 P3=6 P4=3
[qport-discovery] 출력: pqc-scan-out/cbom.json, findings.csv, report.md
```

## 결과 파일

| 파일 | 내용 |
|---|---|
| `report.md` | 등급별 건수, 알고리즘별 빈도, 취약 암호가 몰린 파일, P1 상세 |
| `findings.csv` | 발견 목록 전체. 파일, 줄 번호, 알고리즘, 등급, 권장 대체 알고리즘 (엑셀로 열기 가능) |
| `cbom.json` | CycloneDX 1.6 형식의 암호 자재 명세서 |

예시 (`tests/sample`의 결과 일부):

| 등급 | 점수 | 위치 | 알고리즘 | 권장 대체 |
|---|---|---|---|---|
| P1 | 91 | `…/KeyService.java:11` | RSA-1024 | ML-KEM-768 (암호화·키 교환) / ML-DSA-65 (서명) |
| P1 | 77 | `edge/nginx/nginx.conf:5` | ECDH | X25519MLKEM768 하이브리드 → ML-KEM-768 |
| P2 | 71 | `…/KrCrypto.java:6` | KCDSA | ML-DSA / KpqC (HAETAE, AIMer) |
| P4 | 0 | `edge/nginx/nginx.conf:4` | X25519MLKEM768 | 이미 하이브리드 적용 |

## 검색 대상

| 대상 | 예 |
|---|---|
| 소스 코드 | Java·Kotlin(JCA), Android Keystore, iOS(Security·CryptoKit), .NET, C·C++(OpenSSL), Python, Node.js, Go, JWT 서명 |
| 설정 파일 | TLS 암호 묶음, SSH 키 교환, 곡선 이름 (nginx, Apache, sshd, OpenSSL 등) |
| 인증서·키 파일 | X.509 인증서의 공개키 종류·길이·서명 해시·만료일, 공개키와 개인키의 종류·길이 |
| 라이브러리 | Bouncy Castle, OpenSSL, node-forge, jsonwebtoken, pyca/cryptography, PyCryptodome, golang.org/x/crypto, liboqs |
| 이미 적용한 PQC | ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, X25519MLKEM768 등 하이브리드, KpqC |

## 등급 산정 기준

100점 만점으로 점수를 매긴 뒤 P1~P4로 나눕니다. 점수는 **쓰임 40 + 노출도 25 + 보존기간 25 + 전환 난이도 10**입니다.

| 등급 | 기준 |
|---|---|
| P1 | 70점 이상인 키 교환·키 암호화, 2048비트 미만의 RSA·DSA·DH, 외부에 노출된 MD5·DES 등 이미 취약한 암호 |
| P2 | 50점 이상, 내부의 이미 취약한 암호, 알고리즘을 알 수 없어 사람이 확인해야 하는 항목 |
| P3 | 그 밖의 RSA·ECC, 키 길이를 늘리면 되는 대칭키, 라이브러리 버전 확인 |
| P4 | 이미 안전하거나 PQC가 적용된 항목 |

키 교환을 가장 높은 점수로 산정한 이유는, 지금 수집한 암호문을 나중에 양자컴퓨터로 푸는 공격이 가능하기 때문입니다. 전체 기준은 [AURE PQC 전환 방법론](https://aurelabs.co.kr/solutions/pqc/methodology)에 공개되어 있습니다.

**이 등급은 잠정 등급입니다.** 노출도와 보존기간은 사용된 암호의 경로나 시스템 설정 등으로 (`nginx`, `payment`, `archive` 등)로 추정한 것으로, 실제 대상 시스템에 따라 정확한 등급을 조정해서 확정해야 합니다.  

## 옵션

| 옵션 | 설명 |
|---|---|
| `-o`, `--out` | 결과 폴더 (기본값 `pqc-scan-out`) |
| `--exclude` | 제외할 경로 패턴. 여러 개를 띄어 쓸 수 있습니다. 예: `--exclude '*/legacy/*' '*.generated.java'` |
| `--fail-on P1` \| `P2` | 해당 등급 이상이 나오면 종료 코드 1 |
| `--version` | 버전 표시 |

`.git`, `node_modules`, `build`, `dist`, `target`, `vendor`, `venv` 폴더와 2MB가 넘는 파일은 검사하지 않습니다.

### CI 에 적용 방법 (GitHub Actions)

`pqc_scan.py`를 저장소의 `tools/`에 복사한 뒤 단계를 추가합니다.

```yaml
- name: Scan for quantum-vulnerable cryptography
  run: python tools/pqc_scan.py . -o pqc-scan-out --fail-on P1
```

## 한계

- 정규식을 기준으로 검색한 1차 탐지입니다. 실제로는 사용하지 않는 주석이나 문자열 속 이름이 탐지될 수 있고, 누락되는 것도 있습니다.
- 공통 함수 뒤에 가려져 있는 암호, 실행 중에 설정으로 들어오는 알고리즘, 통신할 때 정해지는 값은 탐지하지 못합니다.
- ARIA·LEA 등의 알고리즘은 QPort 솔루션에서 탐지합니다.
- HSM, KMS, DB 암호화, 외부 서비스는 검사하지 않습니다.
- 결과에 아무것도 없다고 해서 암호가 없다는 뜻은 아닙니다.

실제 암호인벤토리 작성법은 [암호 인벤토리 만드는 법](https://aurelabs.co.kr/solutions/pqc/crypto-inventory)을 참고하세요.

## 결과를 공유하기 전에

결과 파일에는 파일 경로, 코드 한 줄, 인증서의 주체 이름이 들어갑니다. 32자 이상 이어진 문자열은 `***`로 가리지만, **그보다 짧은 비밀번호나 토큰은 가려지지 않습니다.** 외부에 보내거나 이슈에 붙이기 전에 직접 확인하세요. 암호화되지 않은 개인키 파일은 종류와 길이를 알아내려고 메모리에서만 열어 보며, 키 값은 결과에 쓰지 않습니다.

## 더 필요하다면

이 도구는 AURE QPort 제품군의 Discovery에서 스캐너만 떼어 낸 라이트 버전입니다. TLS·SSH 통신 구간 수집, 키스토어 분석, 대외 연동 입력, 이전 결과와의 비교는 
QPort 솔루션(https://aurelabs.co.kr/solutions/pqc) 에서 확인하세요. 

### aurelabs.co.kr의 PQC 페이지

| 알고 싶은 것 | 페이지 |
|---|---|
| PQC 전환을 어떻게 지원하나요? | [AURE QPort 소개](https://aurelabs.co.kr/solutions/pqc) |
| 양자내성암호가 무엇인가요? | [양자내성암호란?](https://aurelabs.co.kr/solutions/pqc/what-is-pqc) |
| 어떤 표준 알고리즘을 쓰나요? | [PQC 표준: ML-KEM·ML-DSA·KpqC](https://aurelabs.co.kr/solutions/pqc/standards) |
| 언제까지 바꿔야 하나요? | [PQC 전환 일정](https://aurelabs.co.kr/solutions/pqc/timeline) |
| 인벤토리는 어떻게 만드나요? | [암호 인벤토리 만드는 법](https://aurelabs.co.kr/solutions/pqc/crypto-inventory) |
| 바꾸면 느려지나요? | [PQC 성능 벤치마크](https://aurelabs.co.kr/solutions/pqc/benchmark) |
| KISA 가이드에는 어떻게 대응하나요? | [KISA 민간 가이드 대응표](https://aurelabs.co.kr/solutions/pqc/kisa-guide) |
| 프로젝트는 어떤 순서로 하나요? | [26주 전환 방법론](https://aurelabs.co.kr/solutions/pqc/methodology) · [WBS](https://aurelabs.co.kr/solutions/pqc/wbs) |
| 보고서는 어떻게 생겼나요? | [분석 보고서 샘플](https://aurelabs.co.kr/solutions/pqc/sample-report) |
| 우리 시스템도 봐 줄 수 있나요? | [무료 시범 분석 신청](https://aurelabs.co.kr/solutions/pqc/pilot) — 서비스 1개를 2주 동안 읽기 전용으로 분석 |
| 그 밖의 질문 | [PQC 자주 묻는 질문](https://aurelabs.co.kr/faq) |

## 개발과 참여

```bash
python -X utf8 -m unittest discover -s tests -v
```

미탐 (놓친 암호)나 오탐 (잘못 잡은 암호)이 있으면 [이슈](https://github.com/aurelabs-source/aure-qport-discovery-lite/issues)로 알려 주세요. 짧은 예시 코드를 함께 적어 주시면 규칙을 고치기 쉽습니다. 실제 업무 코드, 키, 비밀번호는 올리지 마세요. 보안 문제는 공개 이슈 대신 admin@aurelabs.co.kr로 알려 주세요.

## 라이선스

[Apache License 2.0](LICENSE) · Copyright 2026 Aurelabs (오어랩스)

이 도구는 있는 그대로 제공하며, 결과가 규제나 인증 요건을 충족한다고 보증하지 않습니다.

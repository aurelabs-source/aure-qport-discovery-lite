"""AURE QPort Discovery Lite(pqc_scan.py) 시험.

- 표준 라이브러리 unittest만 쓴다. 인증서 시험만 `cryptography` 패키지가 있어야 하고, 없으면 건너뛴다.
- 스캐너는 명령줄 그대로(별도 프로세스) 실행한다. 출력은 임시 폴더에만 쓴다.
- 예시 폴더(tests/sample)와 시험 중에 만드는 인증서·키는 모두 시험용이다. 실제 키·비밀값은 없다.
- 탐지 규칙을 바꾸면 기대값(tests/expected/sample-findings.csv)도 함께 바꾸고 이유를 커밋 메시지에 적는다.

실행: python -X utf8 -m unittest discover -s tests -v   (저장소 맨 위에서)
"""
from __future__ import annotations

import ast
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "pqc_scan.py"
SAMPLE = HERE / "sample"
EXPECTED = HERE / "expected" / "sample-findings.csv"
CSV_FIELDS = ["id", "file", "line", "algorithm", "family", "primitive", "quantum_risk", "context", "key_size",
              "snippet", "exposure", "data_lifetime", "usage", "score", "priority", "recommendation", "source"]
# 예시 코드에 넣어 둔 '비밀값처럼 보이는' 시험용 문자열. 출력 어디에도 나오면 안 된다.
FAKE_SECRET = "ZXhhbXBsZS1ub3QtYS1yZWFsLXNlY3JldC12YWx1ZS0xMjM0NTY3ODkw"
KEY_JAVA = "payment-gateway/src/main/java/com/example/KeyService.java"
KR_JAVA = "payment-gateway/src/main/java/com/example/KrCrypto.java"
NGINX = "edge/nginx/nginx.conf"
APP_PY = "services/billing/app.py"


def run_scan(root: Path, out: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-X", "utf8", str(SCAN), str(root), "-o", str(out), *extra],
                          capture_output=True, text=True, encoding="utf-8")


def read_rows(out: Path) -> list[dict]:
    with (out / "findings.csv").open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def fresh_dir(prefix: str) -> Path:
    # 제외 규칙(*/build/* 등)은 절대 경로에 대고 맞추므로, 그런 이름이 없는 새 임시 폴더를 쓴다.
    d = Path(tempfile.mkdtemp(prefix=prefix))
    assert not any(p in ("build", "dist", "target", "vendor", "venv") for p in d.parts), d
    return d


class SampleScanTest(unittest.TestCase):
    """예시 폴더 한 번 스캔한 결과를 확인한다."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = fresh_dir("qport-lite-")
        cls.root = cls.tmp / "sample"
        shutil.copytree(SAMPLE, cls.root)
        cls.out = cls.tmp / "out"
        cls.proc = run_scan(cls.root, cls.out)
        if cls.proc.returncode != 0:
            raise AssertionError(cls.proc.stdout + cls.proc.stderr)
        cls.rows = read_rows(cls.out)
        cls.cbom = json.loads((cls.out / "cbom.json").read_text(encoding="utf-8"))
        cls.report = (cls.out / "report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def rows_at(self, file: str, line: int | None = None) -> list[dict]:
        return [r for r in self.rows if r["file"] == file and (line is None or r["line"] == str(line))]

    def one(self, file: str, line: int, algorithm: str) -> dict:
        hits = [r for r in self.rows_at(file, line) if r["algorithm"] == algorithm]
        self.assertEqual(1, len(hits), f"{algorithm} @ {file}:{line} — {self.rows_at(file, line)}")
        return hits[0]

    def test_cli_runs_and_writes_three_outputs(self):
        """명령줄 실행 — 종료 코드 0, 요약 줄(파일 7개·발견 20건·등급별 건수), 출력 파일 3개"""
        self.assertIn("[qport-discovery] files=7 findings=20 P1=5 P2=6 P3=6 P4=3", self.proc.stdout)
        for name in ("cbom.json", "findings.csv", "report.md"):
            self.assertTrue((self.out / name).is_file(), name)

    def test_source_code_crypto_calls(self):
        """소스코드 암호 호출 탐지 — Java(JCA)·Python·Node.js, 키 길이까지"""
        rsa = self.one(KEY_JAVA, 11, "RSA")
        self.assertEqual(("JCA keygen", "1024", "code"), (rsa["context"], rsa["key_size"], rsa["source"]))
        self.one(KEY_JAVA, 13, "ECB-mode")
        self.one(KEY_JAVA, 14, "MD5")
        self.assertEqual("JCA signature", self.one(KEY_JAVA, 15, "RSA")["context"])
        self.assertEqual("python keygen", self.one(APP_PY, 5, "EC")["context"])
        self.one(APP_PY, 6, "SHA-1")
        self.assertEqual("JWT signature", self.one("web/client/token.js", 4, "RSA")["context"])
        self.assertEqual("SAFE", self.one("web/client/token.js", 3, "AES-256")["quantum_risk"])

    def test_config_only_rules_and_excludes(self):
        """TLS 설정 규칙은 설정 파일에만 적용(코드 안의 prime256v1은 무시), node_modules는 제외"""
        self.assertEqual({"ECDH", "RSA", "AES-128"}, {r["algorithm"] for r in self.rows_at(NGINX, 5)})
        self.assertTrue(all(r["source"] == "config" for r in self.rows_at(NGINX)))
        self.assertEqual("DH", self.one(NGINX, 6, "DH")["algorithm"])
        self.assertEqual([], self.rows_at(KEY_JAVA, 16), "코드 파일의 곡선 이름 문자열은 설정 전용 규칙에 걸리지 않아야 함")
        self.assertFalse([r for r in self.rows if "node_modules" in r["file"]])

    def test_dependencies(self):
        """암호 라이브러리 의존성 — 이름·버전·권고, 등급 P3, CBOM의 library 구성요소"""
        deps = {r["algorithm"]: r for r in self.rows if r["source"] == "dependency"}
        self.assertEqual({"LIB:Bouncy Castle": "1.78", "LIB:pyca/cryptography": "41.0.0", "LIB:PyCryptodome": "3.19.0"},
                         {k: v["key_size"] for k, v in deps.items()})
        self.assertTrue(all(v["priority"] == "P3" and v["quantum_risk"] == "INFO" for v in deps.values()))
        libs = {c["name"]: c.get("version") for c in self.cbom["components"] if c["type"] == "library"}
        self.assertEqual({"Bouncy Castle": "1.78", "pyca/cryptography": "41.0.0", "PyCryptodome": "3.19.0"}, libs)

    def test_hybrid_and_pqc(self):
        """하이브리드 그룹(X25519MLKEM768)은 Hybrid-KEM으로만 잡고 구성요소 X25519를 기존 방식으로 잡지 않음, PQC 언급 식별"""
        self.assertEqual(["Hybrid-KEM"], [r["algorithm"] for r in self.rows_at(NGINX, 4)])
        self.assertEqual(("PQC", "P4", "0"), tuple(self.one(NGINX, 4, "Hybrid-KEM")[k] for k in ("quantum_risk", "priority", "score")))
        self.assertEqual("PQC", self.one(APP_PY, 7, "ML-KEM")["quantum_risk"])
        self.assertIn("PQC/하이브리드 적용 흔적: 있음", self.report)

    def test_korean_algorithms(self):
        """SEED·KCDSA는 식별, ARIA는 탐지 규칙이 없어 잡히지 않는 것이 현재 동작"""
        self.assertEqual("MEDIUM", self.one(KR_JAVA, 5, "SEED")["quantum_risk"])
        self.assertEqual("HIGH", self.one(KR_JAVA, 6, "KCDSA")["quantum_risk"])
        # 규칙을 추가하면 이 줄과 기대값 파일을 함께 바꾼다.
        self.assertEqual([], self.rows_at(KR_JAVA, 7))

    def test_provisional_priority(self):
        """잠정 등급 — 점수 = 쓰임+노출+보존(경로 추정 최고 20)+난이도, 짧은 RSA·외부 취약 알고리즘은 P1"""
        rsa = self.one(KEY_JAVA, 11, "RSA")   # 키 교환 40 + 외부 25 + 장기 20 + 코드 6
        self.assertEqual(("key-exchange", "external", "long", "91", "P1"),
                         (rsa["usage"], rsa["exposure"], rsa["data_lifetime"], rsa["score"], rsa["priority"]))
        self.assertEqual("P1", self.one(KEY_JAVA, 13, "ECB-mode")["priority"])   # WEAK + 외부
        sha1 = self.one(APP_PY, 6, "SHA-1")                                      # WEAK + 내부, 해시 5+10+10+6
        self.assertEqual(("31", "P2"), (sha1["score"], sha1["priority"]))
        aes = self.one(KEY_JAVA, 13, "AES")                                      # MEDIUM은 P3이 상한
        self.assertEqual(("61", "P3"), (aes["score"], aes["priority"]))
        self.assertEqual({"P1", "P2", "P3", "P4"}, {r["priority"] for r in self.rows})

    def test_cyclonedx_cbom(self):
        """CycloneDX 1.6 CBOM — 알고리즘별 구성요소와 발견 위치, 양자 보안 수준, bom-ref 중복 없음"""
        self.assertEqual(("CycloneDX", "1.6"), (self.cbom["bomFormat"], self.cbom["specVersion"]))
        refs = [c["bom-ref"] for c in self.cbom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        algos = {c["name"]: c for c in self.cbom["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
        self.assertEqual(0, algos["RSA-1024"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"])
        self.assertEqual(5, algos["AES-256"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"])
        occ = [(o["location"], o["line"]) for o in algos["RSA"]["evidence"]["occurrences"]]
        expected = sorted((r["file"], int(r["line"])) for r in self.rows if r["algorithm"] == "RSA" and r["key_size"] == "")
        self.assertEqual(expected, sorted(occ))
        tool = self.cbom["metadata"]["tools"]["components"][0]
        self.assertEqual(("AURE QPort Discovery Lite (pqc_scan.py)", "0.3.1"), (tool["name"], tool["version"]))

    def test_findings_csv_and_report(self):
        """발견 목록 CSV(열 순서·등급순 정렬)와 요약 리포트(6개 절, 등급 건수가 CSV와 같음)"""
        with (self.out / "findings.csv").open(encoding="utf-8-sig", newline="") as fh:
            self.assertEqual(CSV_FIELDS, next(csv.reader(fh)))
        keys = [(r["priority"], -int(r["score"])) for r in self.rows]
        self.assertEqual(sorted(keys), keys)
        for n, title in enumerate(["잠정 등급 요약", "양자 위험도 분포", "알고리즘별 사용 빈도", "양자취약 암호가 집중된 파일", "P1 상세", "한계와 다음 단계"], 1):
            self.assertIn(f"## {n}. {title}", self.report)
        for p in ("P1", "P2", "P3", "P4"):
            n = sum(r["priority"] == p for r in self.rows)
            self.assertRegex(self.report, rf"\| {p} \| [^|]+ \| {n} \|")

    def test_secret_like_strings_masked(self):
        """근거 코드 조각에서 32자 이상 연속 문자열을 ***로 가림 — 어떤 출력 파일에도 원문이 없음"""
        self.assertIn('String token = "***"', self.one(KEY_JAVA, 15, "RSA")["snippet"])
        for name in ("cbom.json", "findings.csv", "report.md"):
            self.assertNotIn(FAKE_SECRET, (self.out / name).read_text(encoding="utf-8-sig"), name)

    def test_existing_behavior_unchanged(self):
        """예시 폴더의 발견 목록 전체(id 제외 16개 열)가 기대값 파일과 같음 — 기존 동작 유지 확인"""
        with EXPECTED.open(encoding="utf-8", newline="") as fh:
            expected = list(csv.DictReader(fh))
        fields = CSV_FIELDS[1:]
        as_set = lambda rows: sorted(tuple(r[f] for f in fields) for r in rows)  # noqa: E731
        self.assertEqual(as_set(expected), as_set(self.rows))


class CiGateTest(unittest.TestCase):
    """--fail-on 게이트와 종료 코드."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = fresh_dir("qport-lite-gate-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_fail_on_gate(self):
        """P1이 있으면 --fail-on P1·P2 모두 1, none 0 / P4만 있으면 --fail-on P2도 0 / 폴더가 아니면 2"""
        root = self.tmp / "sample"
        shutil.copytree(SAMPLE, root)
        self.assertEqual(1, run_scan(root, self.tmp / "o1", "--fail-on", "P1").returncode)
        self.assertEqual(1, run_scan(root, self.tmp / "o2", "--fail-on", "P2").returncode)
        self.assertEqual(0, run_scan(root, self.tmp / "o3", "--fail-on", "none").returncode)
        clean = self.tmp / "clean"
        clean.mkdir()
        (clean / "a.js").write_text('const c = crypto.createCipheriv("aes-256-gcm", k, iv);\n', encoding="utf-8")
        p = run_scan(clean, self.tmp / "o4", "--fail-on", "P2")
        self.assertEqual(0, p.returncode, p.stdout)
        self.assertIn("P1=0 P2=0 P3=0 P4=1", p.stdout)
        bad = run_scan(self.tmp / "no-such-dir", self.tmp / "o5")
        self.assertEqual(2, bad.returncode)
        self.assertIn("디렉터리가 아님", bad.stderr)


class ExcludeRuleTest(unittest.TestCase):
    """제외 규칙은 스캔 대상 안의 상대 경로에만 적용한다.

    v0.2.0은 제외 패턴(*/build/* 등)을 절대 경로에 맞춰서, 스캔 대상이 그런 이름의 폴더 아래에 있으면
    경고 없이 파일 0개로 끝났다(위험 자산을 놓치는 방향의 오류)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = fresh_dir("qport-lite-excl-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def summary(self, root: Path, out_name: str, *extra: str) -> str:
        p = run_scan(root, self.tmp / out_name, *extra)
        self.assertEqual(0, p.returncode, p.stdout + p.stderr)
        return p.stdout.splitlines()[0]

    def test_scan_root_under_excluded_folder_names(self):
        """스캔 대상이 build·dist·target·vendor·venv 폴더 아래에 있거나 그 이름이어도 예시 폴더와 같은 결과(파일 7개, 발견 20건)"""
        expected = "[qport-discovery] files=7 findings=20 P1=5 P2=6 P3=6 P4=3"
        for i, parent in enumerate(["build", "dist", "target", "vendor", "venv"]):
            root = self.tmp / parent / "proj"
            shutil.copytree(SAMPLE, root)
            self.assertEqual(expected, self.summary(root, f"o-parent-{i}"), parent)
        named = self.tmp / "named" / "build"      # 스캔 대상 폴더 이름 자체가 build
        shutil.copytree(SAMPLE, named)
        self.assertEqual(expected, self.summary(named, "o-named"))

    def test_excludes_still_apply_inside_root(self):
        """스캔 대상 안의 build·node_modules 폴더, 대상 안에 둔 출력 폴더, --exclude 상대 패턴은 그대로 제외"""
        root = self.tmp / "inner"
        shutil.copytree(SAMPLE, root)
        (root / "build").mkdir()
        (root / "build" / "Gen.java").write_text('Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");\n', encoding="utf-8")
        # 출력 폴더를 대상 안에 두고 두 번 스캔해도 두 번째 스캔이 첫 번째 출력(cbom.json 등)을 읽지 않음
        self.assertIn("files=7 findings=20", self.summary(root, "inner/pqc-out"))
        self.assertIn("files=7 findings=20", self.summary(root, "inner/pqc-out"))
        # --exclude는 대상 안 상대 경로에 맞춘다: services/ 아래 3개 파일(발견 6건)이 빠진다
        other = self.tmp / "exclude-arg"
        shutil.copytree(SAMPLE, other)
        self.assertIn("files=4 findings=14", self.summary(other, "o-ex", "--exclude", "*/services/*"))


try:
    from cryptography import x509 as _x509  # noqa: F401
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography 패키지가 없어 인증서 분석 시험을 건너뜀")
class CertificateTest(unittest.TestCase):
    """시험 때마다 새로 만든 시험용 인증서·키 파일을 분석한다."""

    @classmethod
    def setUpClass(cls):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID

        cls.tmp = fresh_dir("qport-lite-cert-")
        root = cls.tmp / "pki"
        root.mkdir()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "qport-test")])
        start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(start).not_valid_after(start + dt.timedelta(days=365))
                .sign(key, hashes.SHA256()))
        (root / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        ec_key = ec.generate_private_key(ec.SECP256R1())
        (root / "client.pub").write_bytes(ec_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        cls.private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
        (root / "server.key").write_bytes(cls.private_pem)
        cls.out = cls.tmp / "out"
        cls.proc = run_scan(root, cls.out)
        cls.rows = read_rows(cls.out)
        cls.cbom = json.loads((cls.out / "cbom.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_certificate_and_key_files(self):
        """X.509 인증서(알고리즘·키 길이·서명 해시·만료일)와 공개키·개인키 파일 분석, 키 값은 출력에 남기지 않음"""
        self.assertEqual(0, self.proc.returncode, self.proc.stderr)
        by_file = {r["file"]: r for r in self.rows}
        crt = by_file["server.crt"]
        self.assertEqual(("RSA", "2048", "certificate", "signature"), (crt["algorithm"], crt["key_size"], crt["source"], crt["usage"]))
        self.assertEqual("X.509 cert (sig hash sha256, expires 2027-01-01)", crt["context"])
        self.assertEqual("subject=CN=qport-test", crt["snippet"])
        pub = by_file["client.pub"]
        self.assertEqual(("ECDSA", "secp256r1", "key file"), (pub["algorithm"], pub["key_size"], pub["context"]))
        self.assertEqual(("RSA", "2048"), (by_file["server.key"]["algorithm"], by_file["server.key"]["key_size"]))
        kinds = {c["name"]: c["cryptoProperties"] for c in self.cbom["components"]}
        self.assertEqual({"subjectName": "CN=qport-test", "notValidAfter": "2027-01-01T00:00:00Z"},
                         kinds["RSA-2048 @ server.crt"]["certificateProperties"])
        self.assertEqual("private-key", kinds["RSA-2048 @ server.key"]["relatedCryptoMaterialProperties"]["type"])
        body = b"".join(self.private_pem.splitlines()[1:-1]).decode()
        for name in ("cbom.json", "findings.csv", "report.md"):
            text = (self.out / name).read_text(encoding="utf-8-sig")
            self.assertNotIn(body[:40], text, name)
            self.assertNotIn("PRIVATE KEY-----", text, name)


class PublicReleaseTest(unittest.TestCase):
    """README에 적은 약속(네트워크 미사용, 비밀값 가림, 콘솔 호환)을 확인한다."""

    def setUp(self):
        self.tmp = fresh_dir("qport-lite-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_imports_no_network_modules(self):
        """표준 라이브러리의 정해진 모듈과 선택 패키지 cryptography만 불러온다(네트워크·프로세스 실행 모듈 없음)"""
        found = set()
        for node in ast.walk(ast.parse(SCAN.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                found.add(node.module.split(".")[0])
        self.assertLessEqual(found, {"__future__", "argparse", "collections", "csv", "cryptography", "dataclasses", "datetime",
                                     "fnmatch", "hashlib", "json", "os", "pathlib", "re", "sys", "uuid"})

    def test_dependency_lines_are_masked(self):
        """의존성 줄에 든 긴 비밀값도 결과에 남기지 않는다"""
        root = self.tmp / "app"
        root.mkdir()
        (root / "requirements.txt").write_text(f"cryptography==41.0.0 --hash={FAKE_SECRET}\n", encoding="utf-8")
        self.assertEqual(0, run_scan(root, self.tmp / "out").returncode)
        self.assertEqual("LIB:pyca/cryptography", read_rows(self.tmp / "out")[0]["algorithm"])
        for name in ("cbom.json", "findings.csv", "report.md"):
            self.assertNotIn(FAKE_SECRET, (self.tmp / "out" / name).read_text(encoding="utf-8-sig"), name)

    def test_console_without_korean(self):
        """한글을 표시하지 못하는 콘솔에서도 정상 종료한다"""
        env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
        for args in (["--help"], [str(SAMPLE), "-o", str(self.tmp / "out")]):
            p = subprocess.run([sys.executable, str(SCAN), *args], capture_output=True, env=env)
            self.assertEqual(0, p.returncode, p.stderr)


if __name__ == "__main__":
    unittest.main()

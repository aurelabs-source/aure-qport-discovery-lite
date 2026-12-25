# AURE QPort Discovery Lite

**Where in your code are RSA and ECC?** This Python tool scans source code, configuration files and certificates for cryptography that quantum computers threaten, then writes a crypto inventory and a CBOM (CycloneDX 1.6).

[한국어](README.md) · Made by [AURE Labs](https://aurelabs.co.kr/en)

**➡ [Post-quantum cryptography (PQC) migration at aurelabs.co.kr](https://aurelabs.co.kr/en/solutions/pqc)** · [What is PQC?](https://aurelabs.co.kr/en/solutions/pqc/what-is-pqc) · [Free pilot analysis](https://aurelabs.co.kr/en/solutions/pqc/pilot) · [FAQ](https://aurelabs.co.kr/en/faq)

- **One file, nothing to install.** `pqc_scan.py` needs only the Python standard library.
- **Nothing leaves your computer.** It makes no network connections. The results are three local files.
- **Korean algorithms included.** It finds SEED, KCDSA, EC-KCDSA and the names of the Korean post-quantum algorithms (KpqC).
- **Works in CI.** It can fail a build when high-priority findings appear.

Reports and command-line messages are in Korean. File names, algorithm names, column names and grades (P1–P4) are in English.

## Quick start

Requires Python 3.9 or later.

```bash
git clone https://github.com/aurelabs-source/aure-qport-discovery-lite.git
cd aure-qport-discovery-lite
python pqc_scan.py ../my-project -o ./pqc-scan-out
```

Install the optional `cryptography` package to read the algorithm and length of certificates and key files. Without it, the tool guesses from the first line of the file.

```bash
python -m pip install cryptography
```

Scanning the sample folder in this repository prints:

```text
[qport-discovery] files=7 findings=20 P1=5 P2=6 P3=6 P4=3
```

| File | Contents |
|---|---|
| `report.md` | Counts by grade, algorithm frequency, files with the most vulnerable cryptography, P1 details |
| `findings.csv` | Every finding: file, line, algorithm, grade and suggested replacement |
| `cbom.json` | Cryptography bill of materials in CycloneDX 1.6 format |

## What it finds

- **Source code:** Java and Kotlin (JCA), Android Keystore, iOS (Security, CryptoKit), .NET, C and C++ (OpenSSL), Python, Node.js, Go, JWT signatures
- **Configuration:** TLS cipher suites, SSH key exchange, curve names
- **Certificates and key files:** key type and length, signature hash, expiry date
- **Libraries:** Bouncy Castle, OpenSSL, node-forge, jsonwebtoken, pyca/cryptography, PyCryptodome, golang.org/x/crypto, liboqs
- **PQC already in use:** ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, hybrids such as X25519MLKEM768, KpqC

## Grades

Each finding is scored out of 100: usage 40, exposure 25, data lifetime 25, migration effort 10. Key exchange scores highest because traffic collected today can be decrypted later.

| Grade | Criteria |
|---|---|
| P1 | Key exchange or key encryption scoring 70 or more; RSA, DSA or DH below 2048 bits; already broken algorithms (MD5, DES and so on) that are exposed |
| P2 | Score of 50 or more; already broken algorithms used internally; unknown algorithms a person must check |
| P3 | Other RSA and ECC; symmetric ciphers that need longer keys; library versions to check |
| P4 | Already safe or already using PQC |

**Grades are provisional.** Exposure and lifetime are guessed from words in the file path, so someone who knows the system must confirm them. The criteria follow our published [PQC migration methodology](https://aurelabs.co.kr/en/solutions/pqc/methodology).

## Options

| Option | Meaning |
|---|---|
| `-o`, `--out` | Output folder (default `pqc-scan-out`) |
| `--exclude` | Path patterns to skip, separated by spaces, such as `--exclude '*/legacy/*'` |
| `--fail-on P1` \| `P2` | Exit with code 1 if findings of that grade or higher exist |

The tool skips `.git`, `node_modules`, `build`, `dist`, `target`, `vendor` and `venv` folders and files over 2 MB.

## Limits

- Detection uses regular expressions. It can match names in comments and strings, and it can miss things.
- It does not see cryptography hidden behind shared functions, algorithms set at run time or values negotiated on the wire.
- Algorithms such as ARIA and LEA are detected by the full QPort solution.
- It does not check HSMs, KMS, database encryption or outside services.
- An empty result does not mean that no cryptography is used.

## Before you share results

Result files contain file paths, single lines of code and certificate subject names. Strings of 32 or more characters are replaced with `***`, but **shorter passwords and tokens are not**. Check the files before sending them to anyone. Unencrypted private key files are opened in memory only to find their type and length; key values are never written to the results.

## More

This is the scanner from Discovery, part of the [AURE QPort](https://aurelabs.co.kr/en/solutions/pqc) product family. The product adds TLS and SSH collection, keystore analysis, entry of outside connections and comparison with earlier results.

### PQC pages at aurelabs.co.kr

| Topic | Page |
|---|---|
| How we support PQC migration | [AURE QPort](https://aurelabs.co.kr/en/solutions/pqc) |
| The basics | [What is post-quantum cryptography?](https://aurelabs.co.kr/en/solutions/pqc/what-is-pqc) |
| How a project runs | [26-week methodology](https://aurelabs.co.kr/en/solutions/pqc/methodology) and [WBS](https://aurelabs.co.kr/en/solutions/pqc/wbs) |
| What a report looks like | [Sample analysis report](https://aurelabs.co.kr/en/solutions/pqc/sample-report) |
| An analysis of your own system | [Request a free pilot analysis](https://aurelabs.co.kr/en/solutions/pqc/pilot) |
| Common questions | [FAQ](https://aurelabs.co.kr/en/faq) |

Report missed or wrong findings as an [issue](https://github.com/aurelabs-source/aure-qport-discovery-lite/issues) with a short code example. Do not post real business code, keys or passwords. Send security problems to admin@aurelabs.co.kr instead of opening a public issue.

## License

[Apache License 2.0](LICENSE) · Copyright 2026 Aurelabs

The tool is provided as is. We do not guarantee that its results meet any regulatory or certification requirement.

"""Repository scanners: code (12 languages), dependencies, configs/IaC, key material."""
import os
import unittest
from collections import defaultdict

from helpers import HAS_OPENSSL, PQ_GOOD, VULN, TempRepo

from pqcaudit.model import RISK_STATUSES
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.configs import scan_config

# path -> rule ids that must fire there (a subset check: new rules may add more)
EXPECTED = {
    "py/crypto_util.py": {"PY-RSA-KEYGEN", "PY-EC-KEYGEN", "PY-ECDH", "PY-X25519", "PY-TLS-LEGACY", "PY-WEAK-HASH",
                          "ANY-PQ-PRESTANDARD"},
    "js/server.ts": {"JS-KEYGEN", "JS-ECDH", "JS-SIGN", "JS-TLS-LEGACY", "JS-TLS-GROUPS", "JS-WEAK-HASH",
                     "ANY-JWT-ALG"},
    "java/KeyService.java": {"JAVA-KPG", "JAVA-SIG", "JAVA-KEYAGREE", "JAVA-RSA-CIPHER", "JAVA-SSLCTX-TLS12",
                             "JAVA-WEAK-HASH"},
    "go/main.go": {"GO-RSA-SIGN", "GO-ECDSA", "GO-ELLIPTIC", "GO-WEAK-HASH", "GO-TLS-LEGACY", "GO-CURVE-PREFS"},
    "go/go.mod": {"RUNTIME-NO-PQ", "DEP-CRYPTO-LIB"},
    "c/tls_client.c": {"C-RSA", "C-TLS-GROUPS", "C-TLS-PROTO-VERSION", "C-WEAK-CIPHER"},
    "cs/Crypto.cs": {"CS-RSA", "CS-ECDSA", "CS-CURVE", "CS-ECDH", "CS-TLS-LEGACY", "CS-WEAK-HASH"},
    "rust/src/lib.rs": {"RS-RSA", "RS-EC", "RS-X25519"},
    "ruby/signer.rb": {"RB-RSA", "RB-EC", "RB-JWT", "RB-WEAK-HASH"},
    "php/sign.php": {"PHP-KEYTYPE", "PHP-OPENSSL", "PHP-JWT"},
    "swift/Keys.swift": {"SWIFT-CRYPTOKIT-EC", "SWIFT-CURVE25519", "SWIFT-SECKEY", "SWIFT-WEAK-HASH"},
    "deploy/nginx.conf": {"CFG-NGINX-GROUPS", "CFG-NGINX-PROTOCOLS-LEGACY", "CFG-NGINX-PROTOCOLS-NO-TLS13"},
    "deploy/sshd_config": {"CFG-SSH-KEX", "CFG-SSH-HOSTKEYALGS", "CFG-SSH-CIPHERS"},
    "deploy/main.tf": {"CFG-AWS-ELB-POLICY", "CFG-AWS-KMS-SPEC", "TF-TLS-PRIVATE-KEY"},
    "deploy/k8s/cert.yaml": {"K8S-CERTMANAGER-KEY"},
    "package.json": {"DEP-CRYPTO-LIB"},
    "requirements.txt": {"DEP-CRYPTO-LIB"},
}


def by_path(inv):
    d = defaultdict(set)
    for f in inv["findings"]:
        d[f["path"]].add(f["rule_id"])
    return d


class VulnerableFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv = scan_repo(VULN)
        cls.paths = by_path(cls.inv)

    def test_every_expected_rule_fires(self):
        for path, rules in EXPECTED.items():
            with self.subTest(path=path):
                self.assertTrue(rules <= self.paths.get(path, set()),
                                f"missing {sorted(rules - self.paths.get(path, set()))} in {path}")

    def test_ten_languages_detected(self):
        self.assertEqual(set(self.inv["languages"]),
                         {"python", "javascript", "java", "go", "c", "csharp", "rust", "ruby", "php", "swift"})

    def test_statuses(self):
        st = {(f["path"], f["rule_id"]): f["status"] for f in self.inv["findings"]}
        self.assertEqual(st[("py/crypto_util.py", "PY-WEAK-HASH")], "classically-broken")
        self.assertEqual(st[("go/main.go", "GO-TLS-LEGACY")], "classically-broken")
        self.assertEqual(st[("go/main.go", "GO-RSA-SIGN")], "quantum-vulnerable")
        self.assertEqual(st[("py/crypto_util.py", "ANY-PQ-PRESTANDARD")], "pq-prestandard")
        self.assertEqual(st[("c/tls_client.c", "C-WEAK-CIPHER")], "classically-broken")

    def test_ids_are_stable_and_unique(self):
        again = scan_repo(VULN)
        ids = [f["id"] for f in self.inv["findings"]]
        self.assertEqual(ids, [f["id"] for f in again["findings"]])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(i.startswith("F-") for i in ids))


class PqGoodFixture(unittest.TestCase):
    def test_no_risk_findings_and_positive_signals(self):
        inv = scan_repo(PQ_GOOD)
        risky = [(f["path"], f["rule_id"], f["status"]) for f in inv["findings"] if f["status"] in RISK_STATUSES]
        self.assertEqual(risky, [])
        algs = {f["algorithm"] for f in inv["findings"] if f["status"] == "pq-safe"}
        self.assertTrue({"ML-KEM-1024", "ML-DSA-87"} <= algs, algs)
        rules = {f["rule_id"] for f in inv["findings"]}
        self.assertIn("GO-MLKEM1024", rules)
        self.assertIn("GO-CURVE-PREFS", rules)


class CodeRuleBehaviour(unittest.TestCase):
    def rules(self, src, path, langs):
        return {f.rule_id for f in scan_code(src, path, langs)}

    def test_comments_are_ignored(self):
        self.assertEqual(self.rules("# key = rsa.generate_private_key(65537, 2048)\n", "a.py", ["python"]), set())
        self.assertEqual(self.rules("// rsa.GenerateKey(rand.Reader, 2048)\nimport \"crypto/rsa\"\n", "a.go", ["go"]),
                         set())

    def test_import_guards(self):
        self.assertEqual(self.rules("k = RSA.generate(2048)\n", "a.py", ["python"]), set())
        self.assertIn("PY-RSA-PYCRYPTODOME",
                      self.rules("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n", "a.py", ["python"]))

    def test_cnsa_vs_nist_groups(self):
        def status(groups):
            fs = scan_config(f"server {{\n  ssl_ecdh_curve {groups};\n}}\n", "nginx.conf")
            return {f.status for f in fs if f.rule_id == "CFG-NGINX-GROUPS"}
        self.assertEqual(status("SecP384r1MLKEM1024"), {"pq-safe"})
        self.assertEqual(status("X25519MLKEM768"), {"pq-safe-not-cnsa"})
        self.assertEqual(status("X25519:prime256v1"), {"quantum-vulnerable"})


class WalkOptions(unittest.TestCase):
    def test_vendored_dirs_skipped_unless_requested(self):
        repo = TempRepo()
        try:
            nm = os.path.join(repo.path, "node_modules", "lib")
            os.makedirs(nm)
            with open(os.path.join(nm, "index.js"), "w", encoding="utf-8") as fh:
                fh.write("const e = crypto.createECDH('prime256v1');\n")
            vendored = lambda inv: [f for f in inv["findings"] if f["path"].startswith("node_modules/")]  # noqa: E731
            self.assertEqual(vendored(scan_repo(repo.path)), [])
            self.assertTrue(vendored(scan_repo(repo.path, include_vendored=True)))
            self.assertFalse(any(f["path"].startswith("go/") for f in scan_repo(repo.path, excludes=["go/*"])["findings"]))
        finally:
            repo.cleanup()


@unittest.skipUnless(HAS_OPENSSL, "openssl CLI not available")
class KeyMaterial(unittest.TestCase):
    def test_committed_private_key_reported_without_material(self):
        repo = TempRepo(material=True)
        try:
            inv = scan_repo(repo.path)
            keys = [f for f in inv["findings"] if f["path"] == "certs/server.key"]
            certs = [f for f in inv["findings"] if f["path"] == "certs/server.crt"]
            self.assertTrue(keys and certs)
            self.assertEqual(keys[0]["category"], "key")
            self.assertEqual(keys[0]["key_size"], 2048)
            self.assertEqual(certs[0]["algorithm"], "RSA")
            dumped = repr(inv)
            for line in repo.secrets:
                self.assertNotIn(line, dumped)
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()

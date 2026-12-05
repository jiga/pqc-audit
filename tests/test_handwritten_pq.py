"""Hand-written ML-KEM / ML-DSA arithmetic (ANY-PQ-HANDWRITTEN).

The IAB post-quantum authentication workshop (IETF blog, 2026-11-12) asked reviews to flag cryptography that agents
write themselves. The rule needs the modulus q next to at least two kinds of lattice arithmetic, so the constant alone,
comments, test vectors and vendored copies of vetted libraries stay quiet.
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import date

from helpers import AS_OF, cli

from pqcaudit import playbooks
from pqcaudit.model import UNKNOWN
from pqcaudit.risk import OWNER_ROLE, handwritten_in, score_finding
from pqcaudit.rules.code_rules import HANDWRITTEN_PQ, HANDWRITTEN_PQ_VECTORS, HANDWRITTEN_PQ_VENDORED
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.code import scan_code

RULE = "ANY-PQ-HANDWRITTEN"

# what an agent writes when asked for "ML-KEM without dependencies"
MLKEM_PY = '''"""ML-KEM-768, written from FIPS 203."""
import hashlib

Q = 3329
N = 256
ZETAS = [1, 1729, 2580, 3289, 2642, 630, 1897, 848]


def ntt(f):
    f = list(f)
    k, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k % len(ZETAS)]
            k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def compress(x, d):
    return ((x << d) + Q // 2) // Q % (1 << d)


def sample_ntt(seed):
    return [b % Q for b in hashlib.shake_128(seed).digest(3 * N)][:N]
'''

MLDSA_GO = """package mldsa

const q = 8_380_417

func invNTT(a *[256]int32) {
\tfor i := range a {
\t\ta[i] = montgomeryReduce(int64(a[i]))
\t}
}

func montgomeryReduce(a int64) int32 { return int32(a % q) }

func power2Round(a int32) (int32, int32) { return a >> 13, a & 0x1fff }
"""

KYBER_C = """#include <stdint.h>
#include "params.h"
#define KYBER_Q 3329

int16_t barrett_reduce(int16_t a) {
  int16_t t = ((int32_t)20159 * a + (1 << 25)) >> 26;
  return a - t * KYBER_Q;
}

void poly_ntt(poly *r) {
  ntt(r->coeffs);
  poly_reduce(r);
}
"""


def hits(src, path, lang):
    return [f for f in scan_code(src, path, [lang]) if f.rule_id == RULE]


class Fires(unittest.TestCase):
    def test_synthetic_python_ntt(self):
        (f,) = hits(MLKEM_PY, "app/crypto/mlkem.py", "python")
        self.assertEqual((f.algorithm, f.primitive, f.function, f.status, f.line), ("ML-KEM", "kem",
                                                                                     "key-establishment", UNKNOWN, 4))
        self.assertEqual((f.remediation, f.confidence, f.nsa_action, f.in_test), ("hand-written-pq", "medium", 5,
                                                                                   False))
        self.assertEqual(f.snippet, "Q = 3329")
        self.assertEqual(f.evidence, "q = 3329 with NTT, zetas table, compress/decompress or sampling")
        self.assertFalse(f.nist_pq_safe or f.cnsa2_compliant)

    def test_ml_dsa_with_digit_separators_and_camel_case(self):
        (f,) = hits(MLDSA_GO, "internal/sig/mldsa.go", "go")
        self.assertEqual((f.algorithm, f.primitive, f.function, f.line), ("ML-DSA", "signature", "authentication", 3))
        self.assertEqual(f.evidence, "q = 8380417 with NTT, Barrett/Montgomery reduction, compress/decompress or "
                                     "sampling")

    def test_named_modulus_in_c(self):
        (f,) = hits(KYBER_C, "src/kem/poly.c", "c")
        self.assertEqual((f.algorithm, f.line), ("ML-KEM", 3))
        self.assertEqual(f.evidence, "q = 3329 (KYBER_Q) with NTT, Barrett/Montgomery reduction, poly_/polyvec_ "
                                     "functions")

    def test_both_algorithms_in_one_file(self):
        src = MLKEM_PY + "\nDSA_Q = 8380417\n"
        self.assertEqual([f.algorithm for f in hits(src, "lib/pq.py", "python")], ["ML-KEM", "ML-DSA"])

    def test_hex_and_suffixed_literals(self):
        for lit in ("0xD01", "0x0d01", "3329u16", "3329_i16", "3_329"):
            rs = f"const Q: i16 = {lit};\nfn ntt(a: &mut [i16; 256]) {{}}\nfn fqmul(a: i16, b: i16) -> i16 {{ a }}\n"
            self.assertEqual([f.algorithm for f in hits(rs, "src/kem.rs", "rust")], ["ML-KEM"], lit)

    def test_rust_test_module_is_marked_in_test(self):
        rs = ("pub fn kem() {}\n\n#[cfg(test)]\nmod tests {\n    const Q: i16 = 3329;\n"
              "    fn ntt() {}\n    fn zetas() {}\n}\n")
        self.assertEqual([(f.line, f.in_test) for f in hits(rs, "src/kem.rs", "rust")], [(5, True)])


class Quiet(unittest.TestCase):
    def test_vendored_copies_of_vetted_libraries(self):
        for path in ("third_party/pqclean/crypto_kem/ml-kem-768/clean/poly.py", "vendor/liboqs/src/kem/ntt.py",
                     "deps/mlkem-native/mlkem/poly.py", "third_party/boringssl/crypto/mlkem/mlkem.py",
                     "external/aws-lc/crypto/fipsmodule/ml_kem/ml_kem.py", "ext/aws_lc_rs/src/kem.py",
                     "rustcrypto/ml-kem/src/algebra.py", "registry/ml-kem-0.2.1/src/algebra.py",
                     "libcrux/libcrux-ml-kem/src/ntt.py", "libcrux_internal.py", "libcrux-mlkem-mldsa.py",
                     "pkg/mod/github.com/cloudflare/circl@v1.6.1/kem/mlkem/internal/ntt.py",
                     "core/src/main/java/org/bouncycastle/pqc/crypto/mlkem/Ntt.py", "bc-java/core/Ntt.py",
                     "node_modules/@noble/post-quantum/ml-kem.py", "third_party/openssl/crypto/ml_kem/ml_kem.py",
                     "lib/wolfssl/wolfcrypt/src/wc_mlkem_poly.py", "src/PQClean/poly.py"):
            self.assertEqual(hits(MLKEM_PY, path, "python"), [], path)

    def test_lookalike_paths_still_fire(self):
        for path in ("src/circle/ntt.py", "app/nssutil/kem.py", "lib/opensslish/kem.py", "src/bcrypt/kem.py",
                     "src/kem/vector.py"):
            self.assertEqual(len(hits(MLKEM_PY, path, "python")), 1, path)

    def test_tests_and_test_vectors(self):
        for path in ("tests/test_mlkem.py", "src/mlkem_test.go", "test/kem.c", "src/kat.py", "mlkem/kats/gen.py",
                     "src/test_vectors.py", "crypto/testvectors/mlkem.py", "ref/PQCgenKAT_kem.py",
                     "acvp/mlkem.py", "wycheproof/mlkem.py", "benches/ntt.py", "examples/mlkem.py"):
            self.assertEqual(hits(MLKEM_PY, path, "python"), [], path)

    def test_a_file_that_merely_mentions_3329(self):
        src = ("MAX_BACKOFF_MS = 3329\nPORT = 8380417 % 65536\n\n\ndef retry(fn):\n"
               "    # the ntt and zetas of ML-KEM live in liboqs\n    return fn()\n")
        self.assertEqual(hits(src, "app/net/retry.py", "python"), [])

    def test_the_modulus_with_one_kind_of_arithmetic(self):
        # a Montgomery ladder in X25519 code that happens to contain 3329
        src = ("const LIMIT = 3329;\nfunction montgomeryLadder(k, u) { return u; }\n"
               "function montgomeryStep(a) { return a; }\n")
        self.assertEqual(hits(src, "src/x25519.js", "javascript"), [])

    def test_comments_and_docstrings_do_not_count(self):
        # libsignal's kem.rs names q = 3329 in a doc comment while it calls libcrux
        rs = ("/// Replaces the first coefficient with 3329 (= q): ntt, zetas, poly_compress.\n"
              "pub fn corrupt(pk: &mut [u8]) { pk[0] = 0; }\n")
        self.assertEqual(hits(rs, "rust/protocol/src/kem.rs", "rust"), [])
        py = '"""Q = 3329; ntt(); ZETAS; compress()"""\ndef wrap(): return oqs.KeyEncapsulation("ML-KEM-768")\n'
        self.assertEqual(hits(py, "app/kem.py", "python"), [])

    def test_calling_a_vetted_library(self):
        go = ('package kem\n\nimport "crypto/mlkem"\n\nfunc New() (*mlkem.DecapsulationKey1024, error) {\n'
              '\treturn mlkem.GenerateKey1024()\n}\n')
        self.assertEqual(hits(go, "internal/kem/kem.go", "go"), [])

    def test_regexes_stay_linear(self):
        paths = ["a/" * 2000, "libcrux" + "-" * 4000, "x" * 4000 + "/", "kat" * 1500, "_" * 4000]
        bodies = ["3" * 20000, "3329_" * 4000, "0x" + "0" * 20000, "KYBER" * 4000, "ntt_" * 5000]
        t = time.perf_counter()
        for p in paths:
            HANDWRITTEN_PQ_VENDORED.search(p)
            HANDWRITTEN_PQ_VECTORS.search(p)
        for b in bodies:
            for spec in HANDWRITTEN_PQ.values():
                spec["modulus"].search(b)
            scan_code(b + "\nQ = 3329\n", "src/x.py", ["python"])
        self.assertLess(time.perf_counter() - t, 2.0)


class Scoring(unittest.TestCase):
    ATTRS = dict(exposure="unknown", criticality="unknown", data_secrecy_years=25, asset_lifetime_years=5,
                 regulatory=["commercial"])

    def scored(self, src, path, lang, **attrs):
        (f,) = hits(src, path, lang)
        return score_finding(f, dict(self.ATTRS, **attrs), "cnsa2", date.fromisoformat(AS_OF), 2030)

    def test_floored_at_p2_with_a_review_deadline_and_no_hndl(self):
        r = self.scored(MLKEM_PY, "app/crypto/mlkem.py", "python")
        self.assertTrue(r["active"])
        self.assertEqual(r["tier"], "P2")
        self.assertFalse(r["hndl"], "an ML-KEM implementation is not harvest-now-decrypt-later exposed")
        self.assertEqual(r["deadline"], "2027-03-03")
        self.assertIn("unvetted implementation", r["deadline_label"])
        self.assertTrue(any("Hand-written ML-KEM arithmetic" in w for w in r["rationale"]))
        self.assertFalse(any("undetermined" in w for w in r["rationale"]))

    def test_context_can_raise_it(self):
        r = self.scored(MLKEM_PY, "app/crypto/mlkem.py", "python", exposure="internet",
                        criticality="mission-critical", regulatory=["nss"])
        self.assertGreaterEqual(r["score"], 40.0)
        self.assertFalse(r["hndl"])

    def test_active_under_every_profile(self):
        (f,) = hits(MLDSA_GO, "internal/sig/mldsa.go", "go")
        for profile in ("cnsa2", "nist", "eo14412"):
            r = score_finding(f, self.ATTRS, profile, date.fromisoformat(AS_OF), 2030)
            self.assertEqual((r["active"], r["tier"]), (True, "P2"), profile)

    def test_playbook_and_owner(self):
        pb = playbooks.get("hand-written-pq")
        self.assertEqual(pb["action"], 5)
        self.assertIn("vetted library", pb["title"])
        self.assertIn("hand-written-pq", OWNER_ROLE)


class RepoScan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-test-")
        self.repo = os.path.join(self.tmp, "repo")
        files = {"src/mlkem.py": MLKEM_PY, "third_party/pqclean/mlkem.py": MLKEM_PY,
                 "tests/test_mlkem.py": MLKEM_PY, "src/limits.py": "TIMEOUT = 3329\n"}
        for rel, body in files.items():
            os.makedirs(os.path.join(self.repo, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(self.repo, rel), "w", encoding="utf-8") as fh:
                fh.write(body)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_scan_repo_reports_only_the_application_copy(self):
        inv = scan_repo(self.repo)
        got = [(f["path"], f["algorithm"]) for f in inv["findings"] if f["rule_id"] == RULE]
        self.assertEqual(got, [("src/mlkem.py", "ML-KEM")])

    def test_reports_state_the_floor(self):
        out = os.path.join(self.tmp, "out")
        rc, log = cli("all", self.repo, "--as-of", AS_OF, "--out", out)
        self.assertEqual(rc, 0, log)
        expect = {"PQC_REMEDIATION_PLAN.md": "Hand-written ML-KEM or ML-DSA arithmetic: P2",
                  "executive.html": "Hand-written ML-KEM or ML-DSA arithmetic (code that is not from a vetted "
                                    "library) has a minimum tier of P2",
                  "engineering.html": "Hand-written ML-KEM or ML-DSA has a minimum of 40 (P2)"}
        for name, needle in expect.items():
            with open(os.path.join(out, name), encoding="utf-8") as fh:
                self.assertIn(needle, fh.read(), name)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            self.assertTrue(handwritten_in(json.load(fh)))
        self.assertFalse(handwritten_in({"issues": [{"rule_id": "PY-RSA-KEYGEN"}]}))


if __name__ == "__main__":
    unittest.main()

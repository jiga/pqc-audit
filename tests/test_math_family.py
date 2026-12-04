"""Mathematical family of each public-key algorithm, carried in the CBOM as pqc-audit:math-family.

The November 2026 quantum algorithm for Module-LWE / Module-SIS (galactic cost, no deployed parameter set affected)
made one question common: which components depend on structured lattices? The property answers it from the CBOM.
"""
import unittest

from helpers import AS_OF

from pqcaudit.reports.exports import cbom
from pqcaudit.rules.algorithms import classify, math_family


class Families(unittest.TestCase):
    def test_table(self):
        table = {
            "ML-KEM-768": "module-lattice", "ML-DSA-87": "module-lattice", "Kyber768": "module-lattice",
            "FN-DSA-512": "ntru-lattice", "Falcon-512": "ntru-lattice", "FrodoKEM-976": "unstructured-lattice",
            "SLH-DSA-SHA2-128s": "hash-based", "SPHINCS+": "hash-based", "LMS": "hash-based", "XMSS": "hash-based",
            "HSS": "hash-based", "HQC-128": "code-based", "Classic-McEliece": "code-based",
            "RSA": "integer-factorization", "RSA-PSS": "integer-factorization", "DH": "discrete-log",
            "DSA": "discrete-log", "ECDSA": "elliptic-curve", "Ed25519": "elliptic-curve", "X25519": "elliptic-curve",
            "P-256": "elliptic-curve", "secp256k1": "elliptic-curve", "BLS12-381": "pairing", "BN254": "pairing",
        }
        for alg, fam in table.items():
            self.assertEqual(math_family(alg), fam, alg)

    def test_hybrids_list_each_part(self):
        for alg in ("X25519MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256", "X-Wing", "P-384+ML-KEM-1024"):
            self.assertEqual(math_family(alg), "elliptic-curve+module-lattice", alg)
        self.assertEqual(math_family("sntrup761x25519-sha512"), "elliptic-curve+ntru-lattice")

    def test_grouped_labels(self):
        self.assertEqual(math_family("RSA/ECDSA"), "elliptic-curve+integer-factorization")
        self.assertEqual(math_family("ECDH/DH (SSH)"), "elliptic-curve+discrete-log")
        self.assertEqual(math_family("classical (EC)DHE groups"), "elliptic-curve+discrete-log")   # CLASSICAL_GROUPS

    def test_not_public_key(self):
        for alg in ("AES-256-GCM", "SHA-384", "HMAC", "TLS1.2", "PBKDF2", "", None):
            self.assertIsNone(math_family(alg), alg)


class Cbom(unittest.TestCase):
    def finding(self, fid, algorithm, status, primitive="kem", function="key-establishment", **kw):
        f = {"id": fid, "rule_id": "GO-X", "title": "t", "algorithm": algorithm, "primitive": primitive,
             "function": function, "category": "code", "status": status, "path": "a.go", "line": 1,
             "nist_pq_safe": status == "pq-safe", "cnsa2_compliant": False, "nsa_action": 5, "confidence": "high",
             "remediation": "kex-code", "component": "(root)", "in_test": False, "extra": {"risk": {}}}
        f.update(kw)
        return f

    def test_property_on_public_key_components_only(self):
        scored = {"target": "repo", "profile": "nist", "generated": AS_OF, "issues": [],
                  "summary": {"readiness": 50.0},
                  "findings": [self.finding("F-1", "ML-KEM-768", "pq-safe"),
                               self.finding("F-2", "ECDSA", "quantum-vulnerable", primitive="signature",
                                            function="authentication"),
                               self.finding("F-3", "AES-256-GCM", "pq-safe", primitive="symmetric",
                                            function="confidentiality")]}
        fam = {c["name"]: {p["name"]: p["value"] for p in c.get("properties", [])}.get("pqc-audit:math-family")
               for c in cbom(scored)["components"]}
        self.assertEqual(fam.get("ML-KEM-768"), "module-lattice")
        self.assertEqual(fam.get("ECDSA"), "elliptic-curve")
        self.assertIn("AES-256-GCM", fam)
        self.assertIsNone(fam["AES-256-GCM"])


class Notes(unittest.TestCase):
    def test_ml_kem_512_names_the_recommended_default(self):
        for alg in ("ML-KEM-512", "MLKEM512"):
            note = str(classify(alg)["note"])
            self.assertIn("ML-KEM-768", note, alg)
            self.assertIn("IR 8547", note, alg)


if __name__ == "__main__":
    unittest.main()

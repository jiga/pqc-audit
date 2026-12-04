"""What RFC 9958 ("Post-Quantum Cryptography for Engineers", June 2026) changed in the engine: a component's
upgradeability sets the minimum migration time (section 7), CBOM quantum security levels, BBS and ElGamal detection,
and the symmetric-crypto wording (section 3.1)."""
import json
import os
import unittest

from helpers import TempRepo
from test_risk import issue, score

from pqcaudit.reports import infographics
from pqcaudit.reports.exports import _nist_level
from pqcaudit.reports.html import mosca_values
from pqcaudit.risk import DIFFICULTY, MIGRATION_YEARS, lead_fix
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.deps import manifest_kind, scan_manifest


class LeadTime(unittest.TestCase):
    """The slower of the rule's fix type and the component's upgradeability is the migration time (Mosca y) and the
    difficulty (U). Deadlines and the displayed fix type stay the rule's."""

    @classmethod
    def setUpClass(cls):
        cls.repo = TempRepo()
        cls.by_upg = {}
        for upg in (None, "software", "unknown", "firmware-updatable", "vendor-dependent", "hardware-fixed"):
            comp = {"name": "edge", "paths": ["*"], "exposure": "internet", "data_secrecy_years": 1}
            if upg:
                comp["upgradeability"] = upg
            cls.write_context(comp)
            cls.by_upg[upg] = score(cls.repo.path, profile="nist")

    @classmethod
    def tearDownClass(cls):
        cls.repo.cleanup()

    @classmethod
    def write_context(cls, comp):
        os.makedirs(os.path.join(cls.repo.path, ".pqc"), exist_ok=True)
        with open(os.path.join(cls.repo.path, ".pqc", "context.json"), "w", encoding="utf-8") as fh:
            json.dump({"profile": "nist", "components": [comp]}, fh)

    def nginx(self, upg):
        # a config fix with no score floor (NSA PP-26-4956 floors the x25519 group rules at P0 under every profile)
        return issue(self.by_upg[upg], "CFG-NGINX-PROTOCOLS-NO-TLS13")

    def test_helper(self):
        self.assertEqual(lead_fix("config", "hardware-fixed"), "hardware")
        self.assertEqual(lead_fix("config", "vendor-dependent"), "vendor")
        self.assertEqual(lead_fix("config", "firmware-updatable"), "vendor")
        self.assertEqual(lead_fix("hardware", "vendor-dependent"), "hardware")   # never shortens
        for upg in (None, "", "software", "unknown", "Software"):
            self.assertEqual(lead_fix("config", upg), "config", upg)

    def test_software_and_unknown_change_nothing(self):
        base = self.nginx(None)
        for upg in ("software", "unknown"):
            with self.subTest(upg):
                i = self.nginx(upg)
                self.assertEqual((i["score"], i["factors"]), (base["score"], base["factors"]))
                self.assertFalse(any("component)" in r for r in i["rationale"]))

    def test_slower_components_raise_h_and_u(self):
        base = self.nginx(None)
        fix = base["fix_type"]
        self.assertLess(MIGRATION_YEARS[fix], MIGRATION_YEARS["vendor"])
        prev = base
        for upg, lead in (("vendor-dependent", "vendor"), ("hardware-fixed", "hardware")):
            with self.subTest(upg):
                i = self.nginx(upg)
                self.assertGreater(i["factors"]["H"], prev["factors"]["H"])
                self.assertEqual(i["factors"]["U"], round(DIFFICULTY[lead], 3))
                self.assertGreater(i["score"], prev["score"])
                self.assertEqual(i["fix_type"], fix)                    # the work itself is unchanged
                self.assertEqual(i["target_date"], base["target_date"])
                self.assertTrue(any(f"migration {MIGRATION_YEARS[lead]:g}y ({upg} component)" in r
                                    for r in i["rationale"]), i["rationale"])
                prev = i
        firmware = self.nginx("firmware-updatable")
        self.assertEqual(firmware["factors"], self.nginx("vendor-dependent")["factors"])

    def test_hndl_follows_the_longer_migration(self):
        # data secrecy 1y: within margin for a config change, recorded traffic at risk when hardware must change
        self.assertFalse(self.nginx(None)["context"]["hndl"])
        self.assertTrue(self.nginx("hardware-fixed")["context"]["hndl"])

    def test_mosca_chart_uses_the_same_migration_time(self):
        mv = mosca_values(self.by_upg["hardware-fixed"])
        self.assertIsNotNone(mv["issue"])
        self.assertEqual(mv["issue"]["context"]["upgradeability"], "hardware-fixed")
        self.assertEqual(mv["y"], MIGRATION_YEARS["hardware"])
        self.assertTrue(any(f"migration {mv['y']:g}y (hardware-fixed component)" in r
                            for r in mv["issue"]["rationale"]))


class CbomQuantumLevel(unittest.TestCase):
    """CycloneDX 1.6 nistQuantumSecurityLevel: 0 when no category is met; unset when the name doesn't say."""

    def test_quantum_broken_and_colliding_are_zero(self):
        for alg in ("ECDHE", "Schnorr-secp256k1", "RSA/ECDSA", "RSA", "ECDSA", "X25519", "DH", "DSA", "SM2",
                    "ElGamal", "BLS12-381", "BBS", "MD5", "SHA-1", "SHA1", "MD4", "classical (EC)DHE groups"):
            with self.subTest(alg):
                self.assertEqual(_nist_level(alg), 0)

    def test_post_quantum_categories(self):
        table = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "MLKEM768": 3, "X25519MLKEM768": 3,
                 "X-Wing": 3, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
                 "FN-DSA-512": 1, "Falcon-1024": 5, "SLH-DSA-SHA2-128s": 1, "SLH-DSA-SHAKE-256f": 5,
                 "HQC-128": 1, "HQC-192": 3, "HQC-256": 5, "FrodoKEM-640-AES": 1, "FrodoKEM-976": 3,
                 "FrodoKEM-1344-SHAKE": 5, "Classic-McEliece-348864": 1, "Classic-McEliece-460896": 3,
                 "Classic-McEliece-6960119": 5}
        for alg, lvl in table.items():
            with self.subTest(alg):
                self.assertEqual(_nist_level(alg), lvl)

    def test_symmetric_and_hash(self):
        for alg, lvl in (("AES-128-GCM", 1), ("AES-192", 3), ("AES-256-GCM", 5), ("SHA-256", 2), ("SHA3-384", 4),
                         ("SHA-512", 5)):
            with self.subTest(alg):
                self.assertEqual(_nist_level(alg), lvl)

    def test_unknown_stays_unset(self):
        # a hybrid's hash suffix is not its level; ambiguous or parameterless names say nothing
        for alg in ("sntrup761x25519-sha512", "KYBER", "ML-KEM", "ML-DSA", "HMAC-SHA1", "ChaCha20-Poly1305"):
            with self.subTest(alg):
                self.assertIsNone(_nist_level(alg))


def code(src, path, lang):
    return [(f.rule_id, f.algorithm, f.status) for f in scan_code(src, path, [lang])]


class BbsAndElGamal(unittest.TestCase):
    """RFC 9958 section 4 names BBS (a CRQC forges credentials; the privacy of proofs holds) and ElGamal."""

    def test_bbs_cryptosuites(self):
        for src, lang, path in (('const proof = { cryptosuite: "bbs-2023" };\n', "javascript", "vc.js"),
                                ("suite = 'bbs-2023'\n", "python", "vc.py"),
                                ('type: "BbsBlsSignature2020",\n', "javascript", "ld.js"),
                                ('"BbsBlsSignatureProof2020"\n', "java", "Ld.java")):
            with self.subTest(src):
                self.assertIn(("ANY-BBS-SIGNATURE", "BBS", "quantum-vulnerable"), code(src, path, lang))

    def test_bbs_not_in_prose_or_comments(self):
        for src, lang, path in (("// TODO: move to bbs-2023 later\nconst x = 1;\n", "javascript", "a.js"),
                                ("bbs = 2023\n", "python", "a.py"),
                                ('const label = "bbs-2023-draft";\n', "javascript", "b.js"),
                                ("MyBbsBlsSignature2020Helper h;\n", "java", "C.java")):
            with self.subTest(src):
                self.assertFalse([r for r in code(src, path, lang) if r[0] == "ANY-BBS-SIGNATURE"])

    def test_bbs_libraries(self):
        pkg = json.dumps({"dependencies": {"@mattrglobal/bbs-signatures": "^1.3.1",
                                           "@digitalbazaar/bbs-2023-cryptosuite": "^2.0.0"}})
        found = {f.extra.get("package"): f.algorithm for f in scan_manifest(manifest_kind("package.json"), pkg,
                                                                              "package.json")}
        self.assertIn("@mattrglobal/bbs-signatures", found)
        self.assertIn("@digitalbazaar/bbs-2023-cryptosuite", found)
        cargo = '[dependencies]\nzkryptium = "0.4"\n'
        self.assertIn("zkryptium", {f.extra.get("package") for f in scan_manifest(manifest_kind("Cargo.toml"),
                                                                                    cargo, "Cargo.toml")})

    def test_elgamal_apis(self):
        cases = (("from Crypto.PublicKey import RSA, ElGamal\nk = ElGamal.generate(2048, rng)\n", "python", "a.py",
                  "PY-ELGAMAL"),
                 ("import Crypto.PublicKey.ElGamal\n", "python", "b.py", "PY-ELGAMAL"),
                 ("AsymmetricBlockCipher c = new ElGamalEngine();\n", "java", "A.java", "JAVA-ELGAMAL"),
                 ('Cipher c = Cipher.getInstance("ElGamal/None/NoPadding");\n', "java", "B.java", "JAVA-ELGAMAL"),
                 ('import "golang.org/x/crypto/openpgp/elgamal"\nc1, c2, err := elgamal.Encrypt(rand.Reader, pub, m)\n',
                  "go", "a.go", "GO-ELGAMAL"))
        for src, lang, path, rid in cases:
            with self.subTest(rid=rid, src=src):
                hits = code(src, path, lang)
                self.assertIn((rid, "ElGamal", "quantum-vulnerable"), hits)

    def test_elgamal_not_in_prose_or_unimported(self):
        cases = (("# ElGamal is discrete-log based\nx = 1\n", "python", "a.py"),
                 ("// new ElGamalEngine() was removed\nint x;\n", "java", "A.java"),
                 ("c1, c2, err := elgamal.Encrypt(r, pub, m)\n", "go", "a.go"))   # some other elgamal package
        for src, lang, path in cases:
            with self.subTest(src):
                self.assertFalse([r for r in code(src, path, lang) if r[1] == "ElGamal"])


class SymmetricWording(unittest.TestCase):
    """RFC 9958 section 3.1: Grover's search must run serially, so AES-128 holds in practice; AES-256 is a CNSA 2.0
    compliance requirement, not a quantum one."""

    def test_infographic(self):
        nist, cnsa = infographics.quantum_impact("nist"), infographics.quantum_impact("cnsa2")
        self.assertIn("AES-128 or larger", nist)
        self.assertNotIn("AES-256", nist)
        self.assertIn("AES-256", cnsa)
        for svg in (nist, cnsa):
            self.assertNotIn("halved", svg)


if __name__ == "__main__":
    unittest.main()

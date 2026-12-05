"""NSA PP-26-4956 named primitives (curves other than P-384/P-521, X25519, EdDSA, pairing) and the root base size.

The advisory names these for inventory; Valsorda's analysis (2026-12-02) reads 256-bit curves as possibly weaker
than believed. Docs promise: named key exchange on internet/partner-facing components -> P0 (P1 when its recorded
traffic also needs a secret the recorder never sees, as Web Push's auth secret), other named uses -> P1 (P2 at low
confidence), RSA-2048 CAs -> P1, RSA-3072 / P-384 untouched. These tests hold the code to that.
"""
import json
import os
import shutil
import tempfile
import unittest
from datetime import date

from helpers import AS_OF

from pqcaudit.model import Finding, target_label
from pqcaudit.risk import score_all, score_finding
from pqcaudit.rules.algorithms import classify, classify_group_list, nsa_flag, nsa_flag_groups
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.common import make_finding
from pqcaudit.scanners.configs import scan_config

ATTRS = dict(exposure="internal", criticality="moderate", data_secrecy_years=5, asset_lifetime_years=5,
             regulatory=["commercial"])


def finding(alg, prim="signature", func="authentication", path="src/app.py", **kw):
    return make_finding(rule_id="T-RULE", category="code", title="t", algorithm=alg, primitive=prim, function=func,
                        path=path, line=1, snippet=alg, **kw)


def scored(f, **attrs):
    return score_finding(f, dict(ATTRS, **attrs), "cnsa2", date.fromisoformat(AS_OF), 2030)


class Classification(unittest.TestCase):
    def test_named_primitives(self):
        cases = {("ECDSA", "P-256"): True, ("ECDSA", "secp256k1"): True, ("ECDH", "prime256v1"): True,
                 ("ECDSA", "brainpoolP256r1"): True, ("X25519", None): True, ("X448", None): True,
                 ("Ed25519", None): True, ("EdDSA", None): True, ("BN254", None): True, ("BLS12-381", None): True,
                 ("ECDSA", "P-384"): False, ("ECDH", "secp521r1"): False, ("RSA", None): False,
                 ("ECDSA", None): False, ("ML-KEM-768", None): False, ("X25519MLKEM768", None): False}
        for (alg, curve), want in cases.items():
            with self.subTest(alg=alg, curve=curve):
                self.assertEqual(bool(nsa_flag(alg, curve)), want)

    def test_group_lists(self):
        self.assertTrue(classify_group_list("X25519:prime256v1")["nsa_flagged"])
        self.assertIsNone(classify_group_list("secp384r1:secp521r1")["nsa_flagged"])
        self.assertNotIn("nsa_flagged", classify_group_list("X25519MLKEM768:X25519"))   # hybrid offered
        self.assertTrue(nsa_flag_groups("curve25519-sha256,ecdh-sha2-nistp256"))
        self.assertIsNone(nsa_flag_groups("ecdh-sha2-nistp384,diffie-hellman-group16-sha512"))
        self.assertIsNone(nsa_flag_groups("mlkem768x25519-sha256,sntrup761x25519-sha512"))

    def test_findings_carry_the_flag_only_when_classical(self):
        self.assertTrue(finding("ECDSA", curve="P-256").extra.get("nsa_flagged"))
        self.assertNotIn("nsa_flagged", finding("ECDSA", curve="P-384").extra)
        self.assertNotIn("nsa_flagged", finding("RSA", key_size=3072).extra)
        self.assertNotIn("nsa_flagged", finding("ML-DSA-87").extra)

    def test_curve_read_from_the_matched_line(self):
        js = scan_code("const ecdh = crypto.createECDH('prime256v1');\n", "src/a.js", ["javascript"])
        go = scan_code("k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)\n", "src/a.go", ["go"])
        sw = scan_code("let a = Curve25519.KeyAgreement.PrivateKey()\n", "src/a.swift", ["swift"])
        self.assertEqual({f.curve for f in js if f.algorithm == "ECDH"}, {"P-256"})
        self.assertTrue(all(f.extra.get("nsa_flagged") for f in js if f.algorithm == "ECDH"))
        self.assertIn("P-384", {f.curve for f in go})
        self.assertFalse(any(f.extra.get("nsa_flagged") for f in go if f.curve == "P-384"))
        self.assertTrue(any(f.algorithm == "X25519" and f.extra.get("nsa_flagged") for f in sw))

    def test_pairing_rules(self):
        cases = [("import bn256 \"golang.org/x/crypto/bn256\"\n", "a.go", "go", "BN254"),
                 ("import \"github.com/consensys/gnark-crypto/ecc/bls12-381\"\n", "a.go", "go", "BLS12-381"),
                 ("import { bls12_381 } from '@noble/curves/bls12-381.js';\n", "a.ts", "javascript", "BLS12-381"),
                 ("use blst::min_pk::SecretKey;\n", "a.rs", "rust", "BLS12-381"),
                 ("from py_ecc import optimized_bn128\n", "a.py", "python", "BN254")]
        for text, path, lang, alg in cases:
            with self.subTest(path=path, alg=alg):
                fs = [f for f in scan_code(text, "src/" + path, [lang]) if f.algorithm == alg]
                self.assertTrue(fs, text)
                self.assertTrue(fs[0].extra.get("nsa_flagged"))

    def test_ssh_configs(self):
        kex = scan_config("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "deploy/sshd_config")
        self.assertTrue(any(f.extra.get("nsa_flagged") for f in kex if f.rule_id == "CFG-SSH-KEX"))
        kex384 = scan_config("KexAlgorithms ecdh-sha2-nistp384\n", "deploy/sshd_config")
        self.assertFalse(any(f.extra.get("nsa_flagged") for f in kex384))
        pq = scan_config("HostKeyAlgorithms ssh-mldsa44-ed25519\n", "deploy/sshd_config")
        self.assertEqual([f.status for f in pq if f.rule_id == "CFG-SSH-HOSTKEYALGS"], ["pq-safe-not-cnsa"])


class Secp256k1AndAnonymityNetworks(unittest.TestCase):
    """libsecp256k1 call sites (Bitcoin Core, Lightning, wallets) and Tor / I2P Ed25519 identities."""

    def test_libsecp256k1_calls(self):
        src = ("int r = secp256k1_ecdsa_sign(ctx, &sig, h, k, NULL, NULL);\n"
               "r = secp256k1_schnorrsig_sign32(ctx, sig64, h, &kp, aux);\n"
               "r = secp256k1_musig_partial_sign(ctx, &ps, &sn, &kp, &kac, &s);\n"
               "r = secp256k1_ellswift_xdh(ctx, out, a, b, k, 0, fn, NULL);\n"
               "secp256k1_pubkey pk;  /* a type, not a call */\n")
        got = {(f.rule_id, f.algorithm, f.curve, f.primitive) for f in scan_code(src, "src/key.cpp", ["c"])}
        self.assertEqual(got, {("C-SECP256K1-ECDSA", "ECDSA", "secp256k1", "signature"),
                               ("C-SECP256K1-SCHNORR", "Schnorr", "secp256k1", "signature"),
                               ("C-SECP256K1-ECDH", "ECDH", "secp256k1", "key-agreement")})
        self.assertTrue(all(f.extra.get("nsa_flagged") for f in scan_code(src, "src/key.cpp", ["c"])))

    def test_tor_and_i2p_identities(self):
        c = 'constexpr std::string_view K{"NEW:ED25519-V3"};\nSend(s, "DEST GENERATE SIGNATURE_TYPE=7");\n'
        self.assertEqual({(f.rule_id, f.algorithm) for f in scan_code(c, "src/net/tor.cpp", ["c"])},
                         {("TOR-ONION-V3", "EdDSA"), ("I2P-SAM-ED25519", "EdDSA")})
        self.assertEqual(scan_code('Send(s, "SIGNATURE_TYPE=70");\n', "src/i2p.cpp", ["c"]), [])

    def test_schnorr_is_classical_and_named(self):
        self.assertEqual(classify("Schnorr", curve="secp256k1")["status"], "quantum-vulnerable")
        self.assertTrue(nsa_flag("Schnorr", "secp256k1"))


class SharedOutputs(unittest.TestCase):
    def test_target_label_strips_credentials_and_local_remotes(self):
        cases = {"https://user:s3cret@gitlab.example.com/grp/repo.git": "gitlab.example.com/grp/repo @ " + "a" * 12,
                 "git@github.com:example/tool.git": "github.com/example/tool @ " + "a" * 12,
                 "/srv/git/private.git": "checkout @ " + "a" * 12}
        for url, want in cases.items():
            with self.subTest(url=url):
                d = os.path.join(tempfile.mkdtemp(prefix="pqc-label-"), "checkout")
                os.makedirs(os.path.join(d, ".git", "refs", "heads"))
                with open(os.path.join(d, ".git", "config"), "w", encoding="utf-8") as fh:
                    fh.write(f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {url}\n')
                with open(os.path.join(d, ".git", "HEAD"), "w", encoding="utf-8") as fh:
                    fh.write("ref: refs/heads/main\n")
                with open(os.path.join(d, ".git", "refs", "heads", "main"), "w", encoding="utf-8") as fh:
                    fh.write("a" * 40 + "\n")
                label = target_label(d)
                shutil.rmtree(os.path.dirname(d))
                self.assertEqual(label, want)
                self.assertNotIn("s3cret", label)

    def test_annotated_owner_wins(self):
        f = finding("ECDSA", curve="P-256")
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".pqc"))
            inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict()]}
            first = score_all(d, [inv], profile="nist", as_of=AS_OF)["issues"][0]
            self.assertEqual(first["owner"], first["owner_role"])
            with open(os.path.join(d, ".pqc", "annotations.json"), "w", encoding="utf-8") as fh:
                json.dump({"issues": {first["id"]: {"owner": "Wallet team"}}}, fh)
            self.assertEqual(score_all(d, [inv], profile="nist", as_of=AS_OF)["issues"][0]["owner"], "Wallet team")


class IssueTriage(unittest.TestCase):
    """Triage set on an issue reaches its findings; a finding's own triage still wins."""

    def run_with(self, issue_ann, finding_ann=None):
        fs = [finding("ECDSA", curve="P-256", path=p) for p in ("src/a.py", "src/b.py")]
        fs[0].id, fs[1].id = "F-000000000a", "F-000000000b"  # the scanner assigns these; the helper does not
        inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict() for f in fs]}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".pqc"))
            iid = score_all(d, [inv], profile="nist", as_of=AS_OF)["issues"][0]["id"]
            with open(os.path.join(d, ".pqc", "annotations.json"), "w", encoding="utf-8") as fh:
                json.dump({"issues": {iid: issue_ann},
                           "findings": {fs[0].id: finding_ann} if finding_ann else {}}, fh)
            return iid, score_all(d, [inv], profile="nist", as_of=AS_OF)

    def test_false_positive_issue_leaves_the_register(self):
        _, s = self.run_with({"triage": "false_positive", "note": "not a security use"})
        self.assertEqual(s["issues"], [])
        self.assertEqual(s["summary"]["findings_triaged_out"], 2)

    def test_test_only_issue_is_capped(self):
        iid, s = self.run_with({"triage": "test_only"})
        self.assertEqual([(i["id"], i["tier"], i["triage"]) for i in s["issues"]], [(iid, "P3", "test_only")])

    def test_finding_triage_beats_issue_triage(self):
        _, s = self.run_with({"triage": "false_positive"}, {"triage": "confirmed"})
        self.assertEqual([len(i["findings"]) for i in s["issues"]], [1])
        self.assertEqual(s["issues"][0]["tier"], "P1")


class Floors(unittest.TestCase):
    def test_named_signature_curve_is_p1(self):
        self.assertEqual(scored(finding("ECDSA", curve="P-256"))["tier"], "P1")

    def test_interim_cnsa1_algorithms_are_not_floored(self):
        for f in (finding("ECDSA", curve="P-384"), finding("RSA", key_size=3072)):
            with self.subTest(f.algorithm):
                r = scored(f)
                self.assertLess(r["score"], 60)
                self.assertFalse(any("PP-26-4956 names" in w for w in r["rationale"]))

    def test_key_exchange_over_named_curve_p0_when_exposed(self):
        ke = finding("X25519", "key-agreement", "key-establishment")
        self.assertEqual(scored(ke, exposure="internet")["tier"], "P0")
        self.assertEqual(scored(ke, exposure="partner")["tier"], "P0")
        self.assertEqual(scored(ke, exposure="internal")["tier"], "P1")

    def test_web_push_payload_needs_the_auth_secret_too(self):
        # RFC 8291 derives the content key from ECDH P-256 and the subscription's auth secret, which the push service
        # never sees: recording pushes and breaking ECDH reads nothing. Control: plain ECDH P-256 key exchange.
        push = scan_code("payload = Webpush::Encryption.encrypt(json, key_p256dh, key_auth)\n", "app/lib/push.rb",
                         ["ruby"])
        ecdh = scan_code("const e = crypto.createECDH('prime256v1');\n", "src/kx.js", ["javascript"])
        self.assertEqual([(f.rule_id, f.algorithm, f.curve, f.function) for f in push + ecdh],
                         [("WEBPUSH-ECDH", "ECDH", "P-256", "key-establishment"),
                          ("JS-ECDH", "ECDH", "P-256", "key-establishment")])
        self.assertIn("auth secret", push[0].extra["hndl_also_needs"])
        self.assertNotIn("hndl_also_needs", ecdh[0].extra)
        for exposure in ("internet", "partner"):
            with self.subTest(exposure=exposure):
                attrs = dict(exposure=exposure, criticality="high", data_secrecy_years=10)
                # through a JSON round trip, as score_all reads the inventory
                p = scored(Finding.from_dict(json.loads(json.dumps(push[0].to_dict()))), **attrs)
                c = scored(ecdh[0], **attrs)
                self.assertEqual((p["tier"], p["hndl"]), ("P1", False))
                self.assertEqual((c["tier"], c["hndl"]), ("P0", True))
                self.assertTrue(any("not P0" in w for w in p["rationale"]))
                self.assertTrue(any(w.startswith("This key exchange alone has no harvest-now-decrypt-later exposure")
                                    and "auth secret" in w
                                    for w in p["rationale"]))
                self.assertLess(p["factors"]["H"], c["factors"]["H"])

    def test_low_confidence_named_use_floored_at_p2(self):
        r = scored(finding("ECDSA", curve="P-256", confidence="low"), criticality="low")
        self.assertEqual(r["tier"], "P2")

    def test_rsa2048_ca_is_p1_but_rsa3072_ca_is_not_floored(self):
        ca = lambda n: finding("RSA", "signature", "pki-ca", key_size=n)  # noqa: E731
        self.assertIn(scored(ca(2048))["tier"], ("P0", "P1"))
        self.assertTrue(any("base size for roots" in w for w in scored(ca(2048))["rationale"]))
        self.assertFalse(any("base size for roots" in w for w in scored(ca(3072))["rationale"]))

    def test_test_code_still_capped(self):
        f = finding("X25519", "key-agreement", "key-establishment", path="tests/test_x.py")
        self.assertEqual(scored(f, exposure="internet")["tier"], "P3")


if __name__ == "__main__":
    unittest.main()

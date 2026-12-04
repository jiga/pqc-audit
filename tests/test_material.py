"""Certificates, keys, JWKs, Kubernetes secrets and keystores (material generated at test time, never committed)."""
import base64
import os
import shutil
import tempfile
import unittest

from helpers import HAS_OPENSSL, openssl

from pqcaudit.model import UNKNOWN
from pqcaudit.scanners.material import _alg_triple, scan_binary_material, scan_material


class JWKs(unittest.TestCase):
    def test_key_types(self):
        text = """{"keys": [
  {"kty": "RSA", "alg": "RS256", "n": "0vx7", "e": "AQAB"},
  {"kty": "EC", "crv": "P-256", "x": "f83O", "y": "x_FE"},
  {"kty": "OKP", "crv": "Ed25519", "x": "11qY"},
  {"kty": "OKP", "crv": "X25519", "x": "hSDw"},
  {"kty": "AKP", "alg": "ML-DSA-65", "pub": "unGJ"}
]}"""
        # each key is >300 characters from the next one's "crv"/"alg", so the context window does not bleed
        text = text.replace("},\n", "}," + " " * 320 + "\n")
        got = [(f.algorithm, f.primitive, f.curve) for f in scan_material(text, "keys/jwks.json")]
        self.assertEqual(got, [("RSA", "signature", None), ("ECDSA", "signature", "P-256"),
                               ("EdDSA", "signature", "Ed25519"), ("X25519", "key-agreement", "X25519"),
                               ("ML-DSA-65", "signature", None)])
        mldsa = scan_material(text, "keys/jwks.json")[-1]
        self.assertEqual((mldsa.nist_pq_safe, mldsa.cnsa2_compliant), (True, False), "CNSA 2.0 needs ML-DSA-87")

    def test_algorithm_triples(self):
        self.assertEqual(_alg_triple("ML-KEM-768"), ("ML-KEM-768", "kem", "key-establishment"))
        self.assertEqual(_alg_triple("SLH-DSA-SHA2-128s"), ("SLH-DSA-SHA2-128s", "signature", "authentication"))
        self.assertEqual(_alg_triple("RSA-OAEP"), ("RSA", "pke", "key-establishment"))
        self.assertEqual(_alg_triple(""), ("unknown", "signature", "authentication"))


class Keystores(unittest.TestCase):
    def test_opaque_containers(self):
        for name, kind in (("a.p12", "PKCS#12"), ("b.pfx", "PKCS#12"), ("c.jks", "Java keystore"),
                           ("d.keystore", "Java keystore"), ("e.p7b", "PKCS#7")):
            fs = scan_binary_material(b"\x30\x82\x01\x00garbage", f"certs/{name}")
            self.assertEqual([(f.rule_id, f.status) for f in fs], [("KEYSTORE-OPAQUE", UNKNOWN)], name)
            self.assertIn(kind, fs[0].title)

    def test_garbage_der_is_ignored(self):
        self.assertEqual(scan_binary_material(b"\x30\x03\x02\x01", "certs/broken.der"), [])
        self.assertEqual(scan_binary_material(b"not a cert", "certs/x.gpg"), [])


@unittest.skipUnless(HAS_OPENSSL, "openssl not installed")
class GeneratedMaterial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqc-material-")
        # a leaf: `req -x509` marks the certificate CA:TRUE unless told otherwise
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ec.key",
                "-out", "ec.crt", "-days", "30", "-subj", "/CN=api.internal",
                "-addext", "basicConstraints=critical,CA:FALSE", cwd=cls.tmp)
        openssl("x509", "-in", "ec.crt", "-outform", "der", "-out", "ec.der", cwd=cls.tmp)
        openssl("pkcs8", "-topk8", "-in", "ec.key", "-v2", "aes-256-cbc", "-passout", "pass:test", "-out", "enc.key",
                cwd=cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def read(self, name, mode="r"):
        with open(os.path.join(self.tmp, name), mode) as fh:  # pylint: disable=unspecified-encoding
            return fh.read()

    def key_lines(self):
        return [ln for ln in self.read("ec.key").splitlines() if ln and not ln.startswith("-----")]

    def test_der_certificate(self):
        fs = scan_binary_material(self.read("ec.der", "rb"), "certs/ec.der")
        self.assertEqual([(f.rule_id, f.algorithm, f.curve) for f in fs], [("CERT-KEY", "ECDSA", "P-256")])
        self.assertIn("CN=api.internal", fs[0].evidence)

    def test_pem_in_binary_suffix(self):
        fs = scan_binary_material(self.read("ec.crt", "rb"), "certs/ec.crt")
        self.assertEqual([f.rule_id for f in fs], ["CERT-KEY"])

    def test_encrypted_private_key(self):
        fs = scan_material(self.read("enc.key"), "deploy/enc.key")
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual((f.rule_id, f.status), ("KEY-PRIVATE-IN-REPO", UNKNOWN))
        self.assertTrue(f.extra["encrypted"])

    def test_kubernetes_secret_with_base64_pem(self):
        crt = base64.b64encode(self.read("ec.crt", "rb")).decode()
        key = base64.b64encode(self.read("ec.key", "rb")).decode()
        text = f"apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: {crt}\n  tls.key: {key}\n"
        fs = scan_material(text, "k8s/tls-secret.yaml")
        self.assertEqual(sorted((f.rule_id, f.line) for f in fs), [("CERT-KEY", 5), ("KEY-PRIVATE-IN-REPO", 6)])
        dump = repr([f.to_dict() for f in fs])
        for secret in self.key_lines() + [key[40:80]]:
            self.assertNotIn(secret, dump, "no private-key material in findings")


if __name__ == "__main__":
    unittest.main()

"""Detection-layer regressions from an independent review: each test pairs the missed (or wrong) case with a control
that must stay as it was. Material is generated at test time, never committed."""
import base64
import os
import random
import re
import shutil
import tempfile
import time
import unittest

from helpers import HAS_OPENSSL, openssl

from pqcaudit.asn1 import parse_pem_blocks
from pqcaudit.model import CLASSICALLY_BROKEN, QUANTUM_VULNERABLE
from pqcaudit.rules.algorithms import norm_curve
from pqcaudit.scanners.code import _blank_comments, scan_code
from pqcaudit.scanners.common import (WalkOptions, default_component, default_remediation, is_test_path, make_finding,
                                      read_bytes, read_text, walk)
from pqcaudit.scanners.configs import _attr, _hcl_blocks, scan_config
from pqcaudit.scanners.material import scan_binary_material, scan_material


def code(src, path, lang):
    return [(f.rule_id, f.algorithm, f.status) for f in scan_code(src, path, [lang])]


def cfg(text, path):
    return [(f.rule_id, f.algorithm, f.status) for f in scan_config(text, path)]


# ------------------------------------------------------------------------------------------ #2 PEM in .crt files

@unittest.skipUnless(HAS_OPENSSL, "openssl not installed")
class PemInBinaryMaterial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqc-detect-")
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "30",
                "-subj", "/CN=bundle.test", "-addext", "basicConstraints=critical,CA:FALSE", cwd=cls.tmp)
        openssl("x509", "-in", "c.pem", "-outform", "DER", "-out", "c.der", cwd=cls.tmp)
        with open(os.path.join(cls.tmp, "c.pem"), "rb") as fh:
            cls.pem = fh.read()
        with open(os.path.join(cls.tmp, "c.der"), "rb") as fh:
            cls.der = fh.read()
        cls.text_dump = openssl("x509", "-in", "c.pem", "-text", cwd=cls.tmp).encode()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def got(self, data, name):
        return [(f.rule_id, f.algorithm, f.key_size, f.line) for f in scan_binary_material(data, f"certs/{name}")]

    def test_leading_text_bom_and_text_dump_take_the_pem_path(self):
        header = b"## Bundle of CA Root Certificates\n##\n\n"
        self.assertEqual(self.got(header + self.pem, "bundle.crt"), [("CERT-KEY", "RSA", 2048, 4)])
        self.assertEqual(self.got(b"\xef\xbb\xbf" + self.pem, "bom.crt"), [("CERT-KEY", "RSA", 2048, 1)])
        dump = self.got(self.text_dump, "text.cer")
        self.assertEqual([g[:3] for g in dump], [("CERT-KEY", "RSA", 2048)])
        self.assertGreater(dump[0][3], 1, "the BEGIN line follows the text dump")

    def test_controls_plain_pem_der_and_text_without_pem(self):
        self.assertEqual(self.got(self.pem, "plain.crt"), [("CERT-KEY", "RSA", 2048, 1)])
        self.assertEqual(self.got(self.der, "plain.der"), [("CERT-KEY", "RSA", 2048, 1)])
        self.assertEqual(self.got(b"## just a comment, no certificate\n", "empty.crt"), [])


# --------------------------------------------------------------------------------- #3 JSON-quoted config keys

class JsonQuotedConfigKeys(unittest.TestCase):
    def test_cloudformation_json_matches_yaml(self):
        js = ('{"Resources": {"D": {"Type": "AWS::CloudFront::Distribution", "Properties": {"ViewerCertificate": {\n'
              '  "MinimumProtocolVersion": "TLSv1"}}},\n "L": {"Type": "AWS::ElasticLoadBalancingV2::Listener", '
              '"Properties": {\n  "SslPolicy": "ELBSecurityPolicy-2016-08"}}}}')
        yml = ("Resources:\n  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
               "      MinimumProtocolVersion: TLSv1\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n"
               "    Properties:\n      SslPolicy: ELBSecurityPolicy-2016-08\n")
        expected = [("CFG-AWS-CLOUDFRONT-MINPROTO", "TLS1.0", CLASSICALLY_BROKEN),
                    ("CFG-AWS-ELB-POLICY", "TLS1.0", CLASSICALLY_BROKEN), ("CFG-AWS-ELB-POLICY", "ECDH", QUANTUM_VULNERABLE)]
        self.assertEqual(cfg(yml, "stack.yaml"), expected)
        self.assertEqual(cfg(js, "stack.template.json"), expected)

    def test_arm_and_envoy_json(self):
        arm = '{"resources": [{"type": "Microsoft.Storage/storageAccounts",\n  "properties": {"minimumTlsVersion": "TLS1_0"}}]}'
        self.assertEqual(cfg(arm, "azuredeploy.json"), [("CFG-MIN-TLS", "TLS1.0", CLASSICALLY_BROKEN)])
        envoy = '{"common_tls_context": {"tls_params": {\n "tls_minimum_protocol_version": "TLSv1_0"}},\n "x": "envoy.transport_sockets.tls"}'
        self.assertIn(("CFG-ENVOY-MINVER", "TLS1.0", CLASSICALLY_BROKEN), cfg(envoy, "envoy.json"))

    def test_controls_references_and_other_keys(self):
        js = ('{"Resources": {"L": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {\n'
              '  "SslPolicy": {"Ref": "Policy"},\n  "SslPolicyName": "ELBSecurityPolicy-2016-08"}}}}')
        self.assertEqual(cfg(js, "stack.json"), [])
        self.assertEqual(cfg('{"minimumTlsVersion": "TLS1_3"}', "azuredeploy.json"), [])


# ------------------------------------------------------------------------------ #4/#5 Terraform attributes

def tf(body, rtype="tls_private_key"):
    return f'resource "{rtype}" "k" {{\n  {body}\n}}\n'


class TerraformAttributes(unittest.TestCase):
    def key(self, body):
        return [(f.algorithm, f.curve, f.key_size, f.status) for f in scan_config(tf(body), "main.tf")]

    def test_trailing_comments_do_not_hide_values(self):
        p384 = [("ECDSA", "P-384", None, QUANTUM_VULNERABLE)]
        self.assertEqual(self.key('algorithm = "ECDSA" # CNSA interim\n  ecdsa_curve = "P384"'), p384)
        self.assertEqual(self.key('algorithm = "ECDSA"\n  ecdsa_curve = "P384" // CNSA'), p384)
        self.assertEqual(self.key('algorithm = "ECDSA" /* x */\n  ecdsa_curve = "P384"'), p384)
        self.assertEqual(self.key('algorithm = "RSA"\n  rsa_bits = 1024 # legacy HSM'), [("RSA", None, 1024, CLASSICALLY_BROKEN)])

    def test_controls_plain_values_references_and_empty(self):
        self.assertEqual(self.key('algorithm = "ECDSA"\n  ecdsa_curve = "P384"'), [("ECDSA", "P-384", None, QUANTUM_VULNERABLE)])
        self.assertEqual(self.key('algorithm = "RSA"\n  rsa_bits = var.bits # sized elsewhere'),
                         [("RSA", None, 2048, QUANTUM_VULNERABLE)])
        self.assertIsNone(_attr('  algorithm = ""\n', "algorithm"))
        self.assertEqual(_attr('  algorithm = "${var.alg}"\n', "algorithm"), "${var.alg}")

    def test_unclosed_and_unbalanced_blocks(self):
        text = (tf('algorithm = "ECDSA"\n  description = "a { b"\n  ecdsa_curve = "P384"')
                + tf('algorithm = "RSA"\n  rsa_bits = 4096'))
        got = [(f.algorithm, f.curve, f.key_size, f.line) for f in scan_config(text, "main.tf")]
        self.assertEqual(got, [("ECDSA", "P-384", None, 1), ("RSA", None, 4096, 6)],
                         "an unbalanced brace in a string must not pull the next resource into this one")
        many = 'resource "tls_private_key" "k" {\n  algorithm = "RSA"\n' * 3000
        t = time.perf_counter()
        self.assertEqual(len(_hcl_blocks(many)), 3000)
        scan_config(many, "main.tf")
        self.assertLess(time.perf_counter() - t, 1.0, "unclosed blocks must stay linear")


class AzureKeyVaultKeys(unittest.TestCase):
    def kv(self, text):
        return [(f.rule_id, f.line, f.snippet, f.algorithm, f.curve, f.key_size, f.extra.get("nsa_flagged"),
                 f.extra.get("cnsa1_interim_ok")) for f in scan_config(text, "main.tf")]

    def test_curve_and_size_come_from_the_block(self):
        self.assertEqual(self.kv(tf('key_type = "EC"\n  curve    = "P-384"', "azurerm_key_vault_key")),
                         [("CFG-AZURE-KV-KEYTYPE", 2, 'key_type = "EC"', "ECDSA", "P-384", None, None, True)])
        self.assertEqual(self.kv(tf('key_type = "RSA"\n  key_size = 4096', "azurerm_key_vault_key")),
                         [("CFG-AZURE-KV-KEYTYPE", 2, 'key_type = "RSA"', "RSA", None, 4096, None, True)])
        hsm = self.kv(tf('key_type = "EC-HSM" # hsm\n  curve = "P-256K"',
                         "azurerm_key_vault_managed_hardware_security_module_key"))
        self.assertEqual([h[3:5] for h in hsm], [("ECDSA", "secp256k1")])
        self.assertEqual(norm_curve("P-256K"), "secp256k1")

    def test_certificate_has_no_wrong_duplicate(self):
        text = ('resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n'
                '      key_type = "EC"\n      curve    = "P-384"\n    }\n  }\n}\n')
        self.assertEqual([(r[0], r[4]) for r in self.kv(text)], [("TF-AZURERM-KEY-VAULT-CERTIFICATE", "P-384")])

    def test_control_key_type_outside_a_key_vault_resource(self):
        self.assertEqual([r[:6] for r in self.kv('module "kv" {\n  key_type = "RSA"\n}\n')],
                         [("CFG-AZURE-KV-KEYTYPE", 2, 'key_type = "RSA"', "RSA", None, 2048)])
        self.assertEqual(self.kv(tf('key_type = "oct-HSM"', "azurerm_key_vault_key")), [])


# ------------------------------------------------------------------------------------------- #6 JWK objects

class JwkObjects(unittest.TestCase):
    def jwk(self, text):
        return [(f.line, f.algorithm, f.curve, f.extra.get("nsa_flagged")) for f in scan_material(text, "jwks.json")]

    def test_each_key_reads_its_own_object(self):
        text = ('{"keys":[\n{"kty":"EC","crv":"P-256","kid":"a","x":"f83O","y":"x_FE"},\n'
                '{"kty":"EC","crv":"P-384","kid":"b","x":"AAAA","y":"BBBB"},\n'
                '{"crv":"P-521","kty":"EC","x":"CCCC","y":"DDDD"},\n'          # RFC 7638 order: crv before kty
                '{"kty":"EC","kid":"no-curve","x":"EEEE"},\n'
                '{"kty":"AKP","pub":"' + "A" * 2000 + '","alg":"ML-DSA-87"}]}')
        got = self.jwk(text)
        self.assertEqual([g[:3] for g in got], [(2, "ECDSA", "P-256"), (3, "ECDSA", "P-384"), (4, "ECDSA", "P-521"),
                                                (5, "ECDSA", None), (6, "ML-DSA-87", None)])
        self.assertIsNone(got[1][3], "P-384 is not a curve NSA PP-26-4956 names")

    def test_controls_window_fallback_and_strings_with_braces(self):
        # no enclosing braces (YAML with quoted keys): the bounded window still finds the curve
        self.assertEqual([g[1:3] for g in self.jwk('- "kty": "EC"\n  "crv": "P-384"\n')], [("ECDSA", "P-384")])
        text = '{"keys":[{"kid":"a}{","kty":"OKP","crv":"X25519","x":"aa"},{"kty":"OKP","crv":"Ed25519","x":"bb"}]}'
        self.assertEqual([g[1:3] for g in self.jwk(text)], [("X25519", "X25519"), ("EdDSA", "Ed25519")])


# ----------------------------------------------------------------------------------- #7 hash sizes vs key sizes

class KeySizes(unittest.TestCase):
    def test_digest_sizes_are_not_modulus_sizes(self):
        src = 'const k = await crypto.subtle.importKey("spki", der, { name: "RSA-OAEP", hash: "SHA-512" }, true, ["encrypt"]);\n'
        self.assertEqual([(f.key_size, f.status) for f in scan_code(src, "src/a.ts", ["javascript"])],
                         [(None, QUANTUM_VULNERABLE)])
        src = 'const p = { name: "RSA-PSS", hash: "sha3-512", modulusLength: 4096 };\n'
        self.assertEqual([f.key_size for f in scan_code(src, "src/a.ts", ["javascript"])], [4096])

    def test_control_real_small_modulus(self):
        src = "const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 512 });\n"
        self.assertEqual([(f.key_size, f.status) for f in scan_code(src, "src/a.js", ["javascript"])],
                         [(512, CLASSICALLY_BROKEN)])


# ------------------------------------------------------------------------------- #8 Java signature names

class JavaSignatureNames(unittest.TestCase):
    def sig(self, name):
        return code(f'Signature s = Signature.getInstance("{name}");\n', "src/main/java/A.java", "java")

    def test_dsa_and_case_insensitive_names(self):
        self.assertEqual(self.sig("SHA256withDSA"), [("JAVA-SIG", "DSA", CLASSICALLY_BROKEN)])
        self.assertEqual(self.sig("SHA1withDSA"), [("JAVA-SIG", "DSA", CLASSICALLY_BROKEN)])
        self.assertEqual(self.sig("SHA256WithRSA"), [("JAVA-SIG", "RSA", QUANTUM_VULNERABLE)])
        self.assertEqual(self.sig("SHA384WithECDSA"), [("JAVA-SIG", "ECDSA", QUANTUM_VULNERABLE)])
        self.assertEqual(self.sig("sha256withrsa"), [("JAVA-SIG", "RSA", QUANTUM_VULNERABLE)])

    def test_controls(self):
        self.assertEqual(self.sig("SHA256withRSA"), [("JAVA-SIG", "RSA", QUANTUM_VULNERABLE)])
        self.assertEqual(self.sig("SHA256withECDSAinP1363Format"), [("JAVA-SIG", "ECDSA", QUANTUM_VULNERABLE)])
        self.assertEqual(code("Signature s = Signature.getInstance(alg);\n", "A.java", "java"), [])


# ---------------------------------------------------------------------------------- #9 Go tls.Config fields

class GoTlsAssignments(unittest.TestCase):
    def go(self, line):
        return code('import "crypto/tls"\n' + line + "\n", "cmd/a.go", "go")

    def test_assignment_form(self):
        self.assertEqual(self.go("cfg.MinVersion = tls.VersionTLS10"), [("GO-TLS-LEGACY", "TLS1.0", CLASSICALLY_BROKEN)])
        self.assertEqual(self.go("cfg.MaxVersion = tls.VersionTLS12"), [("GO-TLS12-ONLY", "TLS1.2", QUANTUM_VULNERABLE)])

    def test_controls_comparison_and_modern_versions(self):
        self.assertEqual(self.go("cfg := &tls.Config{MinVersion: tls.VersionTLS10}"),
                         [("GO-TLS-LEGACY", "TLS1.0", CLASSICALLY_BROKEN)])
        self.assertEqual(self.go("if cfg.MinVersion == tls.VersionTLS10 { return err }"), [])
        self.assertEqual(self.go("cfg.MinVersion = tls.VersionTLS13"), [])


# --------------------------------------------------------------------------------------- #10 import styles

class ImportStyles(unittest.TestCase):
    def lines(self, src, path, lang):
        return [(f.rule_id, f.line, f.algorithm, f.curve) for f in scan_code(src, path, [lang])]

    def test_rust_ring_and_openssl_imports(self):
        src = ("use ring::{rand, signature::{self, KeyPair}};\n"
               "let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng)?;\n"
               "let kp = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &d, &rng)?;\n"
               "let pk = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);\n"
               "use openssl::ec::{EcGroup, EcKey};\n")
        self.assertEqual(self.lines(src, "src/a.rs", "rust"),
                         [("RS-ED25519", 2, "EdDSA", None), ("RS-RING", 3, "ECDSA", "P-384"),
                          ("RS-RING", 3, "ECDSA", "P-384"), ("RS-X25519", 4, "X25519", None),
                          ("RS-OPENSSL", 5, "ECDSA", None)])

    def test_rust_controls(self):
        # RustCrypto's `signature` crate is not ring: no RS-RING without a ring/aws-lc-rs path in the file
        self.assertEqual(self.lines("use signature::Signer;\nlet s = signature::RSA_PKCS1_SHA256;\n", "src/b.rs", "rust"), [])
        self.assertEqual(self.lines("use openssl::sha::{sha256};\n", "src/c.rs", "rust"), [])

    def test_pynacl_imports(self):
        src = ("from nacl.signing import SigningKey\nfrom nacl.public import PrivateKey, Box\n"
               "from nacl import signing, public\n")
        self.assertEqual([r[:3] for r in self.lines(src, "app/a.py", "python")],
                         [("PY-EDDSA", 1, "EdDSA"), ("PY-X25519", 2, "X25519"), ("PY-EDDSA", 3, "EdDSA"),
                          ("PY-X25519", 3, "X25519")])
        self.assertEqual(self.lines("from nacl import utils, secret\nimport nacl.hash\n", "app/b.py", "python"), [])

    def test_noble_curves_v2(self):
        self.assertEqual(self.lines("import { p256 } from '@noble/curves/nist.js';\n", "src/a.ts", "javascript"),
                         [("JS-NOBLE", 1, "ECDSA", "P-256")])
        self.assertEqual(self.lines("import { p384, p521 } from '@noble/curves/nist';\n", "src/a.ts", "javascript"),
                         [("JS-NOBLE", 1, "ECDSA", "P-384")])
        self.assertEqual(self.lines("import { sha256 } from '@noble/hashes/sha2.js';\n", "src/a.ts", "javascript"), [])


# ----------------------------------------------------------------------------- #11 weak ciphers and hashes

class WeakSymmetricOutsideC(unittest.TestCase):
    CASES = [
        ("java", "A.java", 'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");\nCipher r = Cipher.getInstance("RC4");\n'
                           'KeyGenerator g = KeyGenerator.getInstance("DES");\n',
         [("JAVA-WEAK-CIPHER", "3DES"), ("JAVA-WEAK-CIPHER", "RC4"), ("JAVA-WEAK-CIPHER", "DES")],
         'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n'),
        ("csharp", "A.cs", "using var des = TripleDES.Create();\nvar s = rsa.SignData(d, HashAlgorithmName.SHA1, p);\n",
         [("CS-WEAK-CIPHER", "3DES"), ("CS-WEAK-HASH", "SHA-1")],
         "using var aes = Aes.Create();\nvar s = rsa.SignData(d, HashAlgorithmName.SHA384, p);\n"),
        ("javascript", "a.js", "const c = crypto.createCipheriv('des-ede3-cbc', key, iv);\nconst h = crypto.createHash('SHA1');\n"
                               "const b = crypto.createDecipheriv('bf-cbc', key, iv);\n",
         [("JS-WEAK-CIPHER", "3DES"), ("JS-WEAK-HASH", "SHA-1"), ("JS-WEAK-CIPHER", "BLOWFISH")],
         "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\nconst h = crypto.createHash('sha384');\n"),
        ("python", "a.py", 'import hashlib, hmac\nh = hashlib.new("md5")\nm = hmac.new(k, msg, hashlib.md5)\n'
                           "from Crypto.Cipher import DES3\nc = DES3.new(key, DES3.MODE_CBC)\n",
         [("PY-WEAK-HASH", "MD5"), ("PY-WEAK-HASH", "MD5"), ("PY-WEAK-CIPHER", "3DES")],
         'import hashlib, hmac\nh = hashlib.new("sha384")\nm = hmac.new(k, msg, hashlib.sha384)\n'
         "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM)\n"),
        ("ruby", "a.rb", "d = OpenSSL::Digest.new('SHA1')\nc = OpenSSL::Cipher.new('des-ede3-cbc')\n",
         [("RB-WEAK-HASH", "SHA-1"), ("RB-WEAK-CIPHER", "3DES")],
         "d = OpenSSL::Digest.new('SHA384')\nc = OpenSSL::Cipher.new('aes-256-gcm')\n"),
        ("go", "a.go", 'import "crypto/des"\nb, _ := des.NewTripleDESCipher(k)\nc, _ := des.NewCipher(k)\n',
         [("GO-WEAK-CIPHER", "3DES"), ("GO-WEAK-CIPHER", "DES")], 'import "crypto/aes"\nb, _ := aes.NewCipher(k)\n'),
    ]

    def test_detected_with_the_c_rule_conventions(self):
        for lang, path, src, want, _control in self.CASES:
            with self.subTest(lang=lang):
                fs = scan_code(src, path, [lang])
                self.assertEqual([(f.rule_id, f.algorithm) for f in fs], want)
                for f in fs:
                    self.assertEqual(f.status, CLASSICALLY_BROKEN)
                    if f.primitive == "symmetric":   # like C-WEAK-CIPHER: high confidence, data at rest
                        self.assertEqual((f.function, f.remediation, f.confidence), ("data-at-rest", "weak-cipher", "high"))
                    else:                            # like the *-WEAK-HASH rules: floored at P2 until triage
                        self.assertEqual((f.primitive, f.function, f.remediation, f.confidence),
                                         ("hash", "integrity", "weak-hash", "medium"))

    def test_controls_modern_algorithms(self):
        for lang, path, _src, _want, control in self.CASES:
            with self.subTest(lang=lang):
                self.assertEqual(code(control, path, lang), [])


# --------------------------------------------------------------------------------------- #12 test paths

class TestPaths(unittest.TestCase):
    def test_test_code_is_recognised(self):
        for p in ("crypto/rsa/rsa_test.cc", "net/quic/crypto_unittest.cc", "myapp/tests.py",
                  "app/src/androidTest/java/x/KeyStoreIT.java", "src/commonTest/kotlin/Sig.kt", "lib/src/testFixtures/a.kt",
                  "spec/support/certs/server.key", "spec/models/user_spec.rb", "packages/web/spec/api.spec.ts",
                  "gems/x/spec/helper.rb", "src/test/java/a/KeyTest.java", "Sources/AppTests/KeyTests.swift"):
            self.assertTrue(is_test_path(p), p)

    def test_production_lookalikes(self):
        for p in ("src/main/java/com/acme/Latest.java", "src/main/java/com/acme/attest/KeyAttest.java", "src/Acme/Contest.cs",
                  "pkg/apis/spec/tls.go", "api/spec/server.py", "src/main/java/com/acme/abTest/Exp.java",
                  "src/protest.c", "lib/latest_tests_runner.go"):
            self.assertFalse(is_test_path(p), p)

    def test_rust_test_module_covers_only_its_body(self):
        rs = ('pub fn a() { let k = Rsa::generate(2048).unwrap(); }\n'
              '#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let s = "}"; let c = \'{\'; let k = Rsa::generate(1024); }\n}\n'
              '\npub fn sign() { let k = Rsa::generate(3072).unwrap(); } // }\n'
              '#[cfg(test)]\nmod more {\n    fn u() { let k = Rsa::generate(4096); }\n}\n')
        got = [(f.line, f.in_test) for f in scan_code(rs, "src/sign.rs", ["rust"])]
        self.assertEqual(got, [(1, False), (5, True), (8, False), (11, True)])

    def test_rust_unclosed_test_module_runs_to_the_end(self):
        rs = "#[cfg(test)]\nmod tests {\n    fn t() { let k = Rsa::generate(1024); }\n"
        self.assertEqual([(f.line, f.in_test) for f in scan_code(rs, "src/x.rs", ["rust"])], [(3, True)])


# ----------------------------------------------------------------------- #13 classically broken parameters

class ClassicallyBrokenParameters(unittest.TestCase):
    def test_p192_sha1_kex_and_md5_signatures(self):
        self.assertEqual([(f.rule_id, f.curve, f.status) for f in
                          scan_code("EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime192v1);\n", "a.c", ["c"])],
                         [("C-EC", "P-192", CLASSICALLY_BROKEN), ("C-EC-NID", "P-192", CLASSICALLY_BROKEN)])
        self.assertEqual(code('const char *kex = "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1";\n', "kex.c", "c"),
                         [("ANY-SSH-KEX-NAME", "DH", CLASSICALLY_BROKEN)] * 2)
        self.assertEqual(code("tmpl.SignatureAlgorithm = x509.MD5WithRSA\n", "a.go", "go"),
                         [("GO-X509-SIGALG", "RSA", CLASSICALLY_BROKEN)])
        self.assertEqual(code('Signature s = Signature.getInstance("MD5withRSA");\n', "A.java", "java"),
                         [("JAVA-SIG", "RSA", CLASSICALLY_BROKEN)])

    def test_controls(self):
        self.assertEqual(code('const char *kex = "diffie-hellman-group14-sha256,curve25519-sha256";\n', "kex.c", "c"),
                         [("ANY-SSH-KEX-NAME", "DH", QUANTUM_VULNERABLE), ("ANY-SSH-KEX-NAME", "X25519", QUANTUM_VULNERABLE)])
        self.assertEqual(code("tmpl.SignatureAlgorithm = x509.SHA256WithRSA\n", "a.go", "go"),
                         [("GO-X509-SIGALG", "RSA", QUANTUM_VULNERABLE)])
        self.assertEqual([(f.curve, f.status) for f in
                          scan_code("EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);\n", "a.c", ["c"])],
                         [("P-384", QUANTUM_VULNERABLE)] * 2)


# ------------------------------------------------------------------------------------------- #14 comments

class Comments(unittest.TestCase):
    def lines(self, src, path, lang):
        return [(f.rule_id, f.line) for f in scan_code(src, path, [lang])]

    def test_docstrings_block_comments_and_trailing_comments(self):
        self.assertEqual(self.lines('def h(x):\n    """Legacy helper: wraps hashlib.md5(x); see rsa.generate_private_key()."""\n',
                                    "app/a.py", "python"), [])
        self.assertEqual(self.lines('def h(x):\n    r"""\n    Calls hashlib.md5(x).\n    """\n', "app/a.py", "python"), [])
        self.assertEqual(self.lines("/*\n   Old code called RSA_generate_key() and MD5(buf)\n*/\n#include <openssl/rsa.h>\n",
                                    "src/a.c", "c"), [])
        self.assertEqual(self.lines("#include <openssl/md5.h>\nint n = 0; // was MD5(buf, len, out)\n", "src/b.c", "c"), [])
        self.assertEqual(self.lines("import hashlib\nx = 1  # was hashlib.md5(x)\n", "app/c.py", "python"), [])
        self.assertEqual(self.lines("=begin\nOpenSSL::Digest::MD5.new\n=end\n", "a.rb", "ruby"), [])
        self.assertEqual(self.lines('@doc """\nUses OpenSSL::Digest::MD5 and :crypto.hash(:md5, x)\n"""\n', "a.ex", "elixir"), [])

    def test_controls_strings_are_code(self):
        self.assertEqual(self.lines("import hashlib\ns = '#'; h = hashlib.md5(b'')\n", "app/a.py", "python"),
                         [("PY-WEAK-HASH", 2)])
        self.assertEqual(self.lines("import hashlib\nPEM = '''\nhashlib.md5(b'')\n'''\n", "app/a.py", "python"),
                         [("PY-WEAK-HASH", 3)])
        self.assertEqual(self.lines("const u = 'http://x'; const e = crypto.createECDH('prime256v1');\n", "a.js", "javascript"),
                         [("JS-ECDH", 1)])
        # a regex literal holding "/*" does not open a block comment that would hide the next lines
        self.assertEqual(self.lines("s = s.replace(/\\/*$/, '');\nconst e = crypto.createECDH('prime256v1');\n",
                                    "a.js", "javascript"), [("JS-ECDH", 2)])
        self.assertEqual(self.lines('char *p = "/*"; RSA_new();\nchar q = \'"\'; RSA_new(); // RSA_sign(\n', "a.c", "c"),
                         [("C-RSA", 1), ("C-RSA", 2)])
        self.assertEqual(self.lines("fn f<'a>(x: &'a str) { let k = Rsa::generate(2048); } // Rsa::generate\n",
                                    "a.rs", "rust"), [("RS-RSA", 1)])
        self.assertEqual(self.lines('x = "#{a}"; d = OpenSSL::Digest::MD5.new # MD5\n', "a.rb", "ruby"),
                         [("RB-WEAK-HASH", 1)])

    def test_cr_only_line_endings(self):
        # a trailing comment or an open quote ends at a lone \r: it must not hide the rest of the file
        self.assertEqual(self.lines("int a; // x\rRSA *r = RSA_new();\r", "a.c", "c"), [("C-RSA", 2)])
        self.assertEqual(self.lines("import hashlib\rx = 1 # y\rh = hashlib.md5(b'')\r", "a.py", "python"),
                         [("PY-WEAK-HASH", 3)])
        self.assertEqual(self.lines("char c = '\"';\rRSA *r = RSA_new(); /* RSA_sign( */\r", "a.c", "c"), [("C-RSA", 2)])

    def test_blanking_keeps_lines_and_columns(self):
        # every str.splitlines() break survives (\x0c and U+2028 split lines for Python, not for C: a // comment
        # runs across them, so "c" is still comment text)
        text = "a = 1 /* x\r\n\x0c y */ b\n// z\u2028c\n"
        out = _blank_comments(text, "c")
        self.assertEqual(len(out), len(text))
        self.assertEqual(out.splitlines(), ["a = 1     ", "", "      b", "    ", " "])
        src = 'x = "/* not a comment */";\n'
        self.assertIs(_blank_comments(src, "c"), src, "no comment: the text is returned as is")
        self.assertIs(_blank_comments("x = 1 # c\n", "unknown-lang"), "x = 1 # c\n")


# ------------------------------------------------------------------------------------------- #15 PEM parsing

_OLD_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s:\-,]*?)-----END \1-----", re.S)


class PemParsing(unittest.TestCase):
    def test_linear_on_open_begins(self):
        for text in ("-----BEGIN CERTIFICATE-----" + " " * 200_000 + "!",
                     "-----BEGIN CERTIFICATE-----\nMIIB\n" * 20_000,
                     "-----BEGIN A-----\n" + "-----END B-----\n" * 20_000):
            t = time.perf_counter()
            self.assertEqual(parse_pem_blocks(text), [])
            self.assertLess(time.perf_counter() - t, 0.5)

    def test_same_blocks_as_the_previous_regex(self):
        pieces = ["-----BEGIN A-----", "-----END A-----", "-----BEGIN B-----", "-----END B-----", "-----BEGIN A B-----",
                  "-----END A B-----", "MIIB", "\n", " ", "!", "-", "-----", "BEGIN ", "END ", "Proc-Type: 4,x", ".", "\u00a0"]
        rng = random.Random(15)
        for _ in range(3000):
            text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
            old = [(m.group(1).strip(), m.start()) for m in _OLD_PEM_RE.finditer(text)]
            self.assertEqual([(label, off) for label, off, _ in parse_pem_blocks(text)], old, repr(text))

    def test_encrypted_legacy_key_and_bundle(self):
        body = base64.b64encode(b"\x30\x03\x02\x01\x00").decode()
        text = ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n" + body
                + "\n-----END RSA PRIVATE KEY-----\n-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n")
        got = [(label, off, info.get("encrypted")) for label, off, info in parse_pem_blocks(text)]
        self.assertEqual(got[0], ("RSA PRIVATE KEY", 0, True))
        self.assertEqual([g[0] for g in got], ["RSA PRIVATE KEY", "PUBLIC KEY"])


# --------------------------------------------------------------------------------------- shared helpers

class FindingHelpers(unittest.TestCase):
    def test_default_remediation_and_component(self):
        def rem(alg, prim, func="authentication"):
            return default_remediation(make_finding(rule_id="X", category="code", title="t", algorithm=alg,
                                                    primitive=prim, function=func, path="a/b.py"))
        self.assertEqual(rem("Kyber", "kem", "key-establishment"), "pre-standard-pq")
        self.assertEqual(rem("ML-KEM-768", "kem", "key-establishment"), "pq-param-upgrade")
        self.assertEqual(rem("MD5", "hash", "integrity"), "weak-hash")
        self.assertEqual(rem("3DES", "symmetric", "data-at-rest"), "weak-cipher")
        self.assertEqual(rem("TLS1.0", "protocol", "transport"), "legacy-tls")
        self.assertEqual(rem("TLS1.2", "protocol", "transport"), "tls-code")
        self.assertEqual(rem("ECDH", "key-agreement", "key-establishment"), "kex-code")
        self.assertEqual(rem("RSA", "signature"), "sig-code")
        self.assertEqual(rem("FOO", "other"), "inventory")
        self.assertEqual(default_component("services/pay/api/x.go"), "services/pay")
        self.assertEqual(default_component("main.go"), "(root)")
        f = make_finding(rule_id="X", category="config", title="t", algorithm="RSA", primitive="signature",
                         function="authentication", path="aws:acm/cert-1", fix_type="hardware")
        self.assertEqual((f.in_test, f.component, f.nsa_action), (False, "", 6))
        ca = make_finding(rule_id="X", category="code", title="t", algorithm="ECDSA", primitive="signature",
                          function="pki-ca", path="pki/ca.go")
        self.assertEqual(ca.nsa_action, 3)
        safe = make_finding(rule_id="X", category="code", title="t", algorithm="ML-KEM-1024", primitive="kem",
                            function="key-establishment", path="a.go", remediation="pq-param-upgrade")
        self.assertEqual(safe.remediation, "none", "nothing to upgrade on a CNSA 2.0 parameter set")

    def test_walk_yields_regular_files_only(self):
        tmp = tempfile.mkdtemp(prefix="pqc-walk-")
        self.addCleanup(shutil.rmtree, tmp, True)

        def put(rel, data=b"x = 1\n"):
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
            return p
        put("src/a.py")
        put("src/app.min.js")
        put("src/big.txt", b"x" * 2048)
        put("src/gen/x.gen.go")
        put("node_modules/lib/i.js")
        os.symlink(put("outside/real.py"), os.path.join(tmp, "src", "link.py"))
        if hasattr(os, "mkfifo"):
            os.mkfifo(os.path.join(tmp, "src", "pipe.py"))
        got = [rel for _, rel in walk(tmp, WalkOptions(excludes=["*.gen.go"], max_file_mb=1 / 1024))]
        self.assertEqual(got, ["outside/real.py", "src/a.py"])
        vendored = [rel for _, rel in walk(tmp, WalkOptions(include_vendored=True))]
        self.assertIn("node_modules/lib/i.js", vendored)
        self.assertIn("src/big.txt", vendored)

    def test_read_text_and_bytes(self):
        tmp = tempfile.mkdtemp(prefix="pqc-read-")
        self.addCleanup(shutil.rmtree, tmp, True)
        latin, binary = os.path.join(tmp, "l.txt"), os.path.join(tmp, "b.bin")
        with open(latin, "wb") as fh:
            fh.write(b"caf\xe9 RSA\n")
        with open(binary, "wb") as fh:
            fh.write(b"\x7fELF\x00\x01")
        self.assertEqual(read_text(latin), "café RSA\n")
        self.assertIsNone(read_text(binary), "NUL in the first 8 KiB: not text")
        self.assertEqual(read_bytes(binary), b"\x7fELF\x00\x01")
        missing = os.path.join(tmp, "missing")
        self.assertIsNone(read_text(missing))
        self.assertIsNone(read_bytes(missing))


class CDeclarations(unittest.TestCase):
    SRC = ("RSA *RSA_new(void);\nextern int RSA_sign(int t);\n#define NEWKEY() RSA_new()\n"
           "static inline RSA *mk(void) { return RSA_new(); }\nr = RSA_new();\n")

    def test_header_prototypes_and_extern_are_not_uses(self):
        self.assertEqual([f.line for f in scan_code(self.SRC, "include/k.h", ["c"])], [3, 4, 5])

    def test_control_source_file_keeps_definitions(self):
        self.assertEqual([f.line for f in scan_code(self.SRC, "src/k.c", ["c"])], [1, 3, 4, 5])

    def test_nested_rust_test_modules_merge(self):
        rs = ("#[cfg(test)]\nmod tests {\n    #[cfg(test)]\n    mod inner {\n        fn a() { Rsa::generate(1024); }\n"
              "    }\n    fn b() { Rsa::generate(2048); }\n}\nfn c() { Rsa::generate(4096); }\n")
        self.assertEqual([(f.line, f.in_test) for f in scan_code(rs, "src/k.rs", ["rust"])],
                         [(5, True), (7, True), (9, False)])


if __name__ == "__main__":
    unittest.main()

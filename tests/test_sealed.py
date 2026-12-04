"""Committed ciphertext (sops, age, Sealed Secrets, OpenPGP, git-crypt) and release-signing keys.

Synthetic artefacts always run; real GnuPG / age artefacts are generated at test time when the tools are on PATH.
No key material is ever written to a finding - only algorithm, size and labels.
"""
import base64
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

from helpers import must

from pqcaudit.model import PQ_NONCOMPLIANT, PQ_SAFE, QUANTUM_VULNERABLE
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.material import scan_material
from pqcaudit.scanners.sealed import scan_sealed, scan_sealed_binary

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
AGE_X = "age1" + (BECH32 * 2)[:58]
AGE_PQ = "age1pq1" + (BECH32 * 5)[:120]
COSIGN_PUB = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+2dUJiUo9RsPdyHPzKf/kcCEim6k
VqxzzcSIiGo/iLkVoukqUrsIGr9iwQI1zOAnxp6g/yFIKVI11LOQjp5C6w==
-----END PUBLIC KEY-----
"""
FAKE_AGE_ARMOR = ("-----BEGIN AGE ENCRYPTED FILE-----\n"
                  + base64.b64encode(b"age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n").decode()
                  + "\n-----END AGE ENCRYPTED FILE-----\n")


def sops_yaml(*recipients):
    lines = ["password: ENC[AES256_GCM,data:Zm9v,iv:YmFy,tag:YmF6,type:str]",
             "token: ENC[AES256_GCM,data:cXV4,iv:YmFy,tag:YmF6,type:str]", "sops:"]
    for r in recipients:
        if r.startswith("age1"):
            lines += ["    age:", f"        - recipient: {r}", "          enc: |"]
            lines += ["            " + ln for ln in FAKE_AGE_ARMOR.splitlines()]
        else:
            lines += ["    kms:", f"        - arn: {r}"]
    lines += ["    version: 3.12.0"]
    return "\n".join(lines) + "\n"


def only(findings, rule_id):
    hits = [f for f in findings if f.rule_id == rule_id]
    assert len(hits) == 1, [(f.rule_id, f.algorithm) for f in findings]
    return hits[0]


class Sops(unittest.TestCase):
    def test_age_x25519_recipient_is_harvestable(self):
        fs = scan_sealed(sops_yaml(AGE_X), "secrets/prod.enc.yaml")
        f = only(fs, "SECRETS-SOPS")
        self.assertEqual((f.algorithm, f.status, f.remediation), ("X25519", QUANTUM_VULNERABLE, "committed-ciphertext"))
        self.assertEqual(f.extra["values"], 2)
        self.assertTrue(f.extra.get("nsa_flagged"))
        self.assertNotIn("CIPHERTEXT-AGE", {x.rule_id for x in fs})   # the embedded data-key armor is not re-reported

    def test_weakest_recipient_decides(self):
        f = only(scan_sealed(sops_yaml(AGE_PQ, AGE_X), "s.yaml"), "SECRETS-SOPS")
        self.assertEqual(f.algorithm, "X25519")
        self.assertIn("any classical recipient can unwrap", f.evidence)

    def test_pq_and_kms_recipients(self):
        pq = only(scan_sealed(sops_yaml(AGE_PQ), "s.yaml"), "SECRETS-SOPS")
        self.assertEqual((pq.status, pq.remediation), (PQ_NONCOMPLIANT, "pq-param-upgrade"))
        kms = only(scan_sealed(sops_yaml("arn:aws:kms:us-east-1:111122223333:key/abcd"), "s.yaml"), "SECRETS-SOPS")
        self.assertEqual((kms.status, kms.remediation), (PQ_SAFE, "none"))

    def test_creation_rules(self):
        text = f"creation_rules:\n  - path_regex: .*\\.enc\\.yaml$\n    age: >-\n      {AGE_X}\n"
        f = only(scan_sealed(text, ".sops.yaml"), "SECRETS-SOPS-CONFIG")
        self.assertEqual((f.category, f.algorithm), ("config", "X25519"))
        self.assertEqual(scan_sealed(text, "docs/notes.yaml"), [])   # only the real .sops.yaml is a config

    def test_plain_yaml_is_ignored(self):
        self.assertEqual(scan_sealed("password: ENC[AES256_GCM,data:x]\n", "x.yaml"), [])   # no sops metadata


class OtherCiphertext(unittest.TestCase):
    def test_sealed_secret(self):
        text = "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: db\nspec:\n  encryptedData: {}\n"
        f = only(scan_sealed(text, "k8s/db-sealed.yaml"), "SECRETS-SEALED")
        self.assertEqual((f.algorithm, f.key_size, f.extra["platform"]), ("RSA", 4096, "k8s"))

    def test_age_binary_header(self):
        x = scan_sealed_binary(b"age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n\x00\x01", "backup.age")
        self.assertEqual(only(x, "CIPHERTEXT-AGE").algorithm, "X25519")
        pq = scan_sealed_binary(b"age-encryption.org/v1\n-> mlkem768x25519 abc\nxyz\n--- mac\n\x00", "b.age")
        self.assertEqual(only(pq, "CIPHERTEXT-AGE").status, PQ_NONCOMPLIANT)
        self.assertEqual(scan_sealed_binary(b"age-encryption.org/v1\n-> scrypt salt 18\nxyz\n--- mac\n", "p.age"), [])

    def test_git_crypt_key_file(self):
        # v3 PKESK (tag 1) to an RSA-2048 key, then an empty SEIPD packet (tag 18)
        body = bytes([3]) + b"\x11" * 8 + bytes([1]) + struct.pack(">H", 2048) + b"\x80" + b"\x00" * 255
        n = len(body) - 192
        pkt = bytes([0xC1, (n >> 8) + 192, n & 0xFF]) + body + bytes([0xD2, 1, 1])
        fpr = "A" * 40
        f = only(scan_sealed_binary(pkt, f".git-crypt/keys/default/0/{fpr}.gpg"), "SECRETS-GIT-CRYPT")
        self.assertEqual((f.algorithm, f.status, f.extra["platform"]), ("RSA", QUANTUM_VULNERABLE, "git"))


class SigningKeys(unittest.TestCase):
    def _blob(self, comment, raw):
        return f"untrusted comment: {comment}\n{base64.b64encode(raw).decode()}\n"

    def test_minisign_and_signify_public_keys(self):
        pub = b"Ed" + b"\x01" * 8 + b"\x02" * 32
        m = only(scan_sealed(self._blob("minisign public key 0101010101010101", pub), "minisign.pub"), "SIGN-MINISIGN")
        s = only(scan_sealed(self._blob("signify public key", pub), "release.pub"), "SIGN-SIGNIFY")
        for f in (m, s):
            self.assertEqual((f.algorithm, f.function, f.remediation), ("EdDSA", "code-signing", "release-signing"))
            self.assertTrue(f.extra.get("nsa_flagged"))

    def test_minisig_signature_is_not_a_key(self):
        sig = b"Ed" + b"\x01" * 72
        self.assertEqual(scan_sealed(self._blob("signature from minisign secret key", sig), "a.minisig"), [])

    def test_secret_key_reported_without_material(self):
        raw = b"Ed" + b"\x09" * 156
        text = self._blob("minisign encrypted secret key", raw)
        f = only(scan_sealed(text, "minisign.key"), "KEY-PRIVATE-IN-REPO")
        blob = base64.b64encode(raw).decode()
        self.assertNotIn(blob[:24], f.snippet + f.evidence + str(f.extra))

    def test_cosign_private_key_label(self):
        text = ("-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\n" + base64.b64encode(b"{}" * 40).decode()
                + "\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n")
        fs = scan_material(text, "cosign.key")
        self.assertTrue(fs)
        # a private key in git is a git-history problem first, so it is grouped under the "git" platform
        self.assertEqual({(f.rule_id, f.curve, f.function, f.extra.get("platform")) for f in fs},
                         {("KEY-PRIVATE-IN-REPO", "P-256", "code-signing", "git")})
        pub = scan_material(COSIGN_PUB, "cosign.pub")
        self.assertEqual({(f.rule_id, f.curve, f.function, f.extra.get("platform"), f.remediation) for f in pub},
                         {("KEY-PUBLIC", "P-256", "code-signing", "cosign", "release-signing")})

    def test_ssh_mldsa_public_key(self):
        def s(b):
            return struct.pack(">I", len(b)) + b
        blob = s(b"ssh-mldsa44-ed25519") + s(b"\x03" * 1312 + b"\x04" * 32)
        line = f"ssh-mldsa44-ed25519 {base64.b64encode(blob).decode()} deploy@ci\n"
        fs = scan_material(line, "deploy/authorized_keys")
        self.assertTrue(fs)
        self.assertTrue(all(f.algorithm.startswith("ML-DSA-44") or f.algorithm == "ML-DSA-44" for f in fs), fs)
        self.assertFalse(any(f.status == QUANTUM_VULNERABLE for f in fs))


GPG = shutil.which("gpg")
AGE, AGE_KEYGEN = shutil.which("age"), shutil.which("age-keygen")


class RealArtefacts(unittest.TestCase):
    """Generated with the real tools - the parser must agree with what GnuPG and age write."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-sealed-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_tool(self, *args, env=None, data=None):
        return subprocess.run(args, cwd=self.tmp, env=env, input=data, capture_output=True, check=True, timeout=60)

    @unittest.skipUnless(GPG, "gpg not installed")
    def test_gnupg_keys_message_and_signature(self):
        home = os.path.join(self.tmp, "gh")
        os.mkdir(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        g = [GPG, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        self.run_tool(*g, "--quick-gen-key", "Release <rel@example.invalid>", "rsa3072", "sign,cert", "1d", env=env)
        cols = self.run_tool(GPG, "--batch", "--with-colons", "--list-keys", env=env).stdout.decode()
        fpr = must(re.search(r"(?m)^fpr:+([0-9A-F]{40}):", cols)).group(1)
        self.run_tool(*g, "--quick-add-key", fpr, "rsa3072", "encr", "1d", env=env)
        pub = self.run_tool(GPG, "--batch", "--armor", "--export", "rel@example.invalid", env=env).stdout.decode()
        msg = self.run_tool(GPG, "--batch", "--armor", "--trust-model", "always", "-r", "rel@example.invalid",
                            "--encrypt", env=env, data=b"hello").stdout.decode()
        sig = self.run_tool(*g, "--armor", "--detach-sign", env=env, data=b"hello").stdout.decode()
        sec = self.run_tool(*g, "--armor", "--export-secret-keys", "rel@example.invalid", env=env).stdout.decode()

        k = only(scan_sealed(pub, "keys/release.asc"), "PGP-KEY")
        self.assertEqual((k.algorithm, k.key_size), ("RSA", 3072))
        self.assertIsNone(k.extra.get("nsa_flagged"))          # RSA-3072 is the advisory's interim base size
        self.assertEqual(only(scan_sealed(msg, "data/x.asc"), "CIPHERTEXT-PGP").algorithm, "RSA")
        self.assertEqual(only(scan_sealed(sig, "dist/x.sig"), "PGP-SIGNATURE").algorithm, "RSA")
        p = only(scan_sealed(sec, "keys/release.sec.asc"), "KEY-PRIVATE-IN-REPO")
        body = [ln for ln in sec.splitlines() if len(ln) > 40 and ":" not in ln]
        dump = p.snippet + p.evidence + str(p.extra)
        self.assertFalse(any(ln[:32] in dump for ln in body[1:5]))

    @unittest.skipUnless(AGE and AGE_KEYGEN, "age not installed")
    def test_age_x25519_and_pq(self):
        out = {}
        for name, flag in (("x", []), ("pq", ["-pq"])):
            key = os.path.join(self.tmp, name + ".key")
            try:
                self.run_tool(AGE_KEYGEN, *flag, "-o", key)
            except subprocess.CalledProcessError:
                self.skipTest("age-keygen without -pq (needs age >= 1.3.0)")
            recip = self.run_tool(AGE_KEYGEN, "-y", key).stdout.decode().strip()
            out[name] = self.run_tool(AGE, "-r", recip, data=b"hello").stdout
        self.assertEqual(only(scan_sealed_binary(out["x"], "b/x.age"), "CIPHERTEXT-AGE").algorithm, "X25519")
        pq = only(scan_sealed_binary(out["pq"], "b/pq.age"), "CIPHERTEXT-AGE")
        self.assertEqual((pq.algorithm, pq.status), ("ML-KEM-768", PQ_NONCOMPLIANT))


class ThroughTheWalker(unittest.TestCase):
    def test_scan_repo_finds_committed_ciphertext(self):
        tmp = tempfile.mkdtemp(prefix="pqc-sealed-repo-")
        try:
            os.makedirs(os.path.join(tmp, "secrets"))
            os.makedirs(os.path.join(tmp, "k8s"))
            with open(os.path.join(tmp, "secrets", "prod.enc.yaml"), "w", encoding="utf-8") as fh:
                fh.write(sops_yaml(AGE_X))
            with open(os.path.join(tmp, "k8s", "db.yaml"), "w", encoding="utf-8") as fh:
                fh.write("kind: SealedSecret\nmetadata:\n  name: db\n")
            with open(os.path.join(tmp, "backup.age"), "wb") as fh:
                fh.write(b"age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n\x00")
            rules = {f["rule_id"] for f in scan_repo(tmp)["findings"]}
            self.assertTrue({"SECRETS-SOPS", "SECRETS-SEALED", "CIPHERTEXT-AGE"} <= rules, rules)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

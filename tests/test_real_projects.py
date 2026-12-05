"""Gaps found by scanning real projects (OpenSSH, libsignal, Mastodon, Keycloak, Caddy) for the published examples."""
import base64
import json
import os
import shutil
import struct
import tempfile
import unittest
from datetime import date

from helpers import AS_OF, HAS_OPENSSL, openssl

from pqcaudit.context import resolve
from pqcaudit.planner import plan_all
from pqcaudit.reports.exports import summary_md
from pqcaudit.reports.html import RISK_CONTEXT, build_charts, decisions, render_engineering, render_executive
from pqcaudit.risk import score_all, score_finding
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.common import is_test_path, make_finding
from pqcaudit.scanners.configs import is_config_file
from pqcaudit.scanners.material import scan_material


class NonProductionPaths(unittest.TestCase):
    def test_regress_testsuite_and_docs_are_not_production(self):
        for p in ("regress/unittests/sshkey/testdata/rsa_1", "regress/rsa_openssh.pub",                 # OpenSSH
                  "testsuite/integration-arquillian/servers/auth-server/common/keystore/client.key",  # Keycloak
                  "test-framework/oauth/src/main/java/org/x/OAuthIdentityProvider.java",
                  "docs/documentation/server_admin/topics/oid4vci/proofs.adoc", "doc/release-notes.md"):
            self.assertTrue(is_test_path(p), p)

    def test_lookalike_directories_stay_production(self):
        # libsignal's attestation crate is rust/attest/: a suffix match on "test" would hide real code
        for p in ("rust/attest/src/client_connection.rs", "src/latest/key.c", "contest/main.go",
                  "app/lib/doctor.rb", "dockerfiles/base/Dockerfile"):
            self.assertFalse(is_test_path(p), p)

    def test_rust_benches_fuzz_and_test_modules(self):
        for p in ("rust/protocol/benches/session.rs", "fuzz/fuzz_targets/kem.rs", "rust/net/src/tests.rs"):
            self.assertTrue(is_test_path(p), p)
        rs = ("pub fn agree() { let k = X25519::new(); }\n\n#[cfg(test)]\nmod tests {\n"
              "    use super::*;\n    fn t() { let r = Rsa::generate(2048); }\n}\n")
        got = {f.line: f.in_test for f in scan_code(rs, "rust/protocol/src/kem.rs", ["rust"])
               if f.rule_id.startswith("RS-")}
        self.assertTrue(got, "sample should fire Rust rules")
        self.assertEqual({ln: t for ln, t in got.items()}, {ln: ln > 1 for ln in got})

    def test_man_pages_are_not_ssh_configuration(self):
        for p in ("sshd_config", "etc/ssh/sshd_config", "ssh_config"):
            self.assertTrue(is_config_file(p), p)
        for p in ("sshd_config.5", "ssh_config.5", "sshd_config.0"):
            self.assertFalse(is_config_file(p), p)


class ProtocolRules(unittest.TestCase):
    def test_web_push_encryption_and_vapid(self):
        rb = ("payload = Webpush::Encryption.encrypt(json, key_p256dh, key_auth)\n"
              "legacy = Webpush::Legacy::Encryption.encrypt(json, key_p256dh, key_auth)\n"
              "vapid_key = Webpush.generate_key\n")
        got = [(f.rule_id, f.algorithm, f.curve, f.function) for f in scan_code(rb, "app/lib/push.rb", ["ruby"])]
        self.assertEqual(got, [("WEBPUSH-ECDH", "ECDH", "P-256", "key-establishment")] * 2 +
                         [("WEBPUSH-VAPID", "ECDSA", "P-256", "authentication")])
        # the generic kex-code playbook (ML-KEM snippets) cannot apply to a fixed protocol
        self.assertEqual({f.remediation for f in scan_code(rb, "app/lib/push.rb", ["ruby"])}, {"web-push"})
        self.assertTrue(all(f.extra.get("nsa_flagged") for f in scan_code(rb, "app/lib/push.rb", ["ruby"])))
        js = "await webpush.sendNotification(subscription, body);\nconst keys = webpush.generateVAPIDKeys();\n"
        self.assertEqual({f.rule_id for f in scan_code(js, "src/push.ts", ["javascript"])},
                         {"WEBPUSH-ECDH", "WEBPUSH-VAPID"})
        java = "import nl.martijndwars.webpush.PushService;\nPushService s = new PushService(pub, priv);\n"
        self.assertEqual([f.rule_id for f in scan_code(java, "src/Push.java", ["java"])], ["JAVA-WEBPUSH-ECDH"])
        # payload encryption also needs the subscription's auth secret (RFC 8291): not HNDL on its own. VAPID signs.
        found = (scan_code(rb, "app/lib/push.rb", ["ruby"]) + scan_code(js, "src/push.ts", ["javascript"])
                 + scan_code(java, "src/Push.java", ["java"]))
        self.assertEqual({(f.rule_id, "auth secret" in f.extra.get("hndl_also_needs", "")) for f in found},
                         {("WEBPUSH-ECDH", True), ("JAVA-WEBPUSH-ECDH", True), ("WEBPUSH-VAPID", False)})
        # without the library import, PushService is someone else's class
        self.assertEqual(scan_code("PushService s = new PushService();\n", "src/P.java", ["java"]), [])

    def test_ssh_hybrid_kex_names_in_c_are_recognised(self):
        h = ('#define KEX_SERVER_KEX \\\n\t"mlkem768x25519-sha256," \\\n\t"sntrup761x25519-sha512," \\\n'
             '\t"curve25519-sha256"\n')
        got = {(f.rule_id, f.algorithm.lower(), f.status) for f in scan_code(h, "myproposal.h", ["c"])}
        self.assertIn(("ANY-PQ-SIGNAL", "mlkem768x25519-sha256", "pq-safe-not-cnsa"), got)
        self.assertIn(("ANY-PQ-PRESTANDARD", "sntrup761x25519-sha512", "pq-prestandard"), got)

    def test_ruby_generic_pkey_api(self):
        rb = ("key = OpenSSL::PKey.generate_key('ed25519')\n"
              "pub = OpenSSL::PKey.new_raw_public_key('ED25519', raw)\n"
              "kx = OpenSSL::PKey.generate_key(\"x25519\")\n"
              "pq = OpenSSL::PKey.generate_key('ml-dsa-44')\n")
        got = [(f.rule_id, f.algorithm) for f in scan_code(rb, "app/models/fasp/provider.rb", ["ruby"])]
        self.assertEqual(got, [("RB-PKEY-GENERIC", "EdDSA"), ("RB-PKEY-GENERIC", "EdDSA"),
                               ("RB-PKEY-GENERIC", "X25519"), ("ANY-PQ-SIGNAL", "ML-DSA-44")])

    def test_dockerfile_from_resolves_arg_defaults(self):
        from pqcaudit.scanners.deps import scan_manifest
        df = ('ARG BASE_REGISTRY="docker.io"\nARG RUBY_VERSION="4.0.10"\nARG DEBIAN_VERSION="trixie"\n'
              'FROM ${BASE_REGISTRY}/ruby:${RUBY_VERSION}-slim-${DEBIAN_VERSION} AS ruby\n')
        got = [(f.rule_id, f.extra.get("image")) for f in scan_manifest("docker", df, "Dockerfile")]
        self.assertEqual(got, [("IMAGE-OPENSSL-PQ-CAPABLE", "ruby:4.0.10-slim-trixie")])

    def test_java_generic_ssl_context_is_not_legacy(self):
        # SunJSSE's "SSL" context is the "TLS" context (TLS 1.3/1.2); only explicit old versions are legacy
        self.assertEqual(scan_code('ctx = SSLContext.getInstance("SSL");\n', "A.java", ["java"]), [])
        legacy = scan_code('ctx = SSLContext.getInstance("TLSv1");\n', "A.java", ["java"])
        self.assertEqual([f.rule_id for f in legacy], ["JAVA-SSLCTX-LEGACY"])


class ProtocolNamesInCode(unittest.TestCase):
    def test_ssh_kex_names_take_their_own_curve(self):
        # a list names several: ecdh-sha2-nistp256 must not borrow Curve25519 from its neighbour
        go = 'cfg.KeyExchanges = []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}\n'
        got = [(f.algorithm, f.curve, f.remediation) for f in scan_code(go, "ssh/client.go", ["go"])]
        self.assertEqual(got, [("X25519", None, "ssh-kex"), ("ECDH", "P-256", "ssh-kex"), ("DH", None, "ssh-kex")])
        c = 'const char *k = "ecdh-sha2-nistp384,curve25519-sha256@libssh.org";\n'
        self.assertEqual([(f.algorithm, f.curve) for f in scan_code(c, "kex.c", ["c"])],
                         [("ECDH", "P-384"), ("X25519", None)])
        # PQ hybrids are a positive signal, not a classical KEX name
        self.assertNotIn("ANY-SSH-KEX-NAME",
                         {f.rule_id for f in scan_code('"mlkem768x25519-sha256"\n', "kex.c", ["c"])})

    def test_hpke_classical_dhkem(self):
        cases = [("hpke_types::KemAlgorithm::DhKem25519", "rust", "X25519", None),  # hpke-rs (libsignal)
                 ('let t = "DHKEM(P-256, HKDF-SHA256)";', "rust", "ECDH", "P-256"),     # RFC 9180 name
                 ("type K = hpke::kem::X25519HkdfSha256;", "rust", "X25519", None),     # rust-hpke
                 ("type P = hpke::kem::DhP384HkdfSha384;", "rust", "ECDH", "P-384"),
                 ("kem := hpke.DHKEM(ecdh.X25519())", "go", "X25519", None),
                 ("EVP_hpke_p256_hkdf_sha256();", "c", "ECDH", "P-256"),                 # BoringSSL
                 ("suite.kem_id = OSSL_HPKE_KEM_ID_X448;", "c", "X448", None),          # OpenSSL
                 ("const s = new DhkemX25519HkdfSha256();", "javascript", "X25519", None)]  # hpke-js
        for src, lang, alg, curve in cases:
            got = [(f.algorithm, f.curve, f.function) for f in scan_code(src + "\n", "src/h.x", [lang])]
            self.assertEqual(got, [(alg, curve, "key-establishment")], src)
        # case matters: an identifier that merely contains "dhp256" is not an HPKE suite
        self.assertEqual(scan_code("let d = dhp256x; let k = KemAlgorithm::XWingDraft06;\n", "a.rs", ["rust"]), [])

    def test_noise_patterns_without_a_kem(self):
        rs = ('pub const NOISE_PATTERN: &str = "Noise_NK_25519_ChaChaPoly_SHA256";\n'
              'pub const NOISE_PATTERN_HFS: &str = "Noise_NKhfs_25519+Kyber1024_ChaChaPoly_SHA256";\n')
        self.assertEqual([(f.line, f.algorithm) for f in scan_code(rs, "rust/attest/src/c.rs", ["rust"])
                          if f.rule_id.startswith("ANY-NOISE")], [(1, "X25519")])
        go = 'const protocol = "Noise_XK_secp256k1_ChaChaPoly_SHA256"\n'  # Lightning BOLT 8
        self.assertEqual([(f.algorithm, f.curve) for f in scan_code(go, "brontide/noise.go", ["go"])],
                         [("ECDH", "secp256k1")])

    def test_c_header_prototypes_are_not_uses(self):
        h = ('#include "crypto_api.h"\nint\tcrypto_sign_ed25519_detached(unsigned char *, unsigned long long *,\n'
             "static inline int f(void) { return crypto_sign_ed25519_verify_detached(s, m, ml, pk); }\n"
             "#define SIGN(a) crypto_sign_ed25519(a)\n")
        self.assertEqual([f.line for f in scan_code(h, "crypto_api.h", ["c"])], [3, 4])  # the call and the macro
        self.assertEqual([f.line for f in scan_code(h, "ed25519.c", ["c"])], [2, 3, 4])  # .c files are unchanged

    def test_libsodium_sign_rule_is_ed25519_only(self):
        # OpenSSH's crypto_api.h also declares crypto_sign_mldsa44(): ML-DSA, not Ed25519
        c = '#include "crypto_api.h"\nr = crypto_sign_mldsa44(sig, m);\nr = crypto_sign_ed25519_detached(s, &l, m, n, k);\n'
        self.assertEqual([(f.line, f.algorithm) for f in scan_code(c, "ssh-mldsa-eddsa.c", ["c"])
                          if f.rule_id == "C-SODIUM-SIGN"], [(3, "EdDSA")])

    def test_rust_tls_group_lists(self):
        rs = 'b.set_groups_list("X25519MLKEM768:X25519")?;\nb.set_curves_list("P-256:X25519")?;\n'
        got = [(f.rule_id, f.status) for f in scan_code(rs, "src/tls.rs", ["rust"])]
        self.assertEqual(got, [("RS-TLS-GROUPS", "pq-safe-not-cnsa"), ("RS-TLS-GROUPS", "quantum-vulnerable")])

    def test_libsodium_guard_covers_vendored_headers(self):
        # OpenSSH vendors crypto_api.h (TweetNaCl-style), not sodium.h
        src = "{inc}\nint r = crypto_sign_ed25519(sm, &smlen, m, mlen, sk);\n"
        for inc in ('#include "crypto_api.h"', "#include <sodium.h>", '#include "tweetnacl.h"'):
            self.assertEqual([f.rule_id for f in scan_code(src.format(inc=inc), "ed25519.c", ["c"])],
                             ["C-SODIUM-SIGN"], inc)
        self.assertEqual(scan_code("int r = crypto_sign(sm, m);\n", "other.c", ["c"]), [])  # not NaCl's
        # OpenSSH kexc25519.c declares the NaCl function itself: the calls count, the extern declaration does not
        kx = ("#include \"kex.h\"\nextern int crypto_scalarmult_curve25519(u_char a[32], const u_char b[32],\n"
              "    const u_char c[32]);\ncrypto_scalarmult_curve25519(pub, key, basepoint);\n")
        self.assertEqual([(f.line, f.algorithm) for f in scan_code(kx, "kexc25519.c", ["c"])], [(4, "X25519")])

    def test_openssl_ec_key_is_ecdh_in_a_file_that_only_derives(self):
        setup = "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\n"
        kex = scan_code(setup + "ECDH_compute_key(buf, len, pub, k, NULL);\n", "kexecdh.c", ["c"])
        self.assertEqual({(f.algorithm, f.function, f.remediation) for f in kex if f.rule_id.startswith("C-EC")},
                         {("ECDH", "key-establishment", "kex-code")})
        sig = scan_code(setup + "ECDSA_do_sign(d, dlen, k);\n", "ssh-ecdsa.c", ["c"])
        self.assertEqual({f.algorithm for f in sig if f.rule_id.startswith("C-EC")}, {"ECDSA"})


class SshKeyParsing(unittest.TestCase):
    @staticmethod
    def line(declared, blob_type):
        blob = struct.pack(">I", len(blob_type)) + blob_type + struct.pack(">I", 32) + bytes(range(32))
        return f"{declared} {base64.b64encode(blob).decode()} user@host\n"

    def test_blob_must_match_the_declared_type(self):
        ok = scan_material(self.line("ssh-ed25519", b"ssh-ed25519"), "keys/id.pub")
        self.assertEqual([(f.rule_id, f.algorithm) for f in ok], [("SSH-PUBKEY", "EdDSA")])
        # a deliberately broken test vector: its "algorithm" would otherwise be whatever bytes it carries
        self.assertEqual(scan_material(self.line("ssh-ed25519", b"ssh-ed25519\xffjunk"), "keys/bad.pub"), [])


class Scoring(unittest.TestCase):
    ATTRS = dict(exposure="internet", criticality="high", data_secrecy_years=10, asset_lifetime_years=5,
                 regulatory=["commercial"])

    def test_pre_standard_pq_is_not_harvest_exposed(self):
        f = scan_code('"sntrup761x25519-sha512"\n', "kex.c", ["c"])[0]
        r = score_finding(f, self.ATTRS, "nist", date.fromisoformat(AS_OF), 2030)
        self.assertFalse(r["hndl"])
        self.assertTrue(any("no harvest-now-decrypt-later exposure" in w for w in r["rationale"]), r["rationale"])

    def test_nist_profile_counts_ml_kem_768_as_pq_safe(self):
        f = make_finding(rule_id="T", category="code", title="t", algorithm="ML-KEM-768", primitive="kem",
                         function="key-establishment", path="src/kem.rs", line=1)
        f.id = "F-0000000001"
        inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict()]}
        with tempfile.TemporaryDirectory() as d:
            got = {p: score_all(d, [inv], profile=p, as_of=AS_OF)["summary"]["findings_pq_safe"]
                   for p in ("nist", "cnsa2")}
        self.assertEqual(got, {"nist": 1, "cnsa2": 0})

    def test_test_only_issues_cost_fixture_work_not_a_migration(self):
        fs = [make_finding(rule_id="T", category="code", title="t", algorithm="RSA", primitive="signature",
                           function="authentication", path=p, line=1) for p in ("src/sign.c", "regress/keys/rsa_1")]
        for n, f in enumerate(fs):
            f.id = f"F-00000000e{n}"
        inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict() for f in fs]}
        with tempfile.TemporaryDirectory() as d:
            got = {i["triage"]: i["effort_weeks"] for i in score_all(d, [inv], profile="nist", as_of=AS_OF)["issues"]}
        self.assertEqual(got["open"], 1.0)
        self.assertLess(got["test_only"], 0.5)

    def test_most_specific_component_wins(self):
        ctx = {"components": [{"name": "app", "paths": ["src"], "exposure": "internal"},
                              {"name": "crypto", "paths": ["src/crypto"], "exposure": "internet"}]}
        def comp(path):
            return resolve(ctx, make_finding(rule_id="T", category="code", title="t", algorithm="RSA",
                                             primitive="signature", function="authentication", path=path))
        self.assertEqual((comp("src/crypto/sign.c")["component"], comp("src/crypto/sign.c")["exposure"]),
                         ("crypto", "internet"))
        self.assertEqual(comp("src/main.c")["component"], "app")


class Narratives(unittest.TestCase):
    def build(self, profile, narrative, remediation=None, extra=None):
        f = make_finding(rule_id="T", category="code", title="t", algorithm="ECDH", curve="P-256",
                         primitive="key-agreement", function="key-establishment", path="src/kex.c", line=1,
                         remediation=remediation, extra=extra)
        f.id = "F-0000000002"
        inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict()]}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".pqc"))
            with open(os.path.join(d, ".pqc", "annotations.json"), "w", encoding="utf-8") as fh:
                json.dump({"narrative": narrative}, fh)
            s = score_all(d, [inv], profile=profile, as_of=AS_OF)
        return s, plan_all(s)

    def test_executive_summary_markdown_leads_with_the_narrative(self):
        s, plan = self.build("nist", {"executive": "Two findings matter.\n\nThe rest can wait."})
        md = summary_md(s, plan)
        self.assertLess(md.index("## Summary"), md.index("## Top risks"))
        self.assertIn("Two findings matter.", md)

    def test_what_is_at_risk_survives_a_custom_narrative(self):
        """AES-256 / SHA-2 are not at risk; public-key crypto is. Every executive output says so, whoever wrote it."""
        for narrative in ({}, {"executive": "Our own board summary."}):
            s, plan = self.build("nist", narrative)
            html = render_executive(s, plan, build_charts(s, plan))
            md = summary_md(s, plan)
            self.assertEqual(html.count("A quantum computer does not break AES-256, SHA-2 or SHA-3"), 1, narrative)
            self.assertEqual(md.count(RISK_CONTEXT), 1, narrative)
            self.assertLess(md.index(RISK_CONTEXT), md.index("## Top risks"))

    def test_procurement_decision_follows_the_profile(self):
        for profile, want, unwanted in (("nist", "support for FIPS 203 and FIPS 204", "CNSA"),
                                        ("cnsa2", "CNSA 2.0", None), ("eo14412", "EO 14412", "CNSA")):
            s, plan = self.build(profile, {}, remediation="runtime-upgrade")  # a runtime to buy or upgrade
            text = " ".join(decisions(s, plan))
            self.assertIn(want, text, profile)
            if unwanted:
                self.assertNotIn(unwanted, text, profile)

    def test_floor_exception_is_stated_only_where_it_applies(self):
        """The method text names the second-secret exception to the P0 floor only in reports with such an issue."""
        from pqcaudit.planner import render_plan_md
        for extra, want in ((None, 0), ({"hndl_also_needs": "the subscription's auth secret"}, 1)):
            s, plan = self.build("nist", {}, extra=extra)
            ch = build_charts(s, plan)
            for name, text in (("executive", render_executive(s, plan, ch)),
                               ("engineering", render_engineering(s, plan, ch)),
                               ("plan", render_plan_md(s, plan))):
                with self.subTest(extra=bool(extra), output=name):
                    self.assertEqual(text.count("the Web Push auth secret"), want)
                    self.assertEqual(text.count("key exchange on an internet-facing or partner-facing component"), 1)

    def test_engineering_notes_render_escaped_markdown(self):
        s, plan = self.build("nist", {"engineering": "Scope: **libssh** only.\n\n- read `kex.c`\n- <script>x</script>"})
        html = render_engineering(s, plan, build_charts(s, plan))
        self.assertIn("<strong>libssh</strong>", html)
        self.assertIn("<li>read <code>kex.c</code></li>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>x", html)

    @staticmethod
    def lede(html):
        start = html.index('<div class="lede">')
        return html[start:html.index("</div>", start)]

    def test_executive_lede_renders_a_list_of_decisions(self):
        """The report guide asks for a lead paragraph, then one list of decisions: the lede must show the list."""
        s, plan = self.build("nist", {"executive": "Readiness is **12/100**.\n\n- Fund the PKI work.\n- Accept `x`."})
        lede = self.lede(render_executive(s, plan, build_charts(s, plan)))
        self.assertIn("<p>Readiness is <strong>12/100</strong>.</p>", lede)
        self.assertIn("<ul><li>Fund the PKI work.</li><li>Accept <code>x</code>.</li></ul>", lede)
        self.assertNotIn("<p><ul>", lede)
        self.assertNotIn("<p><p>", lede)

    def test_executive_lede_without_a_narrative_keeps_the_engine_text(self):
        s, plan = self.build("nist", {})
        lede = self.lede(render_executive(s, plan, build_charts(s, plan)))
        self.assertTrue(lede.startswith('<div class="lede"><p>We made an inventory'), lede[:120])
        self.assertIn("<b>", lede)                     # the engine's own HTML is not escaped again
        self.assertNotIn("&lt;b&gt;", lede)
        self.assertNotIn("(s)", lede)


@unittest.skipUnless(HAS_OPENSSL, "openssl not available")
class SelfSignedRoots(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pqc-roots-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def rules(self, name):
        with open(os.path.join(self.dir, name), encoding="utf-8") as fh:
            return {f.rule_id for f in scan_material(fh.read(), f"certs/{name}")}

    def test_sha1_self_signature_is_harmless_but_a_sha1_issued_leaf_is_not(self):
        d = self.dir
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha1", "-keyout", "ca.key", "-out", "ca.crt",
                "-days", "30", "-subj", "/CN=root.test", cwd=d)
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
                "-subj", "/CN=leaf.test", cwd=d)
        openssl("x509", "-req", "-sha1", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "leaf.crt", "-days", "30", cwd=d)
        self.assertEqual(self.rules("ca.crt"), {"CERT-CA-KEY"})
        self.assertIn("CERT-WEAK-SIGNATURE", self.rules("leaf.crt"))


if __name__ == "__main__":
    unittest.main()

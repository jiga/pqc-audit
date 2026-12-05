"""Scanner accuracy fixes must preserve production findings through scoring."""
import tempfile
import unittest
from pathlib import Path

from helpers import AS_OF

from pqcaudit.risk import score_all
from pqcaudit.scanners import scan_repo


class AccuracyPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqc-accuracy-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def scan_and_score(self):
        inventory = scan_repo(str(self.root))
        self.assertEqual(inventory["errors"], [])
        scored = score_all(str(self.root), [inventory], profile="nist", as_of=AS_OF)
        return inventory, scored

    def test_test_directories_do_not_reduce_production_readiness(self):
        self.write("app/kem.go", "package app\nfunc key() { mlkem.GenerateKey1024() }\n")
        before, before_score = self.scan_and_score()
        self.assertEqual(before_score["summary"]["readiness"], 100.0)

        self.write("Wallet.Tests/KeyFactory.cs", "var key = RSA.Create();\n")
        self.write("src.ts/_tests/wallet.ts", "HDNodeWallet.fromSeed(seed);\n")
        self.write("lib.esm/_tests/wallet.js", "HDNodeWallet.fromSeed(seed);\n")
        self.write("lib.commonjs/_tests/wallet.js", "HDNodeWallet.fromSeed(seed);\n")
        after, after_score = self.scan_and_score()

        self.assertEqual([f for f in after["findings"] if not f["in_test"]], before["findings"])
        self.assertEqual({f["path"] for f in after["findings"] if f["in_test"]},
                         {"Wallet.Tests/KeyFactory.cs", "src.ts/_tests/wallet.ts"})
        self.assertEqual(after_score["summary"]["readiness"], 100.0)
        self.assertEqual(after_score["summary"]["findings_test"], 2)
        self.assertEqual(len(after_score["issues"]), 2)
        self.assertTrue(all(i["triage"] == "test_only" and i["tier"] == "P3"
                            for i in after_score["issues"]))

    def test_production_ids_scores_and_calls_survive_all_three_fixes(self):
        c_source = ("int derive(void) {\n"
                    "    return secp256k1_ec_seckey_tweak_add(ctx, key, tweak);\n"
                    "}\n")
        js_source = "const key = crypto.createECDH('prime256v1');\n"
        self.write("services/signer.c", c_source)
        self.write("packages/wallet/src.ts/key.ts", js_source)
        self.write("Wallet/Signer.cs", "var key = RSA.Create();\n")
        before, before_score = self.scan_and_score()
        self.assertEqual(len(before["findings"]), 3)

        self.write("services/signer.c", c_source +
                   "int secp256k1_ec_seckey_tweak_add(const ctx_t *ctx, unsigned char *key,\n"
                   "                                   const unsigned char *tweak) { return 1; }\n")
        self.write("packages/wallet/lib.esm/key.js", js_source)
        self.write("packages/wallet/lib.commonjs/key.js", js_source)
        self.write("Wallet.Tests/KeyFactory.cs", "var key = RSA.Create();\n")
        self.write("_tests/wallet.ts", "HDNodeWallet.fromSeed(seed);\n")
        after, after_score = self.scan_and_score()

        self.assertEqual([f for f in after["findings"] if not f["in_test"]], before["findings"])
        before_issues = {i["id"]: i for i in before_score["issues"]}
        after_issues = {i["id"]: i for i in after_score["issues"] if not i["in_test"]}
        self.assertEqual(after_issues, before_issues)
        self.assertEqual(after_score["summary"]["readiness"], before_score["summary"]["readiness"])

    def test_artifact_only_crypto_still_reaches_the_issue_register(self):
        self.write("src.ts/wallet.ts", "const key = crypto.createECDH('prime256v1');\n")
        self.write("lib.esm/wallet.js", "const key = crypto.createECDH('prime256v1');\n"
                   "const signature = crypto.createSign('RSA-SHA256');\n")
        self.write("lib.commonjs/standalone.js", "const key = crypto.createECDH('secp384r1');\n")
        inventory, scored = self.scan_and_score()

        expected = {("src.ts/wallet.ts", "JS-ECDH"), ("lib.esm/wallet.js", "JS-SIGN"),
                    ("lib.commonjs/standalone.js", "JS-ECDH")}
        self.assertEqual({(f["path"], f["rule_id"]) for f in inventory["findings"]}, expected)
        self.assertEqual({(f["path"], f["rule_id"]) for i in scored["issues"] for f in i["findings"]},
                         expected)
        self.assertTrue(all(i["triage"] == "open" and not i["in_test"] for i in scored["issues"]))


if __name__ == "__main__":
    unittest.main()

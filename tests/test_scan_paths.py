"""Test project classification and duplicate JavaScript output, with controls for production findings."""
import os
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

import helpers  # noqa: F401 - engine import path

from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.artifacts import dedupe_compiled_code
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.common import WalkOptions, is_test_path, read_text, walk


HD = "const wallet = HDNodeWallet.fromSeed(seed);\n"


class TestProjectPaths(unittest.TestCase):
    def test_dotnet_test_project_directories(self):
        for path in ("BTCPayServer.Tests/Wallet.cs", "Company.Product.Tests/Helpers/Wallet.cs",
                     "src/Company.Product.Tests/Wallet.cs", "packages/service.tests/keys.json"):
            with self.subTest(path=path):
                self.assertTrue(is_test_path(path))

    def test_underscore_tests_are_whole_directories(self):
        for path in ("_tests/wallet.ts", "src.ts/_tests/wallet.ts", "lib.commonjs/_tests/wallet.js",
                     "packages/crypto/_tests/fixture.json"):
            with self.subTest(path=path):
                self.assertTrue(is_test_path(path))

    def test_lookalike_production_paths_are_unchanged(self):
        for path in ("Company.TestsSupport/Wallet.cs", "Company.Tests_backup/Wallet.cs",
                     "Company.Testing/Wallet.cs", "src/tests_extra/Wallet.cs", "src/_tests_helpers/wallet.ts",
                     "src/my_tests/wallet.ts", "src/latest/Wallet.cs", "rust/attest/key.rs",
                     "src/contest/wallet.ts", "Company.Tests.cs/Wallet.cs"):
            with self.subTest(path=path):
                self.assertFalse(is_test_path(path))

    def test_finding_classification_keeps_test_findings_visible(self):
        for path in ("BTCPayServer.Tests/Wallet.cs", "src/Company.Product.Tests/Wallet.cs"):
            findings = scan_code("var key = new ExtKey();\n", path, ["csharp"])
            self.assertTrue(findings)
            self.assertTrue(all(f.in_test for f in findings))
        findings = scan_code(HD, "src.ts/_tests/wallet.ts", ["javascript"])
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].in_test)
        production = scan_code(HD, "src.ts/wallet.ts", ["javascript"])
        self.assertEqual(len(production), 1)
        self.assertFalse(production[0].in_test)


class CompiledJavaScript(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqc-build-mirrors-")
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def write(self, path, text=HD):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
        return full

    @staticmethod
    def code(inv):
        return [f for f in inv["findings"] if f["category"] == "code"]

    def test_both_build_formats_keep_only_the_source_occurrence(self):
        source = "src.ts/wallet/hd.ts"
        paths = (source, "lib.esm/wallet/hd.js", "lib.commonjs/wallet/hd.js")
        for path in paths:
            self.write(path)
        inv = scan_repo(self.root)
        self.assertEqual([f["path"] for f in self.code(inv)], [source])
        self.assertEqual(inv["stats"]["compiled_js_duplicates"], 2)
        self.assertEqual(inv["stats"]["files_scanned"], 3)
        self.assertEqual({rel for _, rel in walk(self.root, WalkOptions())}, set(paths))

    def test_monorepo_mirrors_stay_inside_their_package(self):
        for path in ("packages/a/src/wallet.ts", "packages/a/lib.esm/wallet.js",
                     "packages/b/lib.esm/wallet.js"):
            self.write(path)
        self.assertEqual({f["path"] for f in self.code(scan_repo(self.root))},
                         {"packages/a/src/wallet.ts", "packages/b/lib.esm/wallet.js"})

    def test_artifact_only_repository_keeps_both_formats(self):
        paths = {"lib.esm/wallet.js", "lib.commonjs/wallet.js"}
        for path in paths:
            self.write(path)
        inv = scan_repo(self.root)
        self.assertEqual({f["path"] for f in self.code(inv)}, paths)
        self.assertEqual(inv["stats"].get("compiled_js_duplicates", 0), 0)

    def test_source_directory_without_matching_module_is_not_enough(self):
        self.write("src.ts/other.ts")
        self.write("lib.esm/wallet.js")
        self.assertEqual(len(self.code(scan_repo(self.root))), 2)

    def test_output_only_calls_are_preserved(self):
        self.write("src.ts/wallet.ts")
        self.write("lib.esm/wallet.js", HD + "HDNodeWallet.fromPhrase(phrase);\n")
        inv = scan_repo(self.root)
        self.assertEqual([(f["path"], f["evidence"]) for f in self.code(inv)],
                         [("lib.esm/wallet.js", "HDNodeWallet.fromPhrase("),
                          ("src.ts/wallet.ts", "HDNodeWallet.fromSeed(")])
        self.assertEqual(inv["stats"]["compiled_js_duplicates"], 1)

    def test_extra_matching_calls_are_preserved_per_build_file(self):
        self.write("src.ts/wallet.ts")
        for path in ("lib.esm/wallet.js", "lib.commonjs/wallet.js"):
            self.write(path, HD * 2)
        output_ids = {(f["path"], f["line"]): f["id"]
                      for f in self.code(scan_repo(self.root, excludes=["src.ts/*"]))}
        inv = scan_repo(self.root)
        self.assertEqual(len(self.code(inv)), 3)
        self.assertEqual({(f["path"], f["line"]) for f in self.code(inv)},
                         {("src.ts/wallet.ts", 1), ("lib.esm/wallet.js", 2), ("lib.commonjs/wallet.js", 2)})
        self.assertEqual(inv["stats"]["compiled_js_duplicates"], 2)
        for f in self.code(inv):
            if f["path"].startswith("lib."):
                self.assertEqual(f["id"], output_ids[(f["path"], f["line"])])

    def test_source_occurrences_are_not_collapsed(self):
        self.write("src.ts/wallet.ts", HD * 2)
        self.write("lib.esm/wallet.js")
        inv = scan_repo(self.root)
        self.assertEqual([(f["path"], f["line"]) for f in self.code(inv)],
                         [("src.ts/wallet.ts", 1), ("src.ts/wallet.ts", 2)])
        self.assertEqual(len({f["id"] for f in self.code(inv)}), 2)

    def test_evidence_whitespace_is_normalized(self):
        self.write("src.ts/wallet.ts", "HDNodeWallet.fromSeed  (seed);\n")
        self.write("lib.esm/wallet.js", "HDNodeWallet.fromSeed (seed);\n")
        self.assertEqual(len(self.code(scan_repo(self.root))), 1)

    def test_key_size_and_curve_changes_are_preserved(self):
        self.write("src/wallet.ts", 'crypto.generateKeyPairSync("rsa", {modulusLength: 2048});\n'
                   'crypto.createECDH("prime256v1");\n')
        self.write("lib.esm/wallet.js", 'crypto.generateKeyPairSync("rsa", {modulusLength: 4096});\n'
                   'crypto.createECDH("secp384r1");\n')
        inv = scan_repo(self.root)
        self.assertEqual(len(self.code(inv)), 4)
        self.assertEqual(inv["stats"].get("compiled_js_duplicates", 0), 0)

    def test_all_key_material_locations_are_preserved(self):
        content = HD + 'const key = {"kty": "RSA", "alg": "RS256", "n": "0vx7", "e": "AQAB"};\n'
        for path in ("src.ts/wallet.ts", "lib.esm/wallet.js", "lib.commonjs/wallet.js"):
            self.write(path, content)
        inv = scan_repo(self.root)
        self.assertEqual(len([f for f in inv["findings"] if f["rule_id"] == "JWK-KEY"]), 3)
        self.assertEqual({f["path"] for f in self.code(inv)}, {"src.ts/wallet.ts"})

    def test_explicitly_excluded_source_keeps_artifact(self):
        self.write("src.ts/wallet.ts")
        self.write("lib.esm/wallet.js")
        inv = scan_repo(self.root, excludes=["src.ts/*"])
        self.assertEqual([f["path"] for f in self.code(inv)], ["lib.esm/wallet.js"])

    def test_oversize_source_keeps_artifact(self):
        self.write("src.ts/wallet.ts", HD + "//" + "x" * 2048)
        self.write("lib.esm/wallet.js")
        inv = scan_repo(self.root, max_file_mb=1 / 1024)
        self.assertEqual([f["path"] for f in self.code(inv)], ["lib.esm/wallet.js"])

    def test_unreadable_source_keeps_artifact(self):
        source = self.write("src.ts/wallet.ts")
        self.write("lib.esm/wallet.js")
        with patch("pqcaudit.scanners.read_text", side_effect=lambda p: None if p == source else read_text(p)):
            inv = scan_repo(self.root)
        self.assertEqual([f["path"] for f in self.code(inv)], ["lib.esm/wallet.js"])

    def test_failed_source_scan_keeps_artifact(self):
        source = self.write("src.ts/wallet.ts")
        self.write("lib.esm/wallet.js")

        def reader(path):
            if path == source:
                raise ValueError("synthetic failed source scan")
            return read_text(path)

        with patch("pqcaudit.scanners.read_text", side_effect=reader):
            inv = scan_repo(self.root)
        self.assertEqual([f["path"] for f in self.code(inv)], ["lib.esm/wallet.js"])
        self.assertEqual(inv["stats"]["scan_errors"], 1)

    def test_binary_source_keeps_artifact(self):
        self.write("src.ts/wallet.ts", "\0" + HD)
        self.write("lib.esm/wallet.js")
        self.assertEqual([f["path"] for f in self.code(scan_repo(self.root))], ["lib.esm/wallet.js"])

    def test_symlink_source_keeps_artifact(self):
        artifact = self.write("lib.esm/wallet.js")
        os.makedirs(os.path.join(self.root, "src.ts"))
        os.symlink(artifact, os.path.join(self.root, "src.ts/wallet.ts"))
        self.assertEqual([f["path"] for f in self.code(scan_repo(self.root))], ["lib.esm/wallet.js"])

    def test_symlink_source_directory_keeps_artifact(self):
        self.write("lib.esm/wallet.js")
        os.symlink(os.path.join(self.root, "lib.esm"), os.path.join(self.root, "src"))
        self.assertEqual([f["path"] for f in self.code(scan_repo(self.root))], ["lib.esm/wallet.js"])

    def test_ambiguous_source_directories_keep_artifact(self):
        for path in ("src/wallet.ts", "src.ts/wallet.ts", "lib.esm/wallet.js"):
            self.write(path)
        self.assertEqual(len(self.code(scan_repo(self.root))), 3)

    def test_ambiguous_source_extensions_keep_artifact(self):
        for path in ("src/wallet.ts", "src/wallet.tsx", "lib.esm/wallet.js"):
            self.write(path)
        self.assertEqual(len(self.code(scan_repo(self.root))), 3)

    def test_known_js_extensions_map_to_runtime_sources(self):
        for index, (src_ext, out_ext) in enumerate((("ts", "js"), ("tsx", "js"), ("tsx", "jsx"),
                                                  ("mts", "mjs"), ("cts", "cjs"), ("js", "js"))):
            package = f"packages/p{index}"
            self.write(f"{package}/src/wallet.{src_ext}")
            self.write(f"{package}/lib.esm/wallet.{out_ext}")
        inv = scan_repo(self.root)
        self.assertEqual(len(self.code(inv)), 6)
        self.assertTrue(all("/src/" in f["path"] for f in self.code(inv)))
        self.assertEqual(inv["stats"]["compiled_js_duplicates"], 6)

    def test_typescript_declarations_are_not_runtime_source(self):
        for path in ("src/wallet.d.ts", "lib.esm/wallet.js", "lib.esm/wallet.d.js"):
            self.write(path)
        self.assertEqual(len(self.code(scan_repo(self.root))), 3)

    def test_other_library_directories_and_extensions_keep_findings(self):
        paths = {"src/wallet.ts", "lib/wallet.js", "lib.esmish/wallet.js", "lib.esm/wallet.ts"}
        for path in paths:
            self.write(path)
        self.assertEqual({f["path"] for f in self.code(scan_repo(self.root))}, paths)

    def test_scan_root_is_the_artifact_directory(self):
        self.write("src.ts/wallet.ts")
        self.write("lib.esm/wallet.js")
        inv = scan_repo(os.path.join(self.root, "lib.esm"))
        self.assertEqual([f["path"] for f in self.code(inv)], ["wallet.js"])

    def test_include_vendored_retains_existing_scope_controls(self):
        self.write("node_modules/pkg/src.ts/wallet.ts")
        self.write("node_modules/pkg/lib.esm/wallet.js")
        self.assertEqual(self.code(scan_repo(self.root)), [])
        inv = scan_repo(self.root, include_vendored=True)
        self.assertEqual([f["path"] for f in self.code(inv)], ["node_modules/pkg/src.ts/wallet.ts"])
        self.assertEqual(inv["stats"]["compiled_js_duplicates"], 1)
        inv = scan_repo(self.root, include_vendored=True, excludes=["node_modules/pkg/src.ts/*"])
        self.assertEqual([f["path"] for f in self.code(inv)], ["node_modules/pkg/lib.esm/wallet.js"])

    def test_test_provenance_must_agree(self):
        source = scan_code(HD, "src/wallet.ts", ["javascript"])[0]
        output = replace(source, path="lib.esm/wallet.js", in_test=not source.in_test)
        findings, count = dedupe_compiled_code([source, output], {source.path, output.path})
        self.assertEqual(findings, [source, output])
        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main()

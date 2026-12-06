"""Reproduce the synthetic IoT reports and verify the migration comparison and the measured scanner coverage.

The fixture code is scanner input. These tests do not execute cryptographic operations or build firmware.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import re
import tempfile
import unittest
from datetime import date
from pathlib import Path

from helpers import ROOT
from test_examples_synthetic import problems, _strings

from pqcaudit.context import asset_findings
from pqcaudit.risk import score_finding
from pqcaudit.model import Finding
from pqcaudit.scanners import scan_repo


EXAMPLE = Path(ROOT) / "examples" / "acme-iot"
INPUTS = EXAMPLE / "inputs"
BUILD = Path(ROOT) / "examples" / "synthetic" / "build_iot.py"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def input_bytes():
    return {str(path.relative_to(INPUTS)): path.read_bytes()
            for path in INPUTS.rglob("*") if path.is_file()}


class IoTFleetExample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("synthetic_iot_build", BUILD)
        assert spec is not None and spec.loader is not None
        cls.build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.build)
        cls.tmp = tempfile.TemporaryDirectory(prefix="pqc-iot-example-test-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.dest = Path(cls.tmp.name) / "acme-iot"
        cls.original_inputs = input_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            cls.comparison = cls.build.render(cls.dest, pdf=False)
        cls.deployment = read_json(cls.dest / "scored.json")
        cls.software = read_json(cls.dest / "scenarios" / "software" / "scored.json")
        cls.inventory = read_json(cls.dest / "inventory.json")

    def test_every_generated_artifact_reproduces_without_input_changes(self):
        fresh = self.build.generated_files(self.dest)
        committed = self.build.generated_files(EXAMPLE)
        self.assertEqual(fresh, committed)
        for relative in sorted(fresh):
            with self.subTest(artifact=relative):
                self.assertEqual((self.dest / relative).read_bytes(), (EXAMPLE / relative).read_bytes(),
                                 "Run python3 examples/synthetic/build_iot.py and review the changes.")
        self.assertEqual(input_bytes(), self.original_inputs)
        for report in ("inventory.json", "scored.json", "plan.json", "executive.html", "engineering.html",
                       "PQC_REMEDIATION_PLAN.md", "EXECUTIVE_SUMMARY.md", "checklist.md", "issues.csv",
                       "findings.csv", "findings.sarif", "cbom.cdx.json"):
            self.assertIn(report, fresh)
            self.assertIn("scenarios/software/" + report, fresh)
        self.assertFalse(self.inventory["errors"])

    def test_context_comparison_keeps_evidence_and_asset_assumptions_fixed(self):
        deployment = copy.deepcopy(read_json(INPUTS / "context.json"))
        software = copy.deepcopy(read_json(INPUTS / "context-software.json"))
        for context in (deployment, software):
            context["defaults"].pop("upgradeability")
            for component in context["components"]:
                component.pop("upgradeability")
        self.assertEqual(deployment, software)
        self.assertEqual((self.dest / "inventory.json").read_bytes(),
                         (self.dest / "scenarios" / "software" / "inventory.json").read_bytes())
        self.assertEqual(self.software["assets"], self.deployment["assets"])
        self.assertEqual(len(self.deployment["assets"]), 6)
        before = {finding["id"]: copy.deepcopy(finding) for finding in self.software["findings"]}
        after = {finding["id"]: copy.deepcopy(finding) for finding in self.deployment["findings"]}
        for collection in (before, after):
            for finding in collection.values():
                finding["extra"].pop("risk", None)
        self.assertEqual(before, after)
        before_issues = {issue["id"]: issue for issue in self.software["issues"]}
        after_issues = {issue["id"]: issue for issue in self.deployment["issues"]}
        self.assertEqual(before_issues.keys(), after_issues.keys())
        for iid, before_issue in before_issues.items():
            after_issue = after_issues[iid]
            with self.subTest(issue=iid):
                for key in ("fix_type", "deadline", "effort_weeks", "owner", "remediation", "triage"):
                    self.assertEqual(before_issue[key], after_issue[key], key)
                self.assertEqual({finding["id"] for finding in before_issue["findings"]},
                                 {finding["id"] for finding in after_issue["findings"]})
                if before_issue["category"] == "asset":
                    self.assertEqual(before_issue, after_issue)

    def test_two_year_firmware_vendor_and_four_year_hardware_move_tiers(self):
        before = {issue["component"]: issue for issue in self.software["issues"]
                  if issue["category"] == "code"}
        after = {issue["component"]: issue for issue in self.deployment["issues"]
                 if issue["category"] == "code"}
        rows = (
            ("sensor-telemetry", "firmware-updatable", 2, 77.8, 81.0, 0.974, 0.8),
            ("vendor-radio", "vendor-dependent", 2, 76.9, 80.1, 0.974, 0.8),
            ("legacy-controller", "hardware-fixed", 4, 71.1, 81.9, 0.649, 1.0),
        )
        compared = {item["component"]: item for item in self.comparison["issues"]
                    if item["category"] == "code"}
        for name, upgradeability, years, old_score, new_score, old_h, new_u in rows:
            with self.subTest(component=name):
                old, new = before[name], after[name]
                self.assertEqual((old["score"], old["tier"]), (old_score, "P1"))
                self.assertEqual((new["score"], new["tier"]), (new_score, "P0"))
                self.assertFalse(old["context"]["hndl"])
                self.assertTrue(new["context"]["hndl"])
                self.assertEqual(old["context"]["upgradeability"], "software")
                self.assertEqual(new["context"]["upgradeability"], upgradeability)
                self.assertEqual((old["factors"]["H"], old["factors"]["U"]), (old_h, 0.5))
                self.assertEqual((new["factors"]["H"], new["factors"]["U"]), (1.0, new_u))
                self.assertEqual((old["target_date"], new["target_date"]), ("2027-12-03", "2027-03-03"))
                self.assertEqual((old["deadline"], new["deadline"]), ("2030-12-31", "2030-12-31"))
                self.assertEqual((old["fix_type"], new["fix_type"]), ("code", "code"))
                self.assertEqual((old["effort_weeks"], new["effort_weeks"]), (1.0, 1.0))
                self.assertEqual(compared[name]["software"]["migration_years"], 1.0)
                self.assertEqual(compared[name]["deployment"]["migration_years"], years)
                self.assertTrue(any(f"migration {years} years ({upgradeability} component)" in text
                                    for text in new["rationale"]))
        # A two-year assumption alone does not cross the legacy controller's secrecy margin or P0 threshold.
        legacy = after["legacy-controller"]
        attrs = dict(legacy["context"], upgradeability="vendor-dependent", regulatory=["commercial"])
        intermediate = score_finding(Finding.from_dict(legacy["findings"][0]), attrs, "nist",
                                     date(2026, 12, 3), 2030)
        self.assertEqual((intermediate["score"], intermediate["tier"], intermediate["hndl"]),
                         (79.6, "P1", False))

    def test_summary_reports_actual_migration_changes(self):
        old, new = self.software["summary"], self.deployment["summary"]
        self.assertEqual((old["findings_total"], new["findings_total"]), (15, 15))
        self.assertEqual((old["issues_total"], new["issues_total"]), (14, 14))
        self.assertEqual(old["issues_by_tier"], {"P0": 2, "P1": 10, "P2": 2, "P3": 0})
        self.assertEqual(new["issues_by_tier"], {"P0": 5, "P1": 7, "P2": 2, "P3": 0})
        self.assertEqual((old["hndl_issues"], new["hndl_issues"]), (1, 4))
        self.assertEqual((old["effort_weeks_total"], new["effort_weeks_total"]), (37.0, 37.0))
        self.assertEqual((old["readiness"], new["readiness"]), (5.8, 5.8))
        self.assertEqual(self.comparison["tier_changes"], 3)
        self.assertEqual(self.comparison["as_of"], "2026-12-03")
        self.assertEqual(self.comparison["profile"], "nist")
        self.assertEqual(self.comparison["crqc_planning_year"], 2030)
        self.assertAlmostEqual(self.comparison["years_to_crqc"], 3.080082, places=6)

    def test_source_coverage_and_signature_roles_remain_explicit(self):
        found = self.inventory["findings"]
        self.assertEqual(len(found), 9)
        self.assertFalse(any(finding["in_test"] for finding in found))
        self.assertTrue(all(finding["curve"] is None and finding["key_size"] is None for finding in found))
        records = {(finding["path"], finding["rule_id"], finding["algorithm"], finding["function"]) for finding in found}
        self.assertEqual(records, {
            ("firmware/telemetry/key_exchange.c", "C-MBEDTLS", "ECDH", "key-establishment"),
            ("firmware/legacy/key_exchange.c", "C-MBEDTLS", "ECDH", "key-establishment"),
            ("modules/radio/reference_key_exchange.c", "C-MBEDTLS", "ECDH", "key-establishment"),
            ("firmware/ota/verify_update.c", "C-MBEDTLS", "ECDSA", "authentication"),
            ("firmware/ota/wolfcrypt_verify.c", "C-WOLFSSL", "ECDSA", "authentication"),
            ("firmware/identity/sign_challenge.c", "C-MBEDTLS", "ECDSA", "authentication"),
            ("firmware/identity/psa_verify.c", "C-PSA-SIGN", "ECDSA", "authentication"),
            ("firmware/boot/verify_image.c", "C-MBEDTLS-PK", "RSA", "authentication"),
            ("firmware/boot/mcuboot.conf", "CFG-MCUBOOT-SIGNATURE", "RSA", "firmware-signing"),
        })
        boot = next(finding for finding in found if finding["rule_id"] == "C-MBEDTLS-PK")
        self.assertEqual(boot["confidence"], "medium")
        self.assertIn("MBEDTLS_PK_RSA", boot["evidence"])
        for issue in self.deployment["issues"]:
            if issue["component"] in ("signed-ota", "device-identity"):
                self.assertEqual(issue["function"], "authentication")
                self.assertEqual(issue["primitive"], "signature")
                self.assertFalse(issue["context"]["hndl"])
        for name in ("asset:l0-rom-root", "asset:s1-ota-verifier", "asset:r2-radio-firmware"):
            issue = next(issue for issue in self.deployment["issues"] if issue["component"] == name)
            self.assertEqual(issue["function"], "firmware-signing")
            self.assertFalse(issue["context"]["hndl"])
        unknown_radio = next(issue for issue in self.deployment["issues"]
                             if issue["component"] == "asset:r2-radio-firmware")
        self.assertEqual((unknown_radio["status"], unknown_radio["algorithm"]), ("unknown", "unknown"))

    def test_aes_asset_row_is_symmetric_without_triage(self):
        raw = next(finding for finding in asset_findings(self.deployment["assets"])
                   if finding.path == "asset:s1-local-storage")
        self.assertEqual((raw.algorithm, raw.status, raw.primitive, raw.function),
                         ("AES-128", "below-cnsa-strength", "symmetric", "data-at-rest"))
        self.assertEqual(read_json(INPUTS / "annotations.json")["findings"], {})
        finding = next(finding for finding in self.deployment["findings"] if finding["id"] == raw.id)
        self.assertEqual(finding["extra"]["risk"]["triage"], "open")
        self.assertFalse(finding["extra"]["risk"]["active"], "the nist profile accepts AES-128")
        self.assertFalse(any(issue["component"] == "asset:s1-local-storage" for issue in self.deployment["issues"]))
        self.assertEqual(self.deployment["summary"]["findings_pq_safe"], 0)
        self.assertEqual(self.deployment["summary"]["findings_triaged_out"], 0)

    def test_inputs_are_synthetic_and_reports_identify_the_fixture(self):
        for relative, raw in self.original_inputs.items():
            text = raw.decode("utf-8")
            values = _strings(json.loads(text)) if relative.endswith(".json") else [text]
            with self.subTest(path=relative):
                self.assertEqual(sorted({problem for value in values for problem in problems(value)}), [])
                self.assertIsNone(re.search(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----", text))
        context = read_json(INPUTS / "context.json")
        self.assertIn("(fictional example)", context["organization"]["name"])
        for scenario in (self.dest, self.dest / "scenarios" / "software"):
            for name in ("executive.html", "engineering.html"):
                self.assertIn("Fictional example.", (scenario / name).read_text(encoding="utf-8"))


class IoTScannerCoverageCases(unittest.TestCase):
    def test_isolated_sources_reproduce_the_documented_results(self):
        data = read_json(INPUTS / "coverage-cases.json")
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(len({case["id"] for case in data["cases"]}), len(data["cases"]))
        fields = ("path", "rule_id", "algorithm", "curve", "primitive", "function", "remediation")
        for case in data["cases"]:
            with self.subTest(case=case["id"]), tempfile.TemporaryDirectory(prefix="pqc-iot-coverage-") as tmp:
                root = Path(tmp)
                for relative, source in case["files"].items():
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding="utf-8")
                inventory = scan_repo(str(root))
                self.assertEqual(inventory["errors"], [])
                actual = sorted(tuple(finding[key] for key in fields) for finding in inventory["findings"])
                expected = sorted(tuple(finding[key] for key in fields) for finding in case["expected"])
                self.assertEqual(actual, expected, case["expectation"])


if __name__ == "__main__":
    unittest.main()

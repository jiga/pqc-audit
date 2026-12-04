"""End-to-end `pqc.py all` on the fixture: every artefact exists and is well-formed, nothing secret leaks."""
import csv
import glob
import io
import json
import os
import re
import unittest
from urllib.parse import unquote

from helpers import AS_OF, TempRepo, cli, read_all_files, read_all_text

ARTEFACTS = ["inventory.json", "scored.json", "plan.json", "executive.html", "engineering.html",
             "PQC_REMEDIATION_PLAN.md", "checklist.md", "EXECUTIVE_SUMMARY.md", "issues.csv", "findings.csv",
             "findings.sarif", "cbom.cdx.json"]


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = TempRepo(material=True)
        cls.out = cls.repo.out()
        cls.rc, cls.log = cli("all", cls.repo.path, "--out", cls.out, "--as-of", AS_OF)
        with open(os.path.join(cls.out, "scored.json"), encoding="utf-8") as fh:
            cls.scored = json.load(fh)

    @classmethod
    def tearDownClass(cls):
        cls.repo.cleanup()

    def read(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            return fh.read()

    def test_all_artefacts_written(self):
        self.assertEqual(self.rc, 0, self.log)
        for name in ARTEFACTS:
            with self.subTest(name):
                self.assertGreater(os.path.getsize(os.path.join(self.out, name)), 200)
        self.assertGreaterEqual(len(glob.glob(os.path.join(self.out, "charts", "*.svg"))), 4)

    def test_outputs_carry_no_local_paths(self):
        # reports get shared: the auditor's directory layout must not be in them (the target is a portable label)
        text = read_all_text(self.out)
        for p in {self.repo.tmp, os.path.realpath(self.repo.tmp), os.path.expanduser("~")}:
            self.assertNotIn(p, text)
        self.assertEqual(self.scored["target"], "repo")

    def test_sarif(self):
        s = json.loads(self.read("findings.sarif"))
        self.assertEqual(s["version"], "2.1.0")
        self.assertIn("sarif", s["$schema"])
        run = s["runs"][0]
        rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for r in run["results"]:
            self.assertIn(r["ruleId"], rules)
            self.assertIn(r["level"], ("error", "warning", "note"))
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertFalse(os.path.isabs(uri), uri)
            self.assertTrue(os.path.exists(os.path.join(self.repo.path, unquote(uri))), uri)
        for rule in run["tool"]["driver"]["rules"]:
            sev = float(rule["properties"]["security-severity"])
            self.assertTrue(0 <= sev <= 10)

    def test_cbom(self):
        b = json.loads(self.read("cbom.cdx.json"))
        self.assertEqual((b["bomFormat"], b["specVersion"]), ("CycloneDX", "1.6"))
        self.assertTrue(b["serialNumber"].startswith("urn:uuid:"))
        crypto = [c for c in b["components"] if c["type"] == "cryptographic-asset"]
        self.assertTrue(crypto)
        types = {c["cryptoProperties"]["assetType"] for c in crypto}
        self.assertTrue({"algorithm", "protocol", "certificate", "related-crypto-material"} <= types, types)
        refs = [c["bom-ref"] for c in b["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        for c in crypto:                                       # CycloneDX 1.6 enums and formats
            cp = c["cryptoProperties"]
            if cp["assetType"] == "protocol":
                self.assertIn(cp["protocolProperties"]["type"],
                              ("tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"))
            for k, v in cp.get("certificateProperties", {}).items():
                self.assertNotEqual(v, "", k)
                if k.startswith("notValid"):
                    self.assertRegex(v, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_csv(self):
        rows = list(csv.DictReader(io.StringIO(self.read("issues.csv"))))
        self.assertEqual(len(rows), self.scored["summary"]["issues_total"])
        self.assertTrue({"ID", "Priority", "Tier", "Owner role", "Due date", "Deadline"} <= set(rows[0]), rows[0].keys())
        frows = list(csv.DictReader(io.StringIO(self.read("findings.csv"))))
        self.assertGreaterEqual(len(frows), len(rows))

    def test_html_self_contained(self):
        for name in ("executive.html", "engineering.html"):
            with self.subTest(name):
                html = self.read(name)
                self.assertIn("<svg", html)
                self.assertIsNone(re.search(r"<(?:script|link|img)[^>]+(?:src|href)=[\"']https?://", html, re.I))
                self.assertIn("@media print", html)

    def test_plan_has_checklists_for_every_p0(self):
        plan = self.read("PQC_REMEDIATION_PLAN.md")
        self.assertIn("- [ ]", plan)
        for i in self.scored["issues"]:
            if i["tier"] == "P0":
                self.assertIn(i["id"], plan)

    def test_no_key_material_in_outputs(self):
        self.assertTrue(self.repo.secrets, "fixture key was not generated")
        text = read_all_text(self.out)
        # the PEM header line may appear as a location snippet; key bodies and END markers must not
        self.assertNotIn("END PRIVATE KEY", text)
        self.assertNotRegex(text, r"PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+/=]{40,}")
        for line in self.repo.secrets:
            self.assertNotIn(line, text)

    def test_ci_gate(self):
        rc, _ = cli("all", self.repo.path, "--out", self.out, "--as-of", AS_OF, "--fail-on", "P0")
        self.assertEqual(rc, 2)


class Reproducible(unittest.TestCase):
    def test_same_as_of_gives_identical_reports(self):
        repo = TempRepo()
        try:
            outs = [os.path.join(repo.tmp, f"out{n}") for n in (1, 2)]
            for out in outs:
                rc, log = cli("all", repo.path, "--out", out, "--as-of", "2026-01-15")
                self.assertEqual(rc, 0, log)
            first, second = (read_all_files(o) for o in outs)
            self.assertEqual(sorted(first), sorted(second))
            for name in first:
                self.assertEqual(first[name], second[name], f"{name} differs between identical runs")
            self.assertIn("2026-01-15", first["executive.html"])
        finally:
            repo.cleanup()


class ExportEdges(unittest.TestCase):
    """SARIF and CBOM details that consumers (GitHub code scanning, CycloneDX tools) are strict about."""

    def finding(self, **kw):
        f = {"id": "F-1", "rule_id": "CFG-TLS-PROTOCOLS", "title": "t", "algorithm": "SSLv3", "primitive": "protocol",
             "function": "transport", "category": "config", "status": "classically-broken", "path": "a b/c#d%.conf",
             "line": 3, "nist_pq_safe": False, "cnsa2_compliant": False, "nsa_action": 2, "confidence": "high",
             "remediation": "legacy-tls", "component": "(root)", "in_test": False,
             "extra": {"risk": {"active": True, "tier": "P0", "score": 90, "triage": "accepted_risk",
                                "note": "vendor appliance, isolated", "rationale": ["x"]}}}
        f.update(kw)
        return f

    def scored(self, *findings):
        return {"findings": list(findings), "issues": [], "target": "repo", "profile": "nist", "generated": AS_OF,
                "summary": {"readiness": 50.0}}

    def test_sarif_uri_is_encoded_and_accepted_risk_suppressed(self):
        from pqcaudit.reports.exports import sarif
        res = sarif(self.scored(self.finding()))["runs"][0]["results"][0]
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a%20b/c%23d%25.conf")
        self.assertEqual(res["suppressions"][0]["status"], "accepted")
        self.assertIn("isolated", res["suppressions"][0]["justification"])

    def test_cbom_protocols_and_serial(self):
        from pqcaudit.reports.exports import cbom
        tls = self.finding(id="F-2", algorithm="TLS1.0")
        b = cbom(self.scored(self.finding(), tls))
        protos = {c["name"]: c["cryptoProperties"]["protocolProperties"] for c in b["components"]
                  if c["cryptoProperties"]["assetType"] == "protocol"}
        self.assertEqual(protos, {"SSL 3.0": {"type": "other", "version": "3.0"},
                                  "TLS 1.0": {"type": "tls", "version": "1.0"}})
        self.assertEqual(b["serialNumber"], cbom(self.scored(self.finding(), tls))["serialNumber"])
        self.assertNotEqual(b["serialNumber"], cbom(self.scored(tls))["serialNumber"])

class CleanRepo(unittest.TestCase):
    def test_pq_good_passes_gate(self):
        from helpers import PQ_GOOD
        repo = TempRepo(PQ_GOOD)
        try:
            rc, log = cli("all", repo.path, "--out", repo.out(), "--as-of", AS_OF, "--fail-on", "P0")
            self.assertEqual(rc, 0, log)
            with open(os.path.join(repo.out(), "scored.json"), encoding="utf-8") as fh:
                s = json.load(fh)
            self.assertEqual(s["summary"]["issues_total"], 0)
            self.assertGreater(s["summary"]["findings_pq_safe"], 0)
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()

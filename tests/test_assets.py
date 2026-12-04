"""Asset inventory (.pqc/assets.csv): appliances, HSMs and SaaS become findings with their own context."""
import os
import shutil
import tempfile
import unittest

from helpers import AS_OF, cli

from pqcaudit.context import DEFAULT_CONTEXT, asset_findings, load_assets, resolve
from pqcaudit.model import PQ_SAFE, QUANTUM_VULNERABLE, UNKNOWN, read_json

CSV = """﻿Name,Type,Vendor,Product,Version,Exposure,Criticality,Data_Secrecy_Years,Upgradeability,Asset_Lifetime_Years,Owner,Crypto,PQ_Roadmap,End_Of_Life,Hosts,Regulatory,Notes
vpn-1,vpn,Acme,Gate 9,9.8,internet,mission-critical,10,hardware-fixed,15,netops,RSA-2048; ECDH P-256,no,2030,vpn.example.com,nss;fedramp,
hsm-1,hsm,Acme,Vault HSM,7,internal,high,20,firmware-updatable,10,pki,ML-DSA-87,yes,,,,
crm,saas,Acme,CRM,,partner,moderate,3,vendor-dependent,5,it,,unknown,,,,
"""


class Assets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-assets-")
        os.makedirs(os.path.join(self.tmp, ".pqc"))
        with open(os.path.join(self.tmp, ".pqc", "assets.csv"), "w", encoding="utf-8") as fh:
            fh.write(CSV)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def findings(self):
        return asset_findings(load_assets(self.tmp, dict(DEFAULT_CONTEXT)))

    def test_rows_load_with_normalised_headers(self):
        rows = load_assets(self.tmp, dict(DEFAULT_CONTEXT))
        self.assertEqual([r["name"] for r in rows], ["vpn-1", "hsm-1", "crm"], "BOM and header case handled")
        self.assertEqual(load_assets(self.tmp, {"assets_csv": "missing.csv"}), [])

    def test_one_finding_per_crypto_token(self):
        fs = self.findings()
        vpn = [f for f in fs if f.component == "asset:vpn-1"]
        self.assertEqual(sorted((f.algorithm, f.key_size or 0, f.curve or "") for f in vpn),
                         [("ECDH", 0, "P-256"), ("RSA", 2048, "")])
        for f in vpn:
            self.assertEqual((f.status, f.fix_type, f.remediation, f.nsa_action),
                             (QUANTUM_VULNERABLE, "hardware", "asset-isolate", 6), f.algorithm)
        self.assertEqual(len({f.id for f in fs}), len(fs), "stable, distinct ids")

    def test_pq_safe_and_undocumented_assets(self):
        by = {f.component: f for f in self.findings()}
        hsm = by["asset:hsm-1"]
        self.assertEqual((hsm.status, hsm.remediation, hsm.function), (PQ_SAFE, "none", "pki-ca"))
        crm = by["asset:crm"]
        self.assertEqual((crm.status, crm.fix_type), (UNKNOWN, "vendor"))
        self.assertIn("crypto unknown", crm.title)

    def test_asset_context_overrides_defaults(self):
        vpn = next(f for f in self.findings() if f.component == "asset:vpn-1")
        d = resolve(dict(DEFAULT_CONTEXT), vpn)
        self.assertEqual((d["exposure"], d["criticality"], d["data_secrecy_years"], d["matched"]),
                         ("internet", "mission-critical", 10.0, "asset"))
        self.assertEqual(d["regulatory"], ["nss", "fedramp"])

    def test_assets_flow_through_the_pipeline(self):
        rc, out = cli("all", self.tmp, "--profile", "nist", "--as-of", AS_OF, "--out", os.path.join(self.tmp, "out"))
        self.assertEqual(rc, 0, out)
        scored = read_json(os.path.join(self.tmp, "out", "scored.json"), {})
        comps = {i["component"]: i for i in scored["issues"]}
        self.assertIn("asset:vpn-1", comps)
        self.assertEqual(comps["asset:vpn-1"]["tier"], "P0", "internet-facing key exchange on a named curve")


if __name__ == "__main__":
    unittest.main()

"""Scoring, tiers, profiles, context and triage."""
import json
import os
import unittest

from helpers import AS_OF, HAS_OPENSSL, TempRepo, cli

from pqcaudit.model import envelope
from pqcaudit.risk import score_all
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.configs import scan_config


def score(repo, profile="cnsa2", inv=None):
    return score_all(repo, [inv or scan_repo(repo)], profile=profile, as_of=AS_OF)


def issue(scored, rule_id, path_prefix=""):
    for i in scored["issues"]:
        if i["rule_id"] == rule_id and any(f["path"].startswith(path_prefix) for f in i["findings"]):
            return i
    raise AssertionError(f"no issue for {rule_id}")


class Tiers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = TempRepo(material=True)
        cls.scored = score(cls.repo.path)

    @classmethod
    def tearDownClass(cls):
        cls.repo.cleanup()

    def test_deterministic(self):
        again = score(self.repo.path)
        key = lambda s: [(i["id"], i["tier"], i["score"], i["target_date"]) for i in s["issues"]]  # noqa: E731
        self.assertEqual(key(self.scored), key(again))

    def test_tier_thresholds_consistent(self):
        bounds = {"P0": (80, 101), "P1": (60, 80), "P2": (40, 60), "P3": (0, 40)}
        for i in self.scored["issues"]:
            lo, hi = bounds[i["tier"]]
            self.assertTrue(lo <= i["score"] < hi, (i["id"], i["tier"], i["score"]))

    def test_broken_protocols_and_ciphers_are_p0(self):
        for rid in ("GO-TLS-LEGACY", "C-WEAK-CIPHER", "CFG-NGINX-PROTOCOLS-LEGACY", "CFG-SSH-KEX"):
            with self.subTest(rid):
                i = next(i for i in self.scored["issues"] if i["rule_id"] == rid and i["status"] == "classically-broken")
                self.assertEqual(i["tier"], "P0")

    def test_unconfirmed_weak_hash_floored_at_p2(self):
        i = issue(self.scored, "PY-WEAK-HASH")
        self.assertEqual(i["status"], "classically-broken")
        self.assertEqual(i["tier"], "P2")

    @unittest.skipUnless(HAS_OPENSSL, "openssl CLI not available")
    def test_committed_private_key_at_least_p1(self):
        i = next(i for i in self.scored["issues"] if any(f["path"] == "certs/server.key" for f in i["findings"]))
        self.assertIn(i["tier"], ("P0", "P1"))
        self.assertTrue(any("private key is committed" in r for r in i["rationale"]))

    def test_every_issue_has_plan_fields(self):
        for i in self.scored["issues"]:
            self.assertTrue(i["deadline"] and i["target_date"] and i["remediation"] and 1 <= i["nsa_action"] <= 6, i)
            self.assertLessEqual(i["target_date"], i["deadline"])

    def test_summary(self):
        s = self.scored["summary"]
        self.assertEqual(sum(s["issues_by_tier"].values()), s["issues_total"])
        self.assertTrue(0 <= s["readiness"] <= 100)
        self.assertGreater(s["hndl_issues"], 0)


class Profiles(unittest.TestCase):
    def test_hybrid_mlkem768_is_gap_only_under_cnsa2(self):
        repo = TempRepo()
        try:
            fs = scan_config("server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n", "nginx.conf")
            for f in fs:
                f.finalize()
            inv = envelope("inventory", repo.path, {"findings": [f.to_dict() for f in fs], "stats": {}})
            self.assertEqual([i["status"] for i in score(repo.path, "cnsa2", inv)["issues"]], ["pq-safe-not-cnsa"])
            self.assertEqual(score(repo.path, "nist", inv)["issues"], [])
            self.assertEqual(score(repo.path, "eo14412", inv)["issues"], [])
        finally:
            repo.cleanup()

    def test_nist_profile_follows_ir_8547_final(self):
        """IR 8547 final (2026-10-27) deprecates every classical public-key size after 2030: no 128-bit carve-out."""
        from pqcaudit.model import Finding
        from pqcaudit.risk import deadline_for
        from datetime import date
        as_of = date.fromisoformat(AS_OF)
        for alg, size, curve in (("RSA", 2048, None), ("RSA", 3072, None), ("ECDSA", None, "P-384"),
                                 ("ECDH", None, "P-521"), ("EdDSA", None, "Ed25519")):
            f = Finding(rule_id="T", category="code", title="t", algorithm=alg, primitive="signature",
                        function="authentication", status="quantum-vulnerable", key_size=size, curve=curve)
            self.assertEqual(deadline_for(f, "nist", as_of)[0], "2030-12-31", (alg, size, curve))
        h = Finding(rule_id="T", category="code", title="t", algorithm="SHA-256", primitive="hash",
                    function="integrity", status="below-cnsa-strength")
        self.assertEqual(deadline_for(h, "nist", as_of)[0], "2035-12-31")


class ContextAndTriage(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()

    def tearDown(self):
        self.repo.cleanup()

    def write_context(self, comp):
        os.makedirs(os.path.join(self.repo.path, ".pqc"), exist_ok=True)
        with open(os.path.join(self.repo.path, ".pqc", "context.json"), "w", encoding="utf-8") as fh:
            json.dump({"profile": "cnsa2", "components": [comp]}, fh)

    def test_context_raises_score_and_sets_owner(self):
        base = issue(score(self.repo.path), "CFG-NGINX-GROUPS")
        self.write_context({"name": "edge", "paths": ["deploy"], "exposure": "internet",
                            "criticality": "mission-critical", "data_secrecy_years": 25, "owner": "Edge SRE"})
        hot = issue(score(self.repo.path), "CFG-NGINX-GROUPS")
        self.assertGreater(hot["score"], base["score"])
        self.assertEqual(hot["component"], "edge")
        self.assertEqual(hot["context"]["owner"], "Edge SRE")
        self.assertTrue(any("Exposure: internet" in r for r in hot["rationale"]))

    def test_annotations_persist_and_apply(self):
        out = self.repo.out()
        self.assertEqual(cli("scan", self.repo.path, "--out", out)[0], 0)
        self.assertEqual(cli("score", self.repo.path, "--out", out, "--as-of", AS_OF)[0], 0)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            scored = json.load(fh)
        md5 = issue(scored, "PY-WEAK-HASH")
        ecdh = issue(scored, "JS-ECDH")
        fid = issue(scored, "GO-ELLIPTIC")["findings"][0]["id"]
        for argv in (("--issue", md5["id"], "--triage", "confirmed"),
                     ("--issue", ecdh["id"], "--owner", "Web team", "--step", "use X25519MLKEM768"),
                     ("--finding", fid, "--triage", "false_positive", "--note", "test helper")):
            rc, log = cli("annotate", self.repo.path, "--out", out, *argv)
            self.assertEqual(rc, 0, log)
        self.assertEqual(cli("score", self.repo.path, "--out", out, "--as-of", AS_OF)[0], 0)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            after = json.load(fh)
        self.assertEqual(issue(after, "PY-WEAK-HASH")["tier"], "P0")
        e = issue(after, "JS-ECDH")
        self.assertEqual(e["context"].get("owner") or e.get("owner"), "Web team")
        self.assertIn("use X25519MLKEM768", e["extra_steps"])
        self.assertFalse(any(i["rule_id"] == "GO-ELLIPTIC" and i["triage"] == "open" for i in after["issues"]))
        self.assertEqual(after["summary"]["findings_triaged_out"], 1)



def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


class TriageSemantics(unittest.TestCase):
    """How annotations combine: issue vs finding triage, tier overrides, target dates, component renames."""

    def setUp(self):
        self.repo = TempRepo()
        self.ann = os.path.join(self.repo.path, ".pqc", "annotations.json")

    def tearDown(self):
        self.repo.cleanup()

    def test_confirmed_finding_survives_issue_marked_false_positive(self):
        md5 = issue(score(self.repo.path), "PY-WEAK-HASH")
        fid = md5["findings"][0]["id"]
        write_json(self.ann, {"issues": {md5["id"]: {"triage": "false_positive"}},
                              "findings": {fid: {"triage": "confirmed"}}})
        after = issue(score(self.repo.path), "PY-WEAK-HASH")
        self.assertEqual(after["triage"], "confirmed")
        self.assertEqual(after["tier"], "P0")

    def test_open_finding_outweighs_issue_marked_test_only(self):
        ecdh = issue(score(self.repo.path), "JS-ECDH")
        write_json(self.ann, {"issues": {ecdh["id"]: {"triage": "test_only"}},
                              "findings": {ecdh["findings"][0]["id"]: {"triage": "open"}}})
        after = issue(score(self.repo.path), "JS-ECDH")
        self.assertEqual(after["triage"], "open")
        self.assertEqual(after["tier"], ecdh["tier"], "not capped at P3")

    def test_issue_annotation_follows_its_findings_to_a_new_component(self):
        out = self.repo.out()
        self.assertEqual(cli("all", self.repo.path, "--out", out, "--as-of", AS_OF)[0], 0)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            ecdh = issue(json.load(fh), "JS-ECDH")
        rc, log = cli("annotate", self.repo.path, "--out", out, "--issue", ecdh["id"], "--owner", "Web team",
                      "--triage", "accepted_risk", "--step", "pin X25519MLKEM768")
        self.assertEqual(rc, 0, log)
        write_json(os.path.join(self.repo.path, ".pqc", "context.json"),
                   {"components": [{"name": "web", "paths": ["js"], "exposure": "internet"}]})
        moved = issue(score(self.repo.path), "JS-ECDH")
        self.assertNotEqual(moved["id"], ecdh["id"], "the component is part of the issue id")
        self.assertEqual((moved["component"], moved["owner"], moved["triage"]), ("web", "Web team", "accepted_risk"))
        self.assertIn("pin X25519MLKEM768", moved["extra_steps"])

    def test_tier_override_reaches_findings_and_counts(self):
        scored = score(self.repo.path)
        md5 = issue(scored, "PY-WEAK-HASH")
        self.assertNotEqual(md5["tier"], "P3")
        write_json(self.ann, {"issues": {md5["id"]: {"tier": "P3"}}})
        after = score(self.repo.path)
        i = issue(after, "PY-WEAK-HASH")
        self.assertEqual(i["tier"], "P3")
        self.assertTrue(any("An annotation sets the tier" in r for r in i["rationale"]))
        ids = {f["id"] for f in i["findings"]}
        self.assertEqual({f["extra"]["risk"]["tier"] for f in after["findings"] if f["id"] in ids}, {"P3"})
        self.assertEqual(after["summary"]["issues_by_tier"]["P3"], scored["summary"]["issues_by_tier"]["P3"] + 1)

    def test_accepted_risk_leaves_counts_effort_and_the_gate(self):
        scored = score(self.repo.path)
        p0 = [i for i in scored["issues"] if i["tier"] == "P0"]
        write_json(self.ann, {"issues": {i["id"]: {"triage": "accepted_risk"} for i in p0}})
        after = score(self.repo.path)
        s = after["summary"]
        self.assertEqual(s["issues_by_tier"]["P0"], 0)
        self.assertEqual(s["issues_accepted"], len(p0))
        self.assertEqual(s["issues_total"], scored["summary"]["issues_total"] - len(p0))
        self.assertLess(s["effort_weeks_total"], scored["summary"]["effort_weeks_total"])
        self.assertLessEqual(s["readiness"], scored["summary"]["readiness"] / 0.85 + 0.1,
                             "accepting a risk does not make the cryptography ready")

    def test_target_date_is_validated_and_kept_before_the_deadline(self):
        scored = score(self.repo.path)
        a, b, c = scored["issues"][:3]
        write_json(self.ann, {"issues": {a["id"]: {"target_date": "2027-02-01"},
                                         b["id"]: {"target_date": "2099-01-01"},
                                         c["id"]: {"target_date": "next sprint"}}})
        after = {i["id"]: i for i in score(self.repo.path)["issues"]}
        self.assertEqual(after[a["id"]]["target_date"], "2027-02-01")
        self.assertEqual(after[b["id"]]["target_date"], b["deadline"])
        self.assertTrue(any("after the" in r for r in after[b["id"]]["rationale"]))
        self.assertEqual(after[c["id"]]["target_date"], c["target_date"])
        self.assertTrue(any("not in the YYYY-MM-DD format" in r for r in after[c["id"]]["rationale"]))

    def test_test_material_is_not_hndl_exposed(self):
        src = os.path.join(self.repo.path, "py", "crypto_util.py")
        with open(src, encoding="utf-8") as fh:
            body = fh.read()
        os.makedirs(os.path.join(self.repo.path, "tests"))
        with open(os.path.join(self.repo.path, "tests", "test_kx.py"), "w", encoding="utf-8") as fh:
            fh.write(body)
        scored = score(self.repo.path)
        test_ke = [f for f in scored["findings"] if f["in_test"] and f["extra"]["risk"].get("active")]
        self.assertTrue(test_ke)
        self.assertFalse(any(f["extra"]["risk"]["hndl"] for f in test_ke))
        self.assertFalse(any(i["context"].get("hndl") for i in scored["issues"] if i["in_test"]))

    def test_nothing_to_fix_is_fully_ready(self):
        from helpers import PQ_GOOD
        good = TempRepo(PQ_GOOD)
        try:
            s = score(good.path, profile="nist")["summary"]
            self.assertEqual(s["issues_total"], 0)
            self.assertEqual(s["readiness"], 100.0)
        finally:
            good.cleanup()
        empty = TempRepo()
        try:
            for dp, _dn, fns in os.walk(empty.path):
                for fn in fns:
                    os.remove(os.path.join(dp, fn))
            s = score(empty.path)["summary"]
            self.assertEqual((s["findings_total"], s["readiness"]), (0, 100.0))
        finally:
            empty.cleanup()

    def test_tier_labels_name_no_fixed_year(self):
        from pqcaudit.risk import TIER_LABEL
        self.assertFalse(any("20" in v for v in TIER_LABEL.values()), TIER_LABEL)

if __name__ == "__main__":
    unittest.main()

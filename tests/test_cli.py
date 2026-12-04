"""Every subcommand runs from a clean repo (no prior state) - catches commands that call each other internally."""
import json
import os
import re
import tempfile
import unittest
from unittest import mock

from helpers import AS_OF, TempRepo, cli


class EverySubcommandFromScratch(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()
        self.t = self.repo.path

    def tearDown(self):
        self.repo.cleanup()

    def ok(self, *argv):
        rc, log = cli(*argv)
        self.assertEqual(rc, 0, f"{argv}: {log[-2000:]}")
        return log

    def test_init_context_first(self):
        log = self.ok("init-context", self.t)
        ctx_path = os.path.join(self.t, ".pqc", "context.json")
        self.assertTrue(os.path.exists(ctx_path))
        data = json.loads(log[log.index("{"):])
        self.assertTrue(data["questions"])
        self.assertIn("internet", {c["exposure"] for c in data["components"]})   # public LB in main.tf
        self.assertIn("context exists", self.ok("init-context", self.t))           # never overwrites silently

    def test_each_stage_alone(self):
        for argv in (("score", self.t, "--as-of", AS_OF), ("plan", self.t), ("report", self.t),
                     ("summary", self.t, "--top", "3"), ("summary", self.t, "--json")):
            with self.subTest(argv[0]):
                self.ok(*argv)
        log = self.ok("scan", self.t, "--only", "code")
        self.assertIn("py/crypto_util.py", log)                                    # --only prints the findings
        self.assertNotIn("deploy/nginx.conf", log)
        with open(os.path.join(self.t, "pqc-audit-report", "inventory.json"), encoding="utf-8") as fh:
            cats = {f["category"] for f in json.load(fh)["findings"]}
        self.assertTrue({"code", "dependency", "config"} <= cats, "--only never narrows the saved inventory")
        rc, log = cli("scan", self.t, "--only", "code,bogus")
        self.assertNotEqual(rc, 0)
        self.assertIn("unknown category bogus", log)

    def test_misc_commands(self):
        self.assertIn("legacy-tls", self.ok("playbooks"))
        self.assertIn("## ", self.ok("playbooks", "--md"))
        one = self.ok("playbooks", "tls-config", "ssh-kex")                          # named ids print in full
        self.assertEqual(re.findall(r"(?m)^## `([a-z-]+)`", one), ["tls-config", "ssh-kex"])
        self.assertIn("**Rollback**", one)
        rc, log = cli("playbooks", "tls-confg")
        self.assertEqual(rc, 2)
        self.assertIn("unknown id(s) tls-confg; choose from: legacy-tls", log)
        rc, log = cli("infra", self.t)
        self.assertEqual(rc, 2)                                                    # selecting nothing is an error
        self.assertIn("no collector selected", log)
        self.assertIn("dry run", self.ok("probe", self.t, "--from-iac", "--targets", "api.acme-corp.io", "--dry-run"))
        self.ok("annotate", self.t, "--narrative", "engineering", "--text", "Scope: fixture.")
        self.assertNotEqual(cli("probe", self.t)[0], 0)                            # no targets -> clear error

    def test_version(self):
        rc, log = cli("--version")
        self.assertEqual(rc, 0)
        self.assertIn("pqc-audit", log)



class Doctor(unittest.TestCase):
    def test_ready_without_any_optional_extra(self):
        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.dict(os.environ, {"PATH": empty, "PQC_OPENSSL": os.path.join(empty, "openssl")}), \
                mock.patch("pqcaudit.reports.pdf.find_browser", return_value=None), \
                mock.patch("importlib.util.find_spec", return_value=None):
            rc, log = cli("doctor")
        self.assertEqual(rc, 0, log)
        self.assertIn("found the sample's RSA key", log)
        self.assertEqual(len(re.findall(r"(?m)^  --  ", log)), 3, log)              # probes, PDF, cloud CLIs
        self.assertNotIn("FAIL", log)

    def test_a_broken_pipeline_fails(self):
        with mock.patch("pqcaudit.cli.scan_repo", side_effect=RuntimeError("scanner exploded")):
            rc, log = cli("doctor")
        self.assertEqual(rc, 1, log)
        self.assertIn("FAIL", log)
        self.assertIn("scanner exploded", log)
        self.assertIn("NOT ready", log)

    def test_missing_skill_files_fail_before_the_self_test(self):
        with tempfile.TemporaryDirectory() as bare, mock.patch("pqcaudit.doctor.SKILL_DIR", bare):
            rc, log = cli("doctor")
        self.assertEqual(rc, 1, log)
        self.assertIn("SKILL.md", log)
        self.assertNotIn("self-test", log)


class Workflow(unittest.TestCase):
    """The documented order: all, then annotate, then plan/report/summary (no explicit re-score in between)."""

    def setUp(self):
        self.repo = TempRepo()
        self.t, self.out = self.repo.path, self.repo.out()
        rc, log = cli("all", self.t, "--out", self.out, "--profile", "nist", "--as-of", "2026-01-15")
        self.assertEqual(rc, 0, log)

    def tearDown(self):
        self.repo.cleanup()

    def scored(self):
        with open(os.path.join(self.out, "scored.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def read(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            return fh.read()

    def test_annotations_reach_reports_without_rescoring(self):
        iid = self.scored()["issues"][0]["id"]
        for argv in (("--narrative", "executive", "--text", "Board summary NARRATIVE-MARK."),
                     ("--issue", iid, "--step", "STEP-MARK: pin the group")):
            rc, log = cli("annotate", self.t, "--out", self.out, *argv)
            self.assertEqual(rc, 0, log)
        rc, log = cli("report", self.t, "--out", self.out)
        self.assertEqual(rc, 0, log)
        self.assertIn("NARRATIVE-MARK", self.read("executive.html"))
        self.assertIn("NARRATIVE-MARK", self.read("EXECUTIVE_SUMMARY.md"))
        self.assertIn("STEP-MARK", self.read("PQC_REMEDIATION_PLAN.md"))

    def test_later_stages_keep_score_parameters_unless_overridden(self):
        for cmd in ("plan", "report", "summary"):
            self.assertEqual(cli(cmd, self.t, "--out", self.out)[0], 0)
            s = self.scored()
            self.assertEqual((s["profile"], s["as_of"]), ("nist", "2026-01-15"), cmd)
        self.assertEqual(cli("report", self.t, "--out", self.out, "--profile", "cnsa2")[0], 0)
        self.assertEqual((self.scored()["profile"], self.scored()["as_of"]), ("cnsa2", "2026-01-15"))

    def test_fail_on_ignores_accepted_risk(self):
        p0 = [i["id"] for i in self.scored()["issues"] if i["tier"] == "P0"]
        self.assertTrue(p0)
        self.assertEqual(cli("summary", self.t, "--out", self.out, "--fail-on", "P0")[0], 2)
        rc, log = cli("annotate", self.t, "--out", self.out, "--triage", "accepted_risk", "--note", "POA&M 12",
                      *[a for i in p0 for a in ("--issue", i)])
        self.assertEqual(rc, 0, log)
        rc, log = cli("summary", self.t, "--out", self.out, "--fail-on", "P0")
        self.assertEqual(rc, 0, log)

    def test_bad_input_is_a_clear_error(self):
        pqc = os.path.join(self.t, ".pqc")
        os.makedirs(pqc, exist_ok=True)
        cases = [(("score", self.t, "--out", self.out, "--as-of", "2026-13-40"), "not a YYYY-MM-DD"),
                 (("score", self.t, "--out", self.out, "--context", os.path.join(self.t, "nope.json")), "no such file"),
                 (("score", self.t, "--out", self.out, "--assets", os.path.join(self.t, "nope.csv")), "no such file"),
                 (("annotate", self.t, "--out", self.out, "--issue", "PQC-NOSUCH", "--owner", "x"), "unknown id"),
                 (("annotate", self.t, "--out", self.out, "--issue", "PQC-NOSUCH", "--target-date", "soon"),
                  "not a YYYY-MM-DD"),
                 (("annotate", self.t, "--out", self.out, "--narrative", "executive"), "needs --text or --file"),
                 (("annotate", self.t, "--out", self.out), "nothing to record")]
        for argv, msg in cases:
            with self.subTest(argv[0] + " " + msg):
                rc, log = cli(*argv)
                self.assertNotEqual(rc, 0)
                self.assertIn(msg, log)
                self.assertNotIn("Traceback", log)
        for name, body, msg in (("context.json", "{not json", "not valid JSON"), ("context.json", "[]", "JSON object"),
                                ("context.json", json.dumps({"assets_csv": "/etc/hosts"}), "inside the repository"),
                                ("annotations.json", '{"issues": []}', "must be a JSON object")):
            with self.subTest(name + " " + msg):
                with open(os.path.join(pqc, name), "w", encoding="utf-8") as fh:
                    fh.write(body)
                rc, log = cli("score", self.t, "--out", self.out)
                self.assertNotEqual(rc, 0)
                self.assertIn(msg, log)
                os.remove(os.path.join(pqc, name))

    def test_mistyped_directory_creates_nothing(self):
        missing = os.path.join(self.repo.tmp, "no-such-repo")
        for argv in (("annotate", missing, "--narrative", "executive", "--text", "x"), ("infra", missing, "--local"),
                     ("init-context", missing), ("score", missing)):
            with self.subTest(argv[0]):
                rc, log = cli(*argv)
                self.assertNotEqual(rc, 0)
                self.assertIn("not a directory", log)
                self.assertFalse(os.path.exists(missing))

if __name__ == "__main__":
    unittest.main()

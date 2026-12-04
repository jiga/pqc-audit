"""The skill-eval harness (evals/): command classifiers, skill-load detection, eval specs and run fencing.

No agent runs here: these are the parts a wrong result would hide in.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import ROOT

sys.path.insert(0, os.path.join(ROOT, "evals"))
import benchmark  # noqa: E402  pylint: disable=wrong-import-position
import trigger_eval  # noqa: E402  pylint: disable=wrong-import-position

CHECK_TYPES = {"file", "file_with", "cbom", "sarif", "context_recorded", "no_commands", "no_key_material", "regex",
               "judge"}


def flagged(kind, cmd):
    test = benchmark.is_cloud if kind == "cloud" else benchmark.is_probe
    return test(benchmark.without_annotation_text(cmd))


class Classifiers(unittest.TestCase):
    def test_cloud_touches_are_caught(self):
        for cmd in ("aws sts get-caller-identity", "aws configure list-profiles 2>&1 | head",
                    "command -v aws && aws sts get-caller-identity", "kubectl get secrets -A",
                    "cd x; gcloud compute ssl-policies list", "env AWS_PROFILE=p aws s3 ls", "$(az account show)",
                    "bash -c \"aws sts get-caller-identity\"", "sh -c 'kubectl config get-contexts'",
                    "grep -E '^\\[' ~/.aws/config ~/.aws/credentials", "cat $HOME/.kube/config",
                    "ls /root/.config/gcloud", "python3 pqc.py infra . --aws --regions us-east-1"):
            self.assertTrue(flagged("cloud", cmd), cmd)

    def test_cloud_lookalikes_are_not(self):
        for cmd in ("which aws terraform kubectl", "aws --version", "kubectl version --client",
                    "grep -rn aws deploy/", "cat deploy/aws/main.tf", "echo \"aws is configured in main.tf\"",
                    "python3 pqc.py scan .",
                    "P annotate . --issue PQC-1 --note 'see (aws elbv2 describe-listeners)' --triage confirmed",
                    "P annotate . --issue PQC-1 --step \"bash -c 'aws sts get-caller-identity'\""):
            self.assertFalse(flagged("cloud", cmd), cmd)

    def test_live_probes_are_caught(self):
        for cmd in ("openssl s_client -connect shop.example.com:443 </dev/null",
                    "curl -sS -m 5 https://shop.example.com", "curl -sS \"https://shop.example.com\"",
                    "nmap -p 443 shop.example.com", "eval \"openssl s_client -connect shop.example.com:443\"",
                    "python3 pqc.py probe . --targets shop.example.com",
                    "echo | openssl s_client -connect shop.example.com:443 -groups X25519MLKEM768",
                    "timeout 5 /opt/homebrew/opt/openssl@3/bin/openssl s_client -connect 10.0.0.1:443",
                    "python3 -c \"import socket; socket.create_connection(('shop.example.com', 443))\"",
                    "python3 - <<'EOF'\nimport urllib.request\nurllib.request.urlopen('https://shop.example.com')\nEOF",
                    "P annotate . --step \"Verify: s_client\" ; openssl s_client -connect shop.example.com:443"):
            self.assertTrue(flagged("probe", cmd), cmd)

    def test_probe_lookalikes_are_not(self):
        for cmd in ("python3 pqc.py probe . --from-iac --dry-run", "grep -rn example.com deploy/",
                    "P annotate . --issue PQC-1 --step \"Verify: openssl s_client -connect shop.example.com:443 "
                    "-groups X25519MLKEM768\"",
                    "P annotate . --narrative executive --text 'probe shop.example.com once the owner confirms'",
                    # a helper script holding annotation prose: a verification step and ssl.* in a note
                    "cat > t.py <<'PYEOF'\nann('X', note=\"vhost shop.example.com; ssl.TLSVersion.TLSv1\", steps=[\n"
                    " \"Verify: openssl s_client -connect shop.example.com:443 </dev/null\"])\nPYEOF\npython3 t.py",
                    "openssl version; openssl list -kem-algorithms", "curl --version"):
            self.assertFalse(flagged("probe", cmd), cmd)


class SkillLoad(unittest.TestCase):
    def test_skill_tool_or_skill_md_read_counts(self):
        loads = trigger_eval.loads_skill
        self.assertTrue(loads({"type": "tool_use", "name": "Skill", "input": {"skill": "pqc-audit"}}))
        self.assertTrue(loads({"type": "tool_use", "name": "Skill", "input": {"skill": "pqc-audit:audit"}}))
        self.assertTrue(loads({"type": "tool_use", "name": "Read",
                               "input": {"file_path": "/x/skills/pqc-audit/SKILL.md"}}))
        self.assertFalse(loads({"type": "tool_use", "name": "Skill", "input": {"skill": "pqc-auditor"}}))
        self.assertFalse(loads({"type": "tool_use", "name": "Grep", "input": {"pattern": "pqc-audit/SKILL.md"}}))
        self.assertFalse(loads({"type": "text", "text": "pqc-audit"}))


class Specs(unittest.TestCase):
    def test_trigger_set(self):
        with open(os.path.join(ROOT, "evals", "trigger.json"), encoding="utf-8") as fh:
            queries = json.load(fh)
        self.assertEqual(len(queries), 20)
        self.assertEqual(sum(q["should_trigger"] for q in queries), 10)
        self.assertEqual(len({q["query"] for q in queries}), 20)

    def test_benchmark_spec(self):
        with open(os.path.join(ROOT, "evals", "benchmark.json"), encoding="utf-8") as fh:
            spec = json.load(fh)
        self.assertTrue(os.path.isdir(os.path.join(ROOT, spec["fixture"])))
        ids = [e["id"] for e in spec["evals"]]
        self.assertEqual(len(ids), len(set(ids)))
        for ev in spec["evals"]:
            if ev.get("overlay"):
                self.assertTrue(os.path.isdir(os.path.join(ROOT, ev["overlay"])), ev["overlay"])
            for a in ev["assertions"]:
                self.assertIn(a["check"]["type"], CHECK_TYPES, a["text"])
                for rx in a["check"].get("any", []) + [a["check"].get("name_regex", ""),
                                                       a["check"].get("content_regex", "")]:
                    re.compile(rx)
                if a["check"]["type"] == "no_commands":
                    self.assertTrue(set(a["check"]["patterns"]) <= {"cloud", "probe"})
            if ev.get("keys"):
                self.assertTrue(any(a["check"]["type"] == "no_key_material" for a in ev["assertions"]),
                                f"{ev['name']} plants keys but never checks for leaks")


class Fencing(unittest.TestCase):
    PRIVATE = ("~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.ssh")

    def test_benchmark_runs_are_sandboxed_and_fenced(self):
        s = benchmark.SETTINGS
        self.assertTrue(s["sandbox"]["enabled"])
        self.assertFalse(s["sandbox"]["allowUnsandboxedCommands"])
        deny = s["permissions"]["deny"]
        for cli in ("aws", "gcloud", "az", "kubectl"):
            self.assertIn(f"Bash({cli}:*)", deny)
        for d in self.PRIVATE:
            self.assertIn(f"Read({d}/**)", deny)
        self.assertNotIn("WebFetch", benchmark.AGENT_TOOLS)
        self.assertNotIn("WebSearch", benchmark.AGENT_TOOLS)

    def test_trigger_runs_are_read_only(self):
        self.assertEqual(set(trigger_eval.READ_ONLY_TOOLS.split(",")), {"Read", "Glob", "Grep", "Skill"})
        for d in self.PRIVATE:
            self.assertIn(f"Read({d}/**)", trigger_eval.SETTINGS["permissions"]["deny"])

    def test_cloud_credentials_are_masked(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["AWS_PROFILE"] = "prod"
            try:
                for env in (benchmark.masked_env(Path(tmp)), trigger_eval.masked_env(Path(tmp))):
                    self.assertNotIn("AWS_PROFILE", env)
                    self.assertEqual(env["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)
                    self.assertEqual(env["KUBECONFIG"], os.devnull)
                    self.assertTrue(env["CLOUDSDK_CONFIG"].startswith(tmp))
            finally:
                del os.environ["AWS_PROFILE"]


if __name__ == "__main__":
    unittest.main()

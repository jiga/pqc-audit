"""Issue linking: findings that different sources report for the same resource and problem become one issue."""
import glob
import json
import os
import re
import shutil
import tempfile
import unittest

from helpers import AS_OF, ROOT, cli

from pqcaudit.links import clusters, endpoint, iac_hostnames, resource_keys
from pqcaudit.model import Finding, issue_id
from pqcaudit.risk import score_all
from pqcaudit.scanners.configs import scan_config

BROKEN, VULNERABLE = "classically-broken", "quantum-vulnerable"
EDGE = "edge.acme.io:443"


def finding(rule, source, *, endpoints=(EDGE,), fingerprint="", secret="", alg="TLS1.0", primitive="protocol",
            function="transport", status=BROKEN, path=""):
    """A finding as `source` reports it: "repo" (IaC / config), a collector name, or "probe"."""
    extra = {} if source == "repo" else {"collector": source}
    if endpoints:
        extra["endpoints"] = list(endpoints)
    if fingerprint:
        extra["fingerprint_sha256"] = fingerprint
    if secret:
        extra["k8s_secret"] = secret
    return Finding(rule_id=rule, category="config" if source == "repo" else "infra", title=rule, algorithm=alg,
                   primitive=primitive, function=function, path=path or f"{source}:{','.join(endpoints)}",
                   status=status, component="edge", extra=extra).finalize()


def cert(rule, source, **kw):
    kw = {"alg": "RSA", "primitive": "signature", "function": "certificate", "status": VULNERABLE, **kw}
    return finding(rule, source, **kw)


AWS = finding("AWS-ELB-TLS-POLICY", "aws")
PROBE = finding("PROBE-TLS-PROTOCOL-LEGACY", "probe", alg="TLS1.1")
REPO = finding("CFG-NGINX-PROTOCOLS-LEGACY", "repo", path="deploy/nginx/edge.conf")


def own_id(f):
    """The issue a finding forms on its own."""
    return issue_id(f"{f.rule_id}|{f.algorithm}|{f.status}", f.component)


class Keys(unittest.TestCase):
    def test_endpoint_normal_form(self):
        self.assertEqual(endpoint("Edge.Acme.IO."), "edge.acme.io:443")
        self.assertEqual(endpoint("2001:db8::1", 8443), "[2001:db8::1]:8443")

    def test_resource_keys(self):
        f = cert("CERT-KEY", "k8s", fingerprint="ABCD", secret="shop/web-tls")
        self.assertEqual(resource_keys(f), {"tls:" + EDGE, "cert:abcd", "k8s-secret:shop/web-tls"})

    def test_config_host_names(self):
        text = "server_name api.example.com edge.acme.io;\n"
        self.assertEqual(iac_hostnames(text), ["api.example.com", "edge.acme.io"])
        self.assertEqual(iac_hostnames(text, placeholders=False), ["edge.acme.io"], "documentation domains are not probed")

    def test_config_findings_name_their_endpoints(self):
        nginx = "server {\n  server_name edge.acme.io www.acme.io;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n"
        fs = scan_config(nginx, "deploy/nginx/edge.conf")
        self.assertTrue(fs)
        for f in fs:
            self.assertEqual(f.extra.get("endpoints"), [EDGE, "www.acme.io:443"], f.rule_id)
        manifest = ("apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: web\n  namespace: shop\n"
                    "spec:\n  secretName: web-tls\n  dnsNames:\n  - edge.acme.io\n")
        [cm] = scan_config(manifest, "k8s/web.yaml")
        self.assertEqual((cm.extra.get("k8s_secret"), cm.extra.get("endpoints")), ("shop/web-tls", [EDGE]))


class Clusters(unittest.TestCase):
    def test_sources_must_differ(self):
        twin = finding("AWS-ELB-TLS-POLICY", "aws", path="aws:other-listener")
        self.assertEqual(clusters([AWS, twin]), [], "one source reporting a resource twice is not a duplicate")
        self.assertEqual(clusters([AWS, PROBE]), [[0, 1]])

    def test_the_problem_must_agree(self):
        tls12 = finding("PROBE-TLS-PROTOCOL-TLS12", "probe", alg="TLS1.2", status=VULNERABLE)
        self.assertEqual(clusters([AWS, tls12]), [], "a different status is a different problem")
        rsa, ec = cert("AWS-ACM-CERT-KEY", "aws"), cert("PROBE-TLS-CERT", "probe", alg="ECDSA")
        self.assertEqual(clusters([rsa, ec]), [], "certificates must agree on the algorithm")
        other = finding("PROBE-TLS-PROTOCOL-LEGACY", "probe", endpoints=("other.acme.io:443",))
        self.assertEqual(clusters([AWS, other]), [], "no shared resource")
        # each source names the protocol its own way (TLS1.0 vs TLS1.1): the status and primitive decide
        self.assertEqual(clusters([AWS, PROBE]), [[0, 1]])

    def test_links_are_transitive(self):
        manifest = cert("K8S-CERTMANAGER-KEY", "repo", endpoints=(), secret="shop/web-tls", path="k8s/web.yaml")
        secret = cert("CERT-KEY", "k8s", endpoints=(), secret="shop/web-tls", fingerprint="ab12")
        seen = cert("PROBE-TLS-CERT", "probe", fingerprint="AB12")
        self.assertEqual(clusters([manifest, secret, seen]), [[0, 1, 2]])


def score(findings, annotations=None):
    tmp = tempfile.mkdtemp(prefix="pqc-links-")
    try:
        if annotations:
            os.makedirs(os.path.join(tmp, ".pqc"))
            with open(os.path.join(tmp, ".pqc", "annotations.json"), "w", encoding="utf-8") as fh:
                json.dump(annotations, fh)
        return score_all(tmp, [{"findings": [f.to_dict() for f in findings]}], profile="nist", as_of=AS_OF)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Merge(unittest.TestCase):
    def test_the_receiving_issue_keeps_its_id_effort_and_title(self):
        alone, merged = score([AWS])["issues"][0], score([AWS, PROBE])
        [issue] = merged["issues"]
        self.assertEqual(issue["id"], alone["id"])
        self.assertEqual(issue["merged_ids"], [own_id(PROBE)])
        self.assertEqual({f["rule_id"] for f in issue["findings"]}, {"AWS-ELB-TLS-POLICY", "PROBE-TLS-PROTOCOL-LEGACY"})
        self.assertEqual((issue["title"], issue["effort_weeks"]), (alone["title"], alone["effort_weeks"]),
                         "the probe's confirmation is the same location: it adds no effort")
        self.assertEqual(merged["summary"]["effort_weeks_total"], alone["effort_weeks"])
        self.assertGreaterEqual(issue["score"], alone["score"])
        self.assertTrue(any("also reported by the live TLS probe" in r and f"(merged from {own_id(PROBE)})" in r
                            for r in issue["rationale"]), issue["rationale"])

    def test_the_fix_location_receives(self):
        [issue] = score([PROBE, AWS, REPO])["issues"]
        self.assertEqual(issue["id"], own_id(REPO), "the repository outranks the inventory, which outranks the probe")
        self.assertEqual(sorted(issue["merged_ids"]), sorted([own_id(AWS), own_id(PROBE)]))

    def test_findings_without_a_link_stay_in_their_issue(self):
        both = finding("PROBE-TLS-PROTOCOL-LEGACY", "probe", alg="TLS1.1", endpoints=(EDGE,), path="endpoint:edge")
        rest = finding("PROBE-TLS-PROTOCOL-LEGACY", "probe", alg="TLS1.1", endpoints=("legacy.acme.io:443",),
                       path="endpoint:legacy")
        issues = {i["id"]: i for i in score([AWS, both, rest])["issues"]}
        self.assertEqual(set(issues), {own_id(AWS), own_id(rest)})
        self.assertEqual(issues[own_id(AWS)]["merged_ids"], [], "the probe issue still exists")
        self.assertEqual([f["path"] for f in issues[own_id(rest)]["findings"]], ["endpoint:legacy"])
        self.assertTrue(any(f"its other locations stay in {own_id(rest)}" in r
                            for r in issues[own_id(AWS)]["rationale"]))

    def test_an_annotation_on_a_merged_issue_still_applies(self):
        ann = {"issues": {own_id(PROBE): {"triage": "confirmed", "owner": "Edge team", "note": "seen live"}}}
        [issue] = score([AWS, PROBE], ann)["issues"]
        self.assertEqual((issue["triage"], issue["owner"], issue["note"]), ("confirmed", "Edge team", "seen live"))
        ann["issues"][own_id(AWS)] = {"owner": "Platform team"}
        [issue] = score([AWS, PROBE], ann)["issues"]
        self.assertEqual(issue["owner"], "Platform team", "the receiving issue's own annotation wins")

    def test_annotate_names_the_issue_a_merged_id_moved_to(self):
        tmp = tempfile.mkdtemp(prefix="pqc-links-")
        try:
            out = os.path.join(tmp, "out")
            os.makedirs(out)
            with open(os.path.join(out, "scored.json"), "w", encoding="utf-8") as fh:
                json.dump(score([AWS, PROBE]), fh)
            rc, log = cli("annotate", tmp, "--out", out, "--issue", own_id(PROBE), "--owner", "Edge team")
            self.assertNotEqual(rc, 0)
            self.assertIn(f"{own_id(PROBE)} (merged into {own_id(AWS)})", log)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def examples():
    for d in sorted(glob.glob(os.path.join(ROOT, "examples", "*", ""))):
        ann, scored = os.path.join(d, "inputs", "annotations.json"), os.path.join(d, "scored.json")
        if os.path.exists(ann) and os.path.exists(scored):
            with open(ann, encoding="utf-8") as fa, open(scored, encoding="utf-8") as fs:
                yield os.path.basename(os.path.dirname(d)), json.load(fa), json.load(fs)


class Examples(unittest.TestCase):
    def test_no_annotation_is_orphaned(self):
        """Every annotation names an issue or finding of its example. An issue the annotation triaged out (its findings
        are all inactive) counts; an issue merged into another does not: move its annotation to the receiving issue."""
        names = []
        for name, ann, scored in examples():
            names.append(name)
            live = {i["id"] for i in scored["issues"]}
            silenced = {issue_id(f"{f['rule_id']}|{f['algorithm']}|{f['status']}", f["component"])
                        for f in scored["findings"] if not f["extra"].get("risk", {}).get("active")}
            known_f = {f["id"] for f in scored["findings"]}
            texts = list((ann.get("narrative") or {}).values())
            for section, known in (("issues", live | silenced), ("findings", known_f)):
                for key, entry in (ann.get(section) or {}).items():
                    with self.subTest(example=name, key=key):
                        self.assertIn(key, known, "annotation names no issue or finding")
                    texts += [entry.get("note") or ""] + list(entry.get("extra_steps") or [])
            for ref in sorted(set(re.findall(r"\bPQC-[0-9A-F]{6}\b", "\n".join(texts)))):
                with self.subTest(example=name, reference=ref):
                    self.assertIn(ref, live | silenced, "a note or narrative refers to an issue that no longer exists")
        self.assertIn("acme-payments", names)

    def test_cross_source_duplicates_are_one_issue(self):
        for name, _ann, scored in examples():
            owner = {f["id"]: i["id"] for i in scored["issues"] for f in i["findings"]}
            active = [Finding.from_dict(f) for f in scored["findings"] if f["id"] in owner]
            for members in clusters(active):
                with self.subTest(example=name, findings=[active[i].id for i in members]):
                    self.assertEqual(len({owner[active[i].id] for i in members}), 1)


if __name__ == "__main__":
    unittest.main()

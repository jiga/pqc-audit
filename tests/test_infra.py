"""Infra collectors and probes, replayed from recorded CLI output (no cloud or network access)."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from collections import defaultdict
from unittest import mock

from helpers import AS_OF, HAS_PQ_OPENSSL, INFRA, TempRepo, cli, openssl, read_all_text

from pqcaudit.infra import run_collectors
from pqcaudit.infra.base import Result, Runner
from pqcaudit.infra.probe import hosts_from_iac, hosts_from_infra, parse_target, probe_all
from pqcaudit.model import today_iso


def target(raw, port=443):
    t = parse_target(raw, port)
    assert t is not None, raw
    return t


class FakeRunner(Runner):
    """Answers from (argv prefix, rc, stdout, stderr) rules, first match wins, else `default`; nothing is executed."""

    def __init__(self, rules, default=(0, "", "")):
        super().__init__(timeout=5)
        self.rules, self.default, self.argvs = rules, default, []

    def have(self, tool):
        return tool in ("aws", "gcloud", "az", "kubectl")

    def run(self, argv, timeout=None, collector="misc"):
        argv = list(argv)
        self.argvs.append(argv)
        self.log.append((collector, " ".join(argv)[:300]))
        for pre, rc, out, err in self.rules:
            if argv[:len(pre)] == pre:
                return Result(rc, out if isinstance(out, str) else json.dumps(out), err)
        return Result(*self.default)


def collector_args(**kw):
    d = dict(local=False, k8s=False, aws=False, gcp=False, azure=False, kube_context=None, namespace=None,
             aws_profile=None, regions=None, gcp_project=None, subscription=None, timeout=5, record=None, replay=None)
    d.update(kw)
    return types.SimpleNamespace(**d)


NO_CLOUD_ENV = ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE")

EXPECTED = {
    "aws": {"AWS-ELB-TLS-POLICY", "AWS-CLOUDFRONT-MINPROTO", "AWS-APIGW-TLS-POLICY", "AWS-ACM-CERT-KEY", "AWS-PCA-KEY",
            "AWS-KMS-KEY-SPEC", "AWS-RDS-CA", "AWS-EC2-KEYPAIR"},
    "gcp": {"GCP-LB-TLS-POLICY", "GCP-LB-KEX", "GCP-KMS-KEY", "GCP-SQL-CA", "CERT-CA-KEY"},
    "azure": {"AZURE-APPGW-TLS-POLICY", "AZURE-AFD-TLS", "AZURE-AFD-KEX", "AZURE-KV-KEY", "AZURE-STORAGE-MINTLS",
              "AZURE-SQL-MINTLS"},
    "k8s": {"K8S-CERTMANAGER-KEY", "K8S-INGRESS-PROTOCOLS-LEGACY", "K8S-INGRESS-PROTOCOLS-NO-TLS13",
            "K8S-NGINX-GROUPS", "K8S-ISTIO-MINVERSION", "CERT-KEY", "CERT-CA-KEY"},
}
PROBE_TLS = ["127.0.0.1:18443", "127.0.0.1:18445", "127.0.0.1:18444", "127.0.0.1:18499"]
PROBE_SSH = ["127.0.0.1:12222"]


class CloudReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = TempRepo()
        cls.out = cls.repo.out()
        cls.rc, cls.log = cli("infra", cls.repo.path, "--aws", "--gcp", "--azure", "--k8s", "--replay", INFRA,
                              "--out", cls.out)
        cls.inv = {}
        for name in EXPECTED:
            with open(os.path.join(cls.out, f"infra-{name}.json"), encoding="utf-8") as fh:
                cls.inv[name] = json.load(fh)

    @classmethod
    def tearDownClass(cls):
        cls.repo.cleanup()

    def test_rules_per_collector(self):
        self.assertEqual(self.rc, 0, self.log)
        for name, rules in EXPECTED.items():
            with self.subTest(name):
                inv = self.inv[name]
                self.assertEqual(inv["errors"], [])
                got = {f["rule_id"] for f in inv["findings"]}
                self.assertTrue(rules <= got, f"missing {sorted(rules - got)}")
                self.assertTrue(inv["commands"])
                self.assertTrue(inv["hosts"])

    def test_statuses(self):
        st = defaultdict(set)
        for inv in self.inv.values():
            for f in inv["findings"]:
                st[f["rule_id"]].add(f["status"])
        self.assertIn("pq-safe", st["AWS-ELB-TLS-POLICY"])            # the CNSA2 PQ policy
        self.assertIn("classically-broken", st["AWS-ELB-TLS-POLICY"])  # a TLS 1.0 policy
        self.assertIn("pq-safe", st["AWS-KMS-KEY-SPEC"])              # ML-DSA key
        self.assertEqual(st["GCP-LB-KEX"], {"unknown"})              # GCP can't tell: probe me
        self.assertIn("pq-safe-not-cnsa", st["K8S-NGINX-GROUPS"])

    def test_collectors_are_read_only(self):
        verbs = ("create", "delete", "update", "put", "set", "modify", "apply", "patch", "attach", "remove")
        for name, inv in self.inv.items():
            for cmd in inv["commands"]:
                words = cmd["command"].split() if isinstance(cmd, dict) else str(cmd).split()
                sub = [w for w in words[1:6] if not w.startswith("-")]
                with self.subTest(name=name, cmd=" ".join(words[:5])):
                    self.assertFalse(any(w.split("-")[0] in verbs for w in sub), words[:6])

    def test_no_private_key_material(self):
        text = read_all_text(self.out)
        self.assertNotIn("PRIVATE KEY", text)

    def test_resources_record_the_endpoints_they_serve(self):
        """The keys that link a resource's findings to the probe's (links.py): host:port as the probe names it."""
        def extra(name, rule, path_end):
            return next(f["extra"] for f in self.inv[name]["findings"]
                        if f["rule_id"] == rule and f["path"].endswith(path_end))
        for name, rule, path_end, want in (
                ("aws", "AWS-ELB-TLS-POLICY", "listener/shop-public:443",
                 ["shop-public-123.us-east-1.elb.amazonaws.com:443"]),
                ("aws", "AWS-APIGW-TLS-POLICY", "domain/api.example.net", ["api.example.net:443"]),
                ("gcp", "GCP-LB-TLS-POLICY", "target-https-proxy:www-proxy", ["203.0.113.10:443", "www.example.net:443"]),
                ("azure", "AZURE-AFD-TLS", "afd-custom-domain:www.example.org", ["www.example.org:443"]),
                ("k8s", "K8S-INGRESS-PROTOCOLS-LEGACY", "ingress/storefront", ["shop.example.net:443"]),
                ("k8s", "K8S-CERTMANAGER-KEY", "certificate/shop-cert", ["shop.example.net:443"])):
            with self.subTest(rule=rule, path=path_end):
                self.assertEqual(extra(name, rule, path_end).get("endpoints"), want)
        self.assertEqual(extra("k8s", "CERT-KEY", "secret/shop-tls").get("k8s_secret"), "shop/shop-tls")

    def test_scores_with_code_scan(self):
        rc, log = cli("all", self.repo.path, "--out", self.out, "--as-of", AS_OF)
        self.assertEqual(rc, 0, log)
        with open(os.path.join(self.out, "scored.json"), encoding="utf-8") as fh:
            s = json.load(fh)
        cats = {i["category"] for i in s["issues"]}
        self.assertTrue({"infra", "code", "config"} <= cats, cats)
        aws = [i for i in s["issues"] if i["rule_id"] == "AWS-ELB-TLS-POLICY" and i["context"]["exposure"] == "internet"]
        self.assertTrue(aws, "internet-facing load balancer exposure hint not applied")


class ProbeReplay(unittest.TestCase):
    def test_recorded_endpoints(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PQC_OPENSSL", None)
            tls = [target(t) for t in PROBE_TLS]
            ssh = [target(t, 22) for t in PROBE_SSH]
            for t in ssh:
                t["ssh"] = True
            inv = probe_all(tls, ssh, timeout=5, runner=Runner(replay=os.path.join(INFRA, "probe.json")))
        kex = {f["path"].split(":")[-1] if f["path"].count(":") else f["path"]: f["status"]
               for f in inv["findings"] if f["rule_id"] == "PROBE-TLS-KEX"}
        by_port = {k[-5:]: v for k, v in kex.items()}
        self.assertEqual(by_port.get("18443"), "pq-safe", kex)               # SecP384r1MLKEM1024 / CNSA 2.0
        self.assertEqual(by_port.get("18445"), "pq-safe-not-cnsa", kex)      # X25519MLKEM768 only
        self.assertEqual(by_port.get("18444"), "quantum-vulnerable", kex)    # classical only
        self.assertEqual(len(inv["errors"]), 1)                                # 18499 unreachable
        ssh_kex = {f["status"] for f in inv["findings"] if f["rule_id"] == "PROBE-SSH-KEX"}
        self.assertEqual(ssh_kex, {"classically-broken", "pq-safe-not-cnsa"})  # group14-sha1 + mlkem768x25519
        hk = {f["status"] for f in inv["findings"] if f["rule_id"] == "PROBE-SSH-HOSTKEY"}
        self.assertIn("classically-broken", hk)                                # ssh-rsa (SHA-1)
        self.assertEqual(inv["commands"], sorted(inv["commands"]), "parallel probes log in a stable order")

    def test_a_replay_judges_certificates_on_its_recording_day(self):
        def expired(day):
            d = tempfile.mkdtemp(prefix="pqc-day-")
            try:
                with open(os.path.join(INFRA, "probe.json"), encoding="utf-8") as fh:
                    data = json.load(fh)
                data["recorded_on"] = day
                with open(os.path.join(d, "probe.json"), "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                inv = probe_all([target(PROBE_TLS[0])], [], timeout=5, runner=Runner(replay=d))
            finally:
                shutil.rmtree(d, ignore_errors=True)
            self.assertEqual(inv["generated"], day)
            certs = [f for f in inv["findings"] if f["rule_id"] in ("PROBE-TLS-CERT", "PROBE-TLS-CA")]
            self.assertTrue(certs)
            return {f["extra"]["expired"] for f in certs}

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PQC_OPENSSL", None)
            self.assertEqual(expired("2000-01-01"), {False})
            self.assertEqual(expired("2999-01-01"), {True})


class Targets(unittest.TestCase):
    def test_parse_target(self):
        cases = {
            "api.acme.io": ("api.acme.io", 443, ""),
            "api.acme.io:8443": ("api.acme.io", 8443, ""),
            "[2001:db8::1]:443": ("2001:db8::1", 443, ""),
            "https://API.acme.io/path": ("api.acme.io", 443, ""),
            "smtp://mail.acme.io": ("mail.acme.io", 25, "smtp"),
            "mail.acme.io:587": ("mail.acme.io", 587, "smtp"),
            "postgres://db.acme.io:5432": ("db.acme.io", 5432, "postgres"),
        }
        for raw, (host, port, starttls) in cases.items():
            with self.subTest(raw):
                t = target(raw)
                self.assertEqual((t["host"], t["port"], t["starttls"]), (host, port, starttls))

    def test_rejects_option_like_and_malformed_hosts(self):
        for raw in ("-oProxyCommand=touch.pwned", "bad host!", "a;b.com", "host.io:99999", "", "# comment",
                    "--help.io"):
            with self.subTest(raw):
                self.assertIsNone(parse_target(raw))

    def test_hosts_from_iac(self):
        d = tempfile.mkdtemp(prefix="pqc-iac-")
        try:
            with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("server {\n  server_name api.acme-corp.io www.example.com -oProxyCommand=x.y;\n}\n")
            with open(os.path.join(d, "main.tf"), "w", encoding="utf-8") as fh:
                fh.write('resource "aws_route53_record" "a" {\n  fqdn = "pay.acme-corp.io"\n}\n')
            hosts = sorted(t["host"] for t in hosts_from_iac(d))
            self.assertEqual(hosts, ["api.acme-corp.io", "pay.acme-corp.io"])
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def _iac(self, files):
        d = tempfile.mkdtemp(prefix="pqc-iac-")
        try:
            for rel, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                    fh.write(text)
            return sorted(t["host"] for t in hosts_from_iac(d))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_hosts_from_iac_ignores_ci_labels_and_registries(self):
        workflow = ("name: ci\non: [push]\njobs:\n  test:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
                    "        os:\n          - ubuntu-22.04\n          - macos-14\n        python:\n          - \"3.11\"\n"
                    "          - pypy3.10\n    container:\n      image: ghcr.io/acme-corp/ci-runner:2.1\n    steps:\n"
                    "      - uses: actions/checkout@v4\n      - uses: docker/login-action@v3\n        with:\n"
                    "          registry: ghcr.io\n      - run: docker push ghcr.io/acme-corp/app:latest\n"
                    "  deploy:\n    runs-on:\n      - self-hosted\n      - linux.arm64\n")
        gitlab = ("build:\n  image: registry.gitlab.com/acme-corp/builder:1.0\n  tags:\n    - docker.large\n"
                  "    - saas-linux-medium-amd64\n  services:\n    - docker:24.0.5-dind\n  script:\n    - make build.release\n")
        compose = ("services:\n  app:\n    image: ghcr.io/acme-corp/app:1.4\n    dns_search:\n      - corp.acme-internal.net\n"
                   "    extra_hosts:\n      - \"db.acme-corp.io:10.0.0.5\"\n  db:\n    image: docker.io/library/postgres:16\n"
                   "x-mirrors:\n  - docker.io\n  - quay.io\n  - registry.gitlab.com\n")
        self.assertEqual(self._iac({".github/workflows/ci.yml": workflow, ".gitlab-ci.yml": gitlab,
                                    "docker-compose.yml": compose}), [])

    def test_hosts_from_iac_reads_host_lists(self):
        k8s = ("kind: Ingress\nspec:\n  tls:\n    - hosts:\n        - shop.acme-corp.io\n      secretName: shop-tls\n"
               "  rules:\n    - host: shop.acme-corp.io\n---\nkind: Certificate\nspec:\n  dnsNames:\n  - api.acme-corp.io\n"
               "  - \"www.acme-corp.io\"  # quoted\n---\nkind: HTTPRoute\nspec:\n"
               "  hostnames: [\"edge.acme-corp.io\", \"*.acme-corp.io\"]\n---\nkind: ConfigMap\ndata:\n  allowed: |\n"
               "    - docker.io\n    - registry.npmjs.org\n---\nkind: ServiceEntry\nspec:\n  hosts:\n    - ghcr.io\n")
        self.assertEqual(self._iac({"k8s/deploy.yaml": k8s}),
                         ["api.acme-corp.io", "edge.acme-corp.io", "shop.acme-corp.io", "www.acme-corp.io"])

    def test_credentials_are_dropped_and_never_echoed(self):
        t = target("https://admin:Xyzzy@api.acme-corp.io:8443/x")
        self.assertEqual((t["host"], t["port"]), ("api.acme-corp.io", 8443))
        self.assertNotIn("Xyzzy", json.dumps(t))
        self.assertEqual(target("admin@bastion.acme-corp.io", 22)["host"], "bastion.acme-corp.io")
        repo = TempRepo()
        try:
            rc, log = cli("probe", repo.path, "--targets", "https://admin:Xyzzy@api.acme-corp.io",
                          "--ssh", "admin@bastion.acme-corp.io", "--dry-run")
            self.assertEqual(rc, 0, log)
            self.assertIn("api.acme-corp.io:443", log)
            self.assertIn("bastion.acme-corp.io:22", log)
            self.assertNotIn("Xyzzy", log)
            for bad in ("https://admin:Xyzzy@bad host", "https://admin:Xyzzy/Plugh@api.acme-corp.io"):
                rc, log = cli("probe", repo.path, "--targets", bad, "--dry-run")
                self.assertNotEqual(rc, 0, log)
                self.assertIn("invalid target", log)
                self.assertNotIn("Xyzzy", log)
                self.assertNotIn("Plugh", log)
        finally:
            repo.cleanup()

    def test_bad_ports_and_wrong_schemes_are_refused(self):
        repo = TempRepo()
        try:
            for argv in (["--targets", "api.acme-corp.io:abc"], ["--targets", "api.acme-corp.io:"],
                         ["--ssh", "https://bastion.acme-corp.io"], ["--ssh", "bastion.acme-corp.io:ssh"]):
                with self.subTest(argv=argv):
                    rc, log = cli("probe", repo.path, *argv, "--dry-run")
                    self.assertNotEqual(rc, 0, log)
                    self.assertIn("invalid target", log)
        finally:
            repo.cleanup()

    def test_ipv6(self):
        for raw, port in (("2001:db8::1", 443), ("[2001:db8::1]:8443", 8443), ("https://[2001:db8::1]/", 443)):
            with self.subTest(raw):
                t = target(raw)
                self.assertEqual((t["host"], t["port"]), ("2001:db8::1", port))
        self.assertEqual(target("ssh://2001:db8::1", 22)["port"], 22)
        self.assertIsNone(parse_target("2001:db8::zz"))
        d = tempfile.mkdtemp(prefix="pqc-infra-")
        try:
            with open(os.path.join(d, "infra-k8s.json"), "w", encoding="utf-8") as fh:
                json.dump({"hosts": [{"host": "2001:db8::7", "port": 6443, "source": "service"},
                                     {"host": "api.acme-corp.io", "port": 443, "source": "ingress"}]}, fh)
            got = sorted((t["host"], t["port"]) for t in hosts_from_infra(d))
            self.assertEqual(got, [("2001:db8::7", 6443), ("api.acme-corp.io", 443)])
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_dry_run_contacts_nothing(self):
        repo = TempRepo()
        try:
            with mock.patch("subprocess.run", side_effect=AssertionError("network/process call in dry run")):
                rc, log = cli("probe", repo.path, "--targets", "api.acme-corp.io,10.0.0.5:8443", "--ssh",
                              "bastion.acme-corp.io", "--dry-run")
            self.assertEqual(rc, 0, log)
            self.assertIn("2 TLS + 1 SSH targets", log)
        finally:
            repo.cleanup()


class ProbeSafety(unittest.TestCase):
    def test_ssh_probe_never_touches_user_keys_agent_or_known_hosts(self):
        from pqcaudit.infra.probe import ProbeCollector
        seen = []

        class Capture(Runner):
            def run(self, argv, timeout=None, collector="misc"):
                seen.append(list(argv))
                return Result(255, "", "ssh: connect to host x port 22: Connection refused")

        rec = ProbeCollector(Capture(), 5).probe_ssh({"host": "bastion.acme-corp.io", "port": 22})
        self.assertEqual(rec["error"], "unreachable")
        argv = " ".join(seen[0])
        for opt in ("-F /dev/null", "BatchMode=yes", "UserKnownHostsFile=/dev/null", "IdentitiesOnly=yes",
                    "IdentityFile=/dev/null", "IdentityAgent=none", "PubkeyAuthentication=no",
                    "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "GSSAPIAuthentication=no"):
            self.assertIn(opt, argv)
        self.assertEqual(seen[0][-1], "bastion.acme-corp.io")

    def test_fixtures_hold_no_personal_paths(self):
        import re
        text = read_all_text(INFRA)
        self.assertIsNone(re.search(r"/(?:Users|home)/(?!user/)[A-Za-z0-9._-]+/", text))
        self.assertNotIn(".ssh/id_", text)


class RecordReplay(unittest.TestCase):
    def test_roundtrip(self):
        d = tempfile.mkdtemp(prefix="pqc-rec-")
        try:
            argv = [sys.executable, "-c", "print('hello')"]
            r = Runner(record_dir=d)
            live = r.run(argv, collector="demo")
            self.assertEqual((live.rc, live.stdout.strip()), (0, "hello"))
            self.assertEqual(r.save(), [os.path.join(d, "demo.json")])
            replayed = Runner(replay=d).run(argv, collector="demo")
            self.assertEqual((replayed.rc, replayed.stdout), (live.rc, live.stdout))
            self.assertEqual(Runner(replay=d).run(["not", "recorded"]).rc, 127)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_a_recording_is_dated_and_its_replay_keeps_that_date(self):
        d = tempfile.mkdtemp(prefix="pqc-rec-")
        try:
            r = Runner(record_dir=d)
            r.run([sys.executable, "-c", "print(1)"], collector="demo")
            r.save()
            with open(os.path.join(d, "demo.json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["recorded_on"], today_iso())
            self.assertIsNone(Runner(replay=INFRA).recorded_on, "undated fixtures fall back to today")
            os.remove(os.path.join(d, "demo.json"))
            shutil.copy(os.path.join(INFRA, "aws.json"), d)
            with open(os.path.join(d, "aws.json"), encoding="utf-8") as fh:
                data = json.load(fh)
            data["recorded_on"] = "2026-01-02"
            with open(os.path.join(d, "aws.json"), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            with mock.patch.dict(os.environ, {}, clear=False):
                for k in NO_CLOUD_ENV:
                    os.environ.pop(k, None)
                inv = run_collectors(collector_args(aws=True, replay=d))["aws"]
            self.assertEqual(inv["generated"], "2026-01-02")
            self.assertEqual(inv["errors"], [])
        finally:
            shutil.rmtree(d, ignore_errors=True)


IDENT = [(["aws", "sts"], 0, {"Account": "111122223333"}, ""),
         (["gcloud", "config", "get-value", "project"], 0, "proj-1\n", ""),
         (["az", "account", "show"], 0, {"id": "sub-1"}, ""),
         (["az", "keyvault", "list"], 0, [{"name": "kv1", "resourceGroup": "rg"}], ""),
         (["kubectl", "config", "current-context"], 0, "prod\n", ""),
         (["kubectl", "--context", "prod", "config", "view"], 0, "https://k8s.acme-corp.invalid:6443", "")]
DENIALS = {  # real wording of each CLI's permission errors
    "aws": (254, "An error occurred (AccessDeniedException) when calling the ListCertificateAuthorities operation: "
                 "User: arn:aws:iam::111122223333:user/auditor is not authorized to perform: acm-pca:ListCertificateAuthorities"),
    "gcloud": (1, "ERROR: (gcloud.compute.forwarding-rules.list) Some requests did not succeed:\n"
                  " - Required 'compute.forwardingRules.list' permission for 'projects/proj-1'"),
    "az": (1, "ERROR: (AuthorizationFailed) The client 'auditor@acme-corp.invalid' with object id '0000' does not have "
              "authorization to perform action 'Microsoft.Cdn/profiles/read' over scope '/subscriptions/sub-1'"),
    "kubectl": (1, 'Error from server (Forbidden): ingresses.networking.k8s.io is forbidden: User "auditor" cannot list '
                   'resource "ingresses" in API group "networking.k8s.io" at the cluster scope'),
}


def run_all(rules, **kw):
    with mock.patch.dict(os.environ):
        for v in NO_CLOUD_ENV:
            os.environ.pop(v, None)
        return run_collectors(collector_args(aws=True, gcp=True, azure=True, k8s=True, regions="eu-west-1", **kw),
                              FakeRunner(rules))


class Permissions(unittest.TestCase):
    """A denied list/describe call is a coverage gap: it must reach the inventory's errors."""

    def test_denied_calls_are_reported(self):
        res = run_all(IDENT + [([tool], rc, "", err) for tool, (rc, err) in DENIALS.items()])
        ident = [" ".join(pre) for pre, *_ in IDENT]
        for name, inv in res.items():
            with self.subTest(name):
                denied = [c for c in inv["commands"] if not any(c.startswith(p) for p in ident)]
                reported = {e["command"] for e in inv["errors"]}
                self.assertGreater(len(denied), 4)
                # the Cloud Asset search is only a shortcut: the per-location KMS listing that replaces it is reported
                self.assertEqual([c for c in denied if c[:240] not in reported and "asset search-all" not in c], [])

    def test_absent_services_stay_quiet(self):
        absent = [
            (["gcloud", "kms", "locations", "list"], 1, "",
             "ERROR: (gcloud.kms.locations.list) PERMISSION_DENIED: Cloud Key Management Service (KMS) API has not been "
             "used in project 123 before or it is disabled.\n- '@type': type.googleapis.com/google.rpc.ErrorInfo\n"
             "  reason: SERVICE_DISABLED"),
            (["gcloud", "asset"], 1, "", "ERROR: (gcloud.asset.search-all-resources) PERMISSION_DENIED: The caller does "
                                         "not have permission"),
            (["aws", "acm-pca"], 255, "", 'Could not connect to the endpoint URL: "https://acm-pca.eu-west-1.amazonaws.com/"'),
            (["kubectl", "--context", "prod", "get", "gateways.gateway.networking.k8s.io"], 1, "",
             'error: the server doesn\'t have a resource type "gateways"'),
            (["kubectl", "--context", "prod", "get", "configmap", "istio"], 1, "",
             'Error from server (NotFound): configmaps "istio" not found'),
        ]
        for name, inv in run_all(IDENT + absent).items():
            with self.subTest(name):
                self.assertEqual(inv["errors"], [])


class AwsRegion(unittest.TestCase):
    """Region precedence: --regions, AWS_REGION, AWS_DEFAULT_REGION, then the (profile's) configured region."""

    def regions(self, env, regions=None, configured="us-west-2", profile=None):
        conf = (0, configured + "\n", "") if configured else (1, "", "")
        self.runner = FakeRunner([(["aws", "sts"], 0, {"Account": "111122223333"}, ""),
                                  (["aws", "configure", "get", "region"], *conf)])
        with mock.patch.dict(os.environ):
            for v in NO_CLOUD_ENV:
                os.environ.pop(v, None)
            os.environ.update(env)
            run_collectors(collector_args(aws=True, regions=regions, aws_profile=profile), self.runner)
        return sorted({a[a.index("--region") + 1] for a in self.runner.argvs if "--region" in a})

    def test_precedence(self):
        self.assertEqual(self.regions({"AWS_REGION": "eu-west-1", "AWS_DEFAULT_REGION": "ap-south-1"}), ["eu-west-1"])
        self.assertEqual(self.regions({"AWS_DEFAULT_REGION": "ap-south-1"}), ["ap-south-1"])
        self.assertEqual(self.regions({"AWS_REGION": "eu-west-1"}, regions="ca-central-1,eu-north-1"),
                         ["ca-central-1", "eu-north-1"])
        self.assertEqual(self.regions({}, profile="audit"), ["us-west-2"])
        self.assertIn(["aws", "configure", "get", "region", "--profile", "audit"], self.runner.argvs)
        self.assertEqual(self.regions({}, configured=""), ["us-east-1"])

    def test_replay_ignores_this_machines_environment(self):
        with mock.patch.dict(os.environ, {"AWS_REGION": "eu-west-1"}):
            inv = run_collectors(collector_args(aws=True, replay=INFRA))["aws"]
        self.assertEqual(inv["errors"], [])
        self.assertTrue(any("--region us-east-1" in c for c in inv["commands"]))


class AzureFrontDoor(unittest.TestCase):
    """Front Door key exchange is read from tlsSettings.serverTlsGroupPolicy / serverTlsGroups, nothing else."""

    def kex(self, tls):
        dom = {"hostName": "shop.acme-corp.invalid", "tlsSettings": tls}
        r = FakeRunner([(["az", "account", "show"], 0, {"id": "sub-1"}, ""),
                        (["az", "afd", "profile", "list"], 0, [{"name": "fd-prod", "resourceGroup": "rg-pqc-pilot"}], ""),
                        (["az", "afd", "custom-domain", "list"], 0, [dom], "")])
        found = [f for f in run_collectors(collector_args(azure=True), r)["azure"]["findings"]
                 if f["rule_id"] == "AZURE-AFD-KEX"]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_unreadable_policy_is_unknown(self):
        secret = {"id": "/subscriptions/sub-1/resourceGroups/rg-pqc-pilot/providers/Microsoft.Cdn/profiles/fd-prod/"
                        "secrets/mlkem-postquantum-cert"}
        for tls in ({"certificateType": "CustomerCertificate", "minimumTlsVersion": "TLS12", "secret": secret},
                    {"certificateType": "ManagedCertificate", "cipherSuiteSetType": "TLS12_2023"},
                    {"cipherSuiteSetType": "Customized",
                     "customizedCipherSuiteSet": {"cipherSuiteSetForTls13": ["TLS_AES_256_GCM_SHA384"]}},
                    {"serverTlsGroupPolicy": "Future2027"},
                    {"serverTlsGroupPolicy": "Custom", "serverTlsGroups": []}):
            with self.subTest(tls=tls):
                f = self.kex(tls)
                self.assertEqual(f["status"], "unknown")
                self.assertFalse(f["nist_pq_safe"])

    def test_group_policies(self):
        cases = {("Standard", ()): "pq-safe-not-cnsa", ("Enhanced", ()): "pq-safe-not-cnsa",
                 ("Custom", ("SecP384r1MLKEM1024", "secp384r1")): "pq-safe",
                 ("Custom", ("X25519", "prime256v1")): "quantum-vulnerable"}
        for (pol, groups), status in cases.items():
            tls = {"serverTlsGroupPolicy": pol, "serverTlsGroups": list(groups)}
            with self.subTest(pol=pol, groups=groups):
                self.assertEqual(self.kex(tls)["status"], status)


class K8sNamespaces(unittest.TestCase):
    def run_k8s(self, namespaces):
        r = FakeRunner([(["kubectl", "--context", "prod", "config"], 0, "https://k8s.acme-corp.invalid:6443", "")])
        return r, run_collectors(collector_args(k8s=True, kube_context="prod", namespace=namespaces), r)["k8s"]

    def test_istio_respects_namespace_limit(self):
        r, inv = self.run_k8s(["shop"])
        self.assertEqual([a for a in r.argvs if "istio-system" in a or "-A" in a], [])
        self.assertTrue(any("istio-system" in n for n in inv["notes"]), inv["notes"])
        r, inv = self.run_k8s(["shop", "istio-system"])
        self.assertIn(["kubectl", "--context", "prod", "get", "configmap", "istio", "-n", "istio-system", "-o", "json"],
                      r.argvs)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAS_PQ_OPENSSL, "needs OpenSSL >= 3.5 for ML-KEM / ML-DSA")
class LiveLocalProbe(unittest.TestCase):
    """Real handshakes against a throwaway local `openssl s_server` (127.0.0.1 only)."""

    def test_cnsa2_server(self):
        d = tempfile.mkdtemp(prefix="pqc-live-")
        port = _free_port()
        exe = os.environ.get("PQC_OPENSSL") or "openssl"
        try:
            openssl("req", "-x509", "-newkey", "ML-DSA-87", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "2",
                    "-subj", "/CN=pqc-live.test", cwd=d)
            srv = subprocess.Popen([exe, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", "c.pem", "-key", "k.pem",
                                    "-tls1_3", "-groups", "SecP384r1MLKEM1024", "-naccept", "20", "-quiet"],
                                   cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    with socket.socket() as s:
                        if s.connect_ex(("127.0.0.1", port)) == 0:
                            break
                    time.sleep(0.1)
                inv = probe_all([target(f"127.0.0.1:{port}")], [], timeout=5, runner=Runner())
            finally:
                srv.kill()
                srv.wait(timeout=5)
            st = {(f["rule_id"], f["status"]) for f in inv["findings"]}
            self.assertIn(("PROBE-TLS-KEX", "pq-safe"), st, inv["findings"])
            certs = [f for f in inv["findings"] if f["rule_id"] in ("PROBE-TLS-CERT", "PROBE-TLS-CA")]
            self.assertTrue(certs and all(f["algorithm"] == "ML-DSA-87" and f["status"] == "pq-safe" for f in certs))
            self.assertFalse(any(f["rule_id"].startswith("PROBE-TLS-PROTOCOL") for f in inv["findings"]))
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

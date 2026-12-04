#!/usr/bin/env python3
"""Build the fictional cloud audit examples: Acme Payments (AWS), Acme Health (GCP + GKE), Acme Logistics (Azure).

Everything they contain is made up. The companies are fictional and unrelated to AWS, Microsoft or Google. Hosts
use the reserved example.com / example.net / example.org domains, addresses come from the RFC 5737 documentation
ranges, the AWS account is AWS's documentation account 111122223333, and Azure and GCP ids are placeholders.
No real cloud account, CLI or network was involved. The fake cloud answers below are not a statement about how any
real cloud service behaves.

    python3 examples/synthetic/build.py                  render all three reports from examples/<name>/inputs
    python3 examples/synthetic/build.py acme-health      render one
    python3 examples/synthetic/build.py --record         rebuild inputs/replay/*.json from the estates below
                                                         (new throwaway certificates; needs OpenSSL 3.4 or later)

How a replay is made: the engine's own collectors and TLS probe run against FakeCloud, which answers their
read-only CLI calls (aws, gcloud, kubectl, az, openssl s_client) from the estate defined here instead of
running them. Each question and answer is saved in the engine's replay format, so `pqc.py infra --replay` and
`pqc.py probe --replay` repeat the audit offline. Each example's README lists those commands.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "skills" / "pqc-audit" / "scripts"
PQC = ENGINE / "pqc.py"
EXAMPLES = ROOT / "examples"
AS_OF = "2026-12-03"           # the assessment date on every report
RECORDED_ON = "2026-12-01"     # the day the fake estate "was recorded": certificate expiry is judged on it

Answer = Tuple[int, Any, str]  # rc, stdout (text, or a JSON value), stderr


# ------------------------------------------------------------------------------------------------ fake cloud
def _engine():
    if str(ENGINE) not in sys.path:
        sys.path.insert(0, str(ENGINE))
    from pqcaudit.infra import base, k8s, run_collectors
    from pqcaudit.infra.probe import probe_all, targets_from_args
    return base, k8s, run_collectors, probe_all, targets_from_args


def make_fake_cloud(answer: Callable[[List[str]], Answer]):
    base = _engine()[0]

    class FakeCloud(base.Runner):
        """Answers each command from the estate instead of running it, and keeps every question and answer."""

        def __init__(self) -> None:
            super().__init__(timeout=5)
            self.calls: Dict[str, Dict[str, Dict[str, Any]]] = {}
            self.lock = threading.Lock()

        def have(self, tool: str) -> bool:
            return True

        def fact(self, key, fn, collector="misc"):
            raise RuntimeError(f"the fake cloud has no host facts ({key})")

        def run(self, argv, timeout=None, collector="misc"):
            argv = list(argv)
            rc, out, err = answer(argv)
            e: Dict[str, Any] = {"argv": argv, "rc": rc}
            if isinstance(out, (dict, list)):
                e["stdout_json"], text = out, json.dumps(out)
            else:
                e["stdout"], text = out, out
            e["stderr"] = err
            with self.lock:
                self.log.append((collector, " ".join(argv)[:300]))
                self.calls.setdefault(collector, {})[self._key(argv)] = e
            return base.Result(rc, text, err)

        def write(self, collector: str, path: Path) -> None:
            data = {"collector": collector, "recorded_on": RECORDED_ON,
                    "note": "Synthetic CLI answers for a fictional company (examples/synthetic/build.py)",
                    "commands": list(self.calls.get(collector, {}).values())}
            path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")

    return FakeCloud()


def strip(argv: List[str], *flags: str) -> Tuple[List[str], Dict[str, str]]:
    """argv minus `--flag value` pairs (returned separately) and a trailing --output/--format json."""
    rest, vals, i = [], {}, 0
    while i < len(argv):
        if argv[i] in flags:
            vals[argv[i]] = argv[i + 1]
            i += 2
            continue
        rest.append(argv[i])
        i += 1
    if rest[-2:] in (["--output", "json"], ["--format", "json"]):
        rest = rest[:-2]
    return rest, vals


def lookup(estate: Dict[str, Any], key: str) -> Answer:
    if key not in estate:
        raise KeyError(f"the fake estate has no answer for: {key}")
    v = estate[key]
    return v if isinstance(v, tuple) else (0, v, "")


def not_found(msg: str) -> Answer:
    return 1, "", msg + "\n"


# ------------------------------------------------------------------------------------------------ certificates
class Certs:
    """Throwaway CAs and leaf certificates with fixed validity. Private keys stay in a temp dir that is deleted."""

    CNF = ("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\n"
           "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")

    def __init__(self) -> None:
        self.d = Path(tempfile.mkdtemp(prefix="pqc-synthetic-"))
        (self.d / "ca.cnf").write_text(self.CNF)
        self.meta: Dict[str, Dict[str, str]] = {}
        self.serial = 0x1000

    def close(self) -> None:
        shutil.rmtree(self.d, ignore_errors=True)

    def _ossl(self, *args: str) -> None:
        subprocess.run(["openssl", *args], cwd=self.d, check=True, capture_output=True)

    @staticmethod
    def _key(spec: str) -> List[str]:
        return ["-newkey", spec] if spec.startswith("rsa:") else ["-newkey", "ec", "-pkeyopt",
                                                                  f"ec_paramgen_curve:{spec[3:]}"]

    @staticmethod
    def _t(day: str) -> str:
        return day.replace("-", "") + "000000Z"

    def make(self, name: str, spec: str, cn: str, start: str, end: str, issuer: Optional[str] = None,
             sans: Tuple[str, ...] = (), ca: bool = False) -> None:
        signer = spec if issuer is None else self.meta[issuer]["spec"]
        digest = "-sha384" if signer == "ec:P-384" else "-sha256"
        if issuer is None:   # self-signed: a root, or a private CA
            self._ossl("req", "-x509", "-config", "ca.cnf", "-extensions", "v3_ca", *self._key(spec), "-nodes",
                       "-keyout", f"{name}.key", "-out", f"{name}.crt", "-subj", f"/CN={cn}",
                       "-not_before", self._t(start), "-not_after", self._t(end), digest)
        else:
            self.serial += 1
            self._ossl("req", "-new", "-config", "ca.cnf", *self._key(spec), "-nodes", "-keyout", f"{name}.key",
                       "-out", f"{name}.csr", "-subj", f"/CN={cn}")
            ext = ("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" if ca else
                   "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature" +
                   (",keyEncipherment" if spec.startswith("rsa") else "") + "\nextendedKeyUsage=serverAuth\n" +
                   ("subjectAltName=" + ",".join(("IP:" if s[0].isdigit() else "DNS:") + s for s in sans) + "\n"
                    if sans else ""))
            (self.d / f"{name}.ext").write_text(ext)
            self._ossl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.key",
                       "-set_serial", hex(self.serial), "-out", f"{name}.crt", "-not_before", self._t(start),
                       "-not_after", self._t(end), "-extfile", f"{name}.ext", digest)
        if not ca:
            (self.d / f"{name}.key").unlink()   # a leaf key is never used again; CA keys go when close() runs
        self.meta[name] = {"spec": spec, "cn": cn, "start": start, "end": end, "issuer": issuer or name,
                           "signer": signer, "digest": digest}

    def pem(self, *names: str) -> str:
        return "".join((self.d / f"{n}.crt").read_text() for n in names)

    def der_b64(self, name: str) -> str:
        self._ossl("x509", "-in", f"{name}.crt", "-outform", "DER", "-out", f"{name}.der")
        return base64.b64encode((self.d / f"{name}.der").read_bytes()).decode()


def public_cas(c: Certs) -> None:
    """Fictional public CAs shared by the three companies' internet-facing certificates."""
    c.make("root-r1", "rsa:4096", "Example Root CA R1", "2021-01-01", "2041-01-01", ca=True)
    c.make("rsa-ca", "rsa:2048", "Example Public RSA CA 2", "2024-03-13", "2027-03-12", issuer="root-r1", ca=True)
    c.make("root-e1", "ec:P-384", "Example Root CA E1", "2021-01-01", "2041-01-01", ca=True)
    c.make("ecc-ca", "ec:P-384", "Example Public ECC CA 1", "2024-03-13", "2027-03-12", issuer="root-e1", ca=True)


LEAF = ("2026-09-15", "2027-04-03")   # 200 days, the 2026 public-TLS maximum


# ------------------------------------------------------------------------------------------------ TLS probe
OPENSSL_VERSION = "OpenSSL 3.6.0 1 Oct 2025 (Library: OpenSSL 3.6.0 1 Oct 2025)\n"
PQ = ["SecP384r1MLKEM1024", "MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768"]
CLASSICAL = {"X25519", "secp256r1", "secp384r1", "secp521r1", "x448", "ffdhe2048", "ffdhe3072"}
ERR = "40A7C2F801000000:error:"
ALERT_40 = (f"{ERR}0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:"
            f"SSL alert number 40\n{ERR}0A000197:SSL routines:SSL_shutdown:shutdown while in init:ssl/ssl_lib.c:2804:\n")
ALERT_70 = (f"{ERR}0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:918:"
            f"SSL alert number 70\n{ERR}0A000197:SSL routines:SSL_shutdown:shutdown while in init:ssl/ssl_lib.c:2804:\n")
TIMED_OUT = (f"{ERR}8000003C:system library:BIO_connect:Operation timed out:crypto/bio/bio_sock2.c:178:calling "
             f"connect()\n{ERR}10000067:BIO routines:BIO_connect:connect error:crypto/bio/bio_sock2.c:180:\n"
             "connect:errno=60\n")
CIPHER = {"TLSv1.3": "TLS_AES_256_GCM_SHA384", "TLSv1.2": "ECDHE-{k}-AES128-GCM-SHA256", "TLSv1.1": "ECDHE-{k}-AES128-SHA",
          "TLSv1": "ECDHE-{k}-AES128-SHA"}


def endpoint(ip: str, chain: Tuple[str, ...], versions: Tuple[str, ...] = ("TLSv1.3", "TLSv1.2"),
             pq: Tuple[str, ...] = (), classical: bool = True) -> Dict[str, Any]:
    """How a fake TLS endpoint behaves: the versions and groups it accepts and the chain it serves."""
    return {"ip": ip, "chain": chain, "versions": versions, "pq": pq, "classical": classical}


def unreachable(ip: str) -> Dict[str, Any]:
    return {"ip": ip, "unreachable": True}


def _date(day: str) -> str:
    d = datetime.strptime(day, "%Y-%m-%d")
    return f"{d:%b} {d.day:>2} 00:00:00 {d.year} GMT"


def _sigtype(spec: str) -> str:
    return {"ec:P-256": "ecdsa_secp256r1_sha256", "ec:P-384": "ecdsa_secp384r1_sha384"}.get(spec, "rsa_pss_rsae_sha256")


def probe_answerer(certs: Certs, endpoints: Dict[str, Dict[str, Any]]) -> Callable[[List[str]], Answer]:
    def answer(argv: List[str]) -> Answer:
        if argv[1:] == ["version"]:
            return 0, OPENSSL_VERSION, ""
        i = argv.index("-connect")
        host = argv[i + 1].rsplit(":", 1)[0].strip("[]")
        b = endpoints[host]
        conn = f"Connecting to {b['ip']}\n"
        if b.get("unreachable"):
            return 1, "", conn + TIMED_OUT
        flags = argv[i + 2:]
        asked = [v for f, v in (("-tls1_3", "TLSv1.3"), ("-tls1_2", "TLSv1.2"), ("-tls1_1", "TLSv1.1"),
                                ("-tls1", "TLSv1")) if f in flags]
        ver = asked[0] if asked else b["versions"][0]
        if ver not in b["versions"]:
            return 1, "", conn + ALERT_70
        offered = flags[flags.index("-groups") + 1].split(":") if "-groups" in flags else PQ + sorted(CLASSICAL)
        group = None
        if ver == "TLSv1.3":
            pq_ok = [g for g in b["pq"] if g in offered]
            if pq_ok:
                group = pq_ok[0]
            elif b["classical"] and CLASSICAL & set(offered):
                group = "X25519"
            else:
                return 1, "", conn + ALERT_40
        leaf = certs.meta[b["chain"][0]]
        kind = "RSA" if leaf["spec"].startswith("rsa") else "ECDSA"
        cipher = CIPHER[ver].format(k=kind)
        sig = _sigtype(leaf["spec"])
        verify = f"depth=0 CN={leaf['cn']}\nverify return:1\n"
        if "-brief" in flags:
            lines = [conn.rstrip(), "CONNECTION ESTABLISHED", f"Protocol version: {ver}", f"Ciphersuite: {cipher}",
                     f"Peer certificate: CN={leaf['cn']}"]
            if ver in ("TLSv1.3", "TLSv1.2"):
                lines += ["Hash used: SHA256", f"Signature type: {sig}"]
            lines.append("Verification: OK")
            lines.append(f"Negotiated TLS1.3 group: {group}" if group and group != "X25519"
                         else "Peer Temp Key: X25519, 253 bits")
            return 0, "", "\n".join(lines) + "\nDONE\n"
        out = ["CONNECTED(00000003)", "---", "Certificate chain"]
        for n, name in enumerate(b["chain"]):
            m = certs.meta[name]
            key = f"RSA, {m['spec'][4:]} (bit)" if m["spec"].startswith("rsa") else \
                f"EC, ({'prime256v1' if m['spec'] == 'ec:P-256' else 'secp384r1'})"
            bits = m["digest"][-3:]
            alg = f"ecdsa-with-SHA{bits}" if m["signer"].startswith("ec") else f"sha{bits}WithRSAEncryption"
            out += [f" {n} s:CN={m['cn']}", f"   i:CN={certs.meta[m['issuer']]['cn']}",
                    f"   a:PKEY: {key}; sigalg: {alg}",
                    f"   v:NotBefore: {_date(m['start'])}; NotAfter: {_date(m['end'])}", certs.pem(name).rstrip()]
        out += ["---", "Server certificate", f"subject=CN={leaf['cn']}",
                f"issuer=CN={certs.meta[leaf['issuer']]['cn']}", "---", "No client certificate CA names sent",
                "Peer signing digest: SHA256", f"Peer signature type: {sig}"]
        out += [f"Negotiated TLS1.3 group: {group}"] if group else ["Server Temp Key: X25519, 253 bits"]
        out += ["---", "SSL handshake has read 4127 bytes and written 1598 bytes", "Verification: OK", "---",
                f"New, {ver}, Cipher is {cipher}", f"Protocol: {ver}",
                f"Server public key is {leaf['spec'][4:] if kind == 'RSA' else leaf['spec'][-3:]} bit"]
        out += ["This TLS version forbids renegotiation."] if ver == "TLSv1.3" else ["Secure Renegotiation IS supported"]
        out += ["Compression: NONE", "Expansion: NONE", "No ALPN negotiated", "Verify return code: 0 (ok)", "---"]
        return 0, "\n".join(out) + "\n", conn + verify + "DONE\n"

    return answer


# ------------------------------------------------------------------------------------------------ fake values
def uid(n: int) -> str:
    """A UUID-shaped placeholder: 0000000n-0000-4000-8000-00000000000n."""
    return f"{n:08x}-0000-4000-8000-{n:012x}"


def b64url(n: int, seed: str) -> str:
    """`n` deterministic filler bytes, base64url: stands in for a public key value nobody checks."""
    out, h = b"", seed.encode()
    while len(out) < n:
        h = hashlib.sha256(h).digest()
        out += h
    data = bytes([out[0] | 0x80]) + out[1:n]
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# ================================================================================================ Acme Payments
ACCOUNT = "111122223333"
REGION = "us-east-1"
ACM_TYPES = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"


def payments(c: Certs) -> Dict[str, Any]:
    for name, spec, cn, issuer in (("pay-checkout", "ec:P-256", "checkout.payments.example.com", "ecc-ca"),
                                   ("pay-merchants", "rsa:2048", "merchants.payments.example.com", "rsa-ca"),
                                   ("pay-settlement", "rsa:2048", "settlement.payments.example.com", "rsa-ca"),
                                   ("pay-api", "rsa:2048", "api.payments.example.com", "rsa-ca")):
        c.make(name, spec, cn, *LEAF, issuer=issuer, sans=(cn,))
    arn = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}"
    lbs = [  # name, type, scheme, dns, listeners
        ("checkout-public", "app", "internet-facing", "checkout-public-1234567890.us-east-1.elb.example.com",
         [(80, "HTTP", None), (443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")]),
        ("merchant-portal", "app", "internet-facing", "merchant-portal-2345678901.us-east-1.elb.example.com",
         [(443, "HTTPS", "ELBSecurityPolicy-TLS13-1-0-2021-06")]),
        ("partner-settlement", "net", "internet-facing", "partner-settlement-3456789012.elb.us-east-1.example.com",
         [(443, "TLS", "ELBSecurityPolicy-2016-08")]),
        ("ledger-internal", "app", "internal", "internal-ledger-internal-4567890123.us-east-1.elb.example.com",
         [(443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-2021-06")]),
    ]
    e: Dict[str, Any] = {
        "sts get-caller-identity": {"UserId": "AROAEXAMPLEAUDITROLE01:pqc-audit", "Account": ACCOUNT,
                                    "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/pqc-audit-readonly/pqc-audit"},
        "cloudfront list-distributions": {"DistributionList": {"Marker": "", "MaxItems": 100, "IsTruncated": False,
                                                               "Quantity": 0}},
        f"elbv2 describe-load-balancers @{REGION}": {"LoadBalancers": [
            {"LoadBalancerArn": f"{arn}:loadbalancer/{t}/{n}/{i:016x}", "LoadBalancerName": n, "Type":
             "application" if t == "app" else "network", "Scheme": s, "DNSName": dns, "State": {"Code": "active"}}
            for i, (n, t, s, dns, _) in enumerate(lbs, 1)]},
        f"apigateway get-domain-names @{REGION}": {"items": [
            {"domainName": "api.payments.example.com", "securityPolicy": "TLS_1_2",
             "endpointConfiguration": {"types": ["REGIONAL"]}, "domainNameStatus": "AVAILABLE",
             "regionalCertificateArn": f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{uid(4)}"}]},
        f"apigatewayv2 get-domain-names @{REGION}": {"Items": []},
    }
    # the ACM certificate (below) each TLS listener serves
    listener_cert = {n: f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{uid(c)}"
                     for n, c in (("checkout-public", 1), ("merchant-portal", 2), ("partner-settlement", 3))}
    for i, (n, t, _s, _dns, listeners) in enumerate(lbs, 1):
        lb_arn = f"{arn}:loadbalancer/{t}/{n}/{i:016x}"
        e[f"elbv2 describe-listeners --load-balancer-arn {lb_arn} @{REGION}"] = {"Listeners": [
            {"ListenerArn": f"{arn}:listener/{t}/{n}/{i:016x}/{port:016x}", "LoadBalancerArn": lb_arn, "Port": port,
             "Protocol": proto, **({"SslPolicy": pol} if pol else {}),
             **({"Certificates": [{"CertificateArn": listener_cert[n]}]} if pol and n in listener_cert else {})}
            for port, proto, pol in listeners]}
    certs = [(1, "checkout.payments.example.com", "EC-prime256v1", "AMAZON_ISSUED"),
             (2, "merchants.payments.example.com", "RSA-2048", "AMAZON_ISSUED"),
             (3, "settlement.payments.example.com", "RSA-2048", "IMPORTED"),
             (4, "api.payments.example.com", "RSA-2048", "AMAZON_ISSUED")]
    e[f"acm list-certificates --includes keyTypes={ACM_TYPES} @{REGION}"] = {"CertificateSummaryList": [
        {"CertificateArn": f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{uid(n)}", "DomainName": d,
         "KeyAlgorithm": k, "Type": t, "Status": "ISSUED", "InUse": True, "RenewalEligibility": "ELIGIBLE",
         "NotBefore": "2026-09-15T00:00:00+00:00", "NotAfter": "2027-04-03T00:00:00+00:00"} for n, d, k, t in certs]}
    e[f"acm-pca list-certificate-authorities @{REGION}"] = {"CertificateAuthorities": [
        {"Arn": f"arn:aws:acm-pca:{REGION}:{ACCOUNT}:certificate-authority/{uid(0x21)}", "Type": "ROOT",
         "Status": "ACTIVE", "UsageMode": "GENERAL_PURPOSE", "CertificateAuthorityConfiguration": {
             "KeyAlgorithm": "EC_prime256v1", "SigningAlgorithm": "SHA256WITHECDSA",
             "Subject": {"CommonName": "Acme Payments Terminal Root CA", "Organization": "Acme Payments (example)"}},
         "NotBefore": "2019-03-01T00:00:00+00:00", "NotAfter": "2039-03-01T00:00:00+00:00"},
        {"Arn": f"arn:aws:acm-pca:{REGION}:{ACCOUNT}:certificate-authority/{uid(0x22)}", "Type": "SUBORDINATE",
         "Status": "ACTIVE", "UsageMode": "SHORT_LIVED_CERTIFICATE", "CertificateAuthorityConfiguration": {
             "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
             "Subject": {"CommonName": "Acme Payments Service Mesh CA", "Organization": "Acme Payments (example)"}},
         "NotBefore": "2025-01-15T00:00:00+00:00", "NotAfter": "2030-01-15T00:00:00+00:00"}]}
    keys = [(0x31, "RSA_3072", "SIGN_VERIFY", "CUSTOMER", "Signs merchant webhook payloads"),
            (0x32, "ECC_NIST_P256", "SIGN_VERIFY", "CUSTOMER", "Signs checkout session tokens (ES256)"),
            (0x33, "RSA_4096", "ENCRYPT_DECRYPT", "CUSTOMER", "Decrypts chargeback files from acquiring banks"),
            (0x34, "ECC_NIST_EDWARDS25519", "SIGN_VERIFY", "CUSTOMER", "Signs release artifacts"),
            (0x35, "ML_DSA_65", "SIGN_VERIFY", "CUSTOMER", "Receipt signing pilot (ML-DSA-65)"),
            (0x36, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "CUSTOMER", "Card vault data keys"),
            (0x37, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "AWS", "Default key that protects RDS")]
    e[f"kms list-keys @{REGION}"] = {"Keys": [
        {"KeyId": uid(n), "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{uid(n)}"} for n, *_ in keys]}
    for n, spec, usage, mgr, desc in keys:
        e[f"kms describe-key --key-id {uid(n)} @{REGION}"] = {"KeyMetadata": {
            "AWSAccountId": ACCOUNT, "KeyId": uid(n), "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{uid(n)}",
            "Enabled": True, "Description": desc, "KeyUsage": usage, "KeyState": "Enabled", "Origin": "AWS_KMS",
            "KeyManager": mgr, "KeySpec": spec, "CustomerMasterKeySpec": spec, "MultiRegion": False}}
    e[f"rds describe-db-instances @{REGION}"] = {"DBInstances": [
        {"DBInstanceIdentifier": "ledger-db", "Engine": "postgres", "EngineVersion": "16.4",
         "CACertificateIdentifier": "rds-ca-rsa2048-g1", "PubliclyAccessible": False,
         "Endpoint": {"Address": "ledger-db.c0example0.us-east-1.rds.example.com", "Port": 5432}},
        {"DBInstanceIdentifier": "reporting-db", "Engine": "postgres", "EngineVersion": "16.4",
         "CACertificateIdentifier": "rds-ca-ecc384-g1", "PubliclyAccessible": False,
         "Endpoint": {"Address": "reporting-db.c0example0.us-east-1.rds.example.com", "Port": 5432}}]}
    e[f"ec2 describe-key-pairs @{REGION}"] = {"KeyPairs": [
        {"KeyPairId": "key-0example00000001", "KeyName": "bastion-2019", "KeyType": "rsa"},
        {"KeyPairId": "key-0example00000002", "KeyName": "ops-break-glass", "KeyType": "ed25519"}]}

    def answer(argv: List[str]) -> Answer:
        rest, vals = strip(argv[1:], "--region")
        return lookup(e, " ".join(rest) + (f" @{vals['--region']}" if "--region" in vals else ""))

    endpoints = {
        "checkout-public-1234567890.us-east-1.elb.example.com": endpoint(
            "192.0.2.10", ("pay-checkout", "ecc-ca"), pq=("X25519MLKEM768", "SecP256r1MLKEM768")),
        "merchant-portal-2345678901.us-east-1.elb.example.com": endpoint(
            "192.0.2.20", ("pay-merchants", "rsa-ca"), versions=("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1")),
        "partner-settlement-3456789012.elb.us-east-1.example.com": endpoint(
            "192.0.2.30", ("pay-settlement", "rsa-ca"), versions=("TLSv1.2", "TLSv1.1", "TLSv1")),
        "internal-ledger-internal-4567890123.us-east-1.elb.example.com": unreachable("192.0.2.40"),
        "api.payments.example.com": endpoint("192.0.2.50", ("pay-api", "rsa-ca")),
    }
    return {"answers": {"aws": answer}, "endpoints": endpoints, "args": dict(aws=True, regions=REGION)}


# ================================================================================================ Acme Health
PROJECT = "acme-health-example"
KUBE = f"gke_{PROJECT}_us-central1_clinical-prod"


def health(c: Certs) -> Dict[str, Any]:
    c.make("health-ca", "rsa:2048", "Acme Health Internal CA", "2025-01-01", "2035-01-01", ca=True)
    c.make("gke-ca", "rsa:2048", "Example GKE Cluster CA", "2025-01-01", "2030-01-01", ca=True)
    c.make("sql-ca-rsa", "rsa:2048", "Example Cloud SQL Server CA", "2025-03-01", "2035-03-01", ca=True)
    c.make("sql-ca-ecc", "ec:P-384", "Example Cloud SQL Server CA (ECC)", "2025-03-01", "2035-03-01", ca=True)
    for name, spec, cn, issuer in (("hl-portal", "ec:P-256", "portal.health.example.org", "ecc-ca"),
                                   ("hl-fhir", "rsa:2048", "fhir.health.example.org", "rsa-ca"),
                                   ("hl-lab", "rsa:2048", "lab-results.health.example.org", "rsa-ca"),
                                   ("hl-ehr", "rsa:2048", "ehr.internal.health.example.org", "health-ca"),
                                   ("hl-app", "rsa:2048", "app.health.example.org", "rsa-ca"),
                                   ("hl-fhir-int", "ec:P-256", "fhir-int.health.example.org", "health-ca")):
        c.make(name, spec, cn, *LEAF, issuer=issuer, sans=(cn,))
    c.make("hl-apiserver", "rsa:2048", "kube-apiserver", "2025-01-01", "2027-01-01", issuer="gke-ca",
           sans=("kubernetes.default.svc", "203.0.113.20"))
    g = f"https://www.googleapis.example.com/compute/v1/projects/{PROJECT}"   # selfLink-style, under example.com

    def cert(name, kind, leaf, issuer, domains):
        return {"name": name, "type": kind, "certificate": c.pem(leaf, issuer), "subjectAlternativeNames": domains,
                "expireTime": "2027-04-03T00:00:00.000-00:00", "selfLink": f"{g}/global/sslCertificates/{name}",
                **({"managed": {"domains": domains, "status": "ACTIVE"}} if kind == "MANAGED" else {})}

    gcp: Dict[str, Any] = {
        "compute ssl-policies list": [
            {"name": "clinical-modern", "profile": "MODERN", "minTlsVersion": "TLS_1_2",
             "selfLink": f"{g}/global/sslPolicies/clinical-modern"},
            {"name": "lab-legacy", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0",
             "selfLink": f"{g}/global/sslPolicies/lab-legacy"}],
        "compute ssl-certificates list": [
            cert("portal-cert", "MANAGED", "hl-portal", "ecc-ca", ["portal.health.example.org"]),
            cert("fhir-cert", "SELF_MANAGED", "hl-fhir", "rsa-ca", ["fhir.health.example.org"]),
            cert("lab-cert", "SELF_MANAGED", "hl-lab", "rsa-ca", ["lab-results.health.example.org"]),
            cert("ehr-internal-cert", "SELF_MANAGED", "hl-ehr", "health-ca", ["ehr.internal.health.example.org"])],
        "compute forwarding-rules list": [
            {"name": "portal-https", "IPAddress": "203.0.113.10", "IPProtocol": "TCP", "portRange": "443-443",
             "loadBalancingScheme": "EXTERNAL_MANAGED", "target": f"{g}/global/targetHttpsProxies/portal-proxy"},
            {"name": "fhir-https", "IPAddress": "203.0.113.11", "IPProtocol": "TCP", "portRange": "443-443",
             "loadBalancingScheme": "EXTERNAL_MANAGED", "target": f"{g}/global/targetHttpsProxies/fhir-proxy"},
            {"name": "lab-tls", "IPAddress": "203.0.113.12", "IPProtocol": "TCP", "portRange": "443-443",
             "loadBalancingScheme": "EXTERNAL", "target": f"{g}/global/targetSslProxies/lab-proxy"},
            {"name": "ehr-ilb", "IPAddress": "10.20.0.15", "IPProtocol": "TCP", "portRange": "443-443",
             "loadBalancingScheme": "INTERNAL_MANAGED",
             "target": f"{g}/regions/us-central1/targetHttpsProxies/ehr-internal-proxy"}],
        "compute target-https-proxies list": [
            {"name": "portal-proxy", "sslPolicy": f"{g}/global/sslPolicies/clinical-modern",
             "sslCertificates": [f"{g}/global/sslCertificates/portal-cert"]},
            {"name": "fhir-proxy", "sslCertificates": [f"{g}/global/sslCertificates/fhir-cert"]},
            {"name": "ehr-internal-proxy", "sslPolicy": f"{g}/global/sslPolicies/clinical-modern",
             "sslCertificates": [f"{g}/global/sslCertificates/ehr-internal-cert"]}],
        "compute target-ssl-proxies list": [
            {"name": "lab-proxy", "sslPolicy": f"{g}/global/sslPolicies/lab-legacy",
             "sslCertificates": [f"{g}/global/sslCertificates/lab-cert"]}],
        "sql instances list": [
            {"name": "ehr-primary", "databaseVersion": "POSTGRES_16", "region": "us-central1",
             "settings": {"ipConfiguration": {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY",
                                              "privateNetwork": f"projects/{PROJECT}/global/networks/clinical-vpc"}},
             "serverCaCert": {"cert": c.pem("sql-ca-rsa"), "commonName": "Example Cloud SQL Server CA"}},
            {"name": "research-replica", "databaseVersion": "POSTGRES_16", "region": "us-central1",
             "settings": {"ipConfiguration": {"ipv4Enabled": True, "sslMode": "ENCRYPTED_ONLY",
                                              "authorizedNetworks": [{"name": "university-partner",
                                                                      "value": "198.51.100.0/24"}]}},
             "serverCaCert": {"cert": c.pem("sql-ca-ecc"), "commonName": "Example Cloud SQL Server CA (ECC)"}}],
    }
    keys = [("us", "clinical", "phi-field-wrap", "ASYMMETRIC_DECRYPT", "RSA_DECRYPT_OAEP_3072_SHA256", "HSM"),
            ("us", "clinical", "consent-signing", "ASYMMETRIC_SIGN", "EC_SIGN_ED25519", "SOFTWARE"),
            ("us", "labs", "result-signing", "ASYMMETRIC_SIGN", "EC_SIGN_P256_SHA256", "HSM"),
            ("us", "audit", "audit-log-signing", "ASYMMETRIC_SIGN", "PQ_SIGN_ML_DSA_65", "SOFTWARE"),
            ("us", "clinical", "backup-dek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "HSM")]
    full = [f"projects/{PROJECT}/locations/{loc}/keyRings/{ring}/cryptoKeys/{k}" for loc, ring, k, *_ in keys]
    gcp[f"asset search-all-resources --scope projects/{PROJECT} --asset-types cloudkms.googleapis.com/CryptoKey"] = [
        {"name": f"//cloudkms.googleapis.com/{f}", "assetType": "cloudkms.googleapis.com/CryptoKey",
         "project": f"projects/{PROJECT}", "location": "us", "displayName": f.rsplit("/", 1)[-1]} for f in full]
    for f, (_loc, _ring, _k, purpose, alg, prot) in zip(full, keys):
        gcp[f"kms keys describe {f}"] = {"name": f, "purpose": purpose, "createTime": "2025-02-10T09:00:00Z",
                                         "versionTemplate": {"algorithm": alg, "protectionLevel": prot}}

    from pqcaudit.infra.k8s import SECRET_JSONPATH

    def item(kind, ns, name, spec=None, **kw):
        return {"apiVersion": "v1", "kind": kind, "metadata": {"namespace": ns, "name": name, **kw.pop("md", {})},
                **({"spec": spec} if spec is not None else {}), **kw}

    k8s: Dict[str, Any] = {
        "config view --minify -o jsonpath={.clusters[0].cluster.server}": (0, "https://203.0.113.20", ""),
        f"get secrets -A --field-selector type=kubernetes.io/tls -o {SECRET_JSONPATH}": (0, "".join(
            f"{ns}\t{n}\t{base64.b64encode(c.pem(*chain).encode()).decode()}\n"
            for ns, n, chain in (("clinical", "portal-tls", ("hl-app", "rsa-ca")),
                                 ("fhir", "fhir-int-tls", ("hl-fhir-int", "health-ca")))), ""),
        "get ingresses -A -o json": {"items": [
            item("Ingress", "clinical", "portal", {"ingressClassName": "nginx", "tls": [
                {"hosts": ["app.health.example.org"], "secretName": "portal-tls"}]},
                md={"annotations": {"nginx.ingress.kubernetes.io/ssl-protocols": "TLSv1.2 TLSv1.3"}}),
            item("Ingress", "fhir", "fhir-internal", {"ingressClassName": "nginx-internal", "tls": [
                {"hosts": ["fhir-int.health.example.org"], "secretName": "fhir-int-tls"}]})]},
        "get gateways.gateway.networking.k8s.io -A -o json": not_found(
            'error: the server doesn\'t have a resource type "gateways"'),
        "get services -A -o json": {"items": [
            item("Service", "ingress-nginx", "ingress-nginx-controller",
                 {"type": "LoadBalancer", "ports": [{"name": "http", "port": 80}, {"name": "https", "port": 443}]},
                 status={"loadBalancer": {"ingress": [{"ip": "203.0.113.21"}]}}),
            item("Service", "clinical", "portal", {"type": "ClusterIP", "ports": [{"name": "http", "port": 8080}]})]},
        "get configmaps -A -l app.kubernetes.io/name=ingress-nginx -o json": {"items": [
            item("ConfigMap", "ingress-nginx", "ingress-nginx-controller",
                 data={"ssl-protocols": "TLSv1.2 TLSv1.3", "use-forwarded-headers": "true"})]},
        "get certificates.cert-manager.io -A -o json": {"items": [
            item("Certificate", "clinical", "portal", {"secretName": "portal-tls", "dnsNames": ["app.health.example.org"],
                                                       "issuerRef": {"name": "public-acme", "kind": "ClusterIssuer"}},
                 apiVersion="cert-manager.io/v1"),
            item("Certificate", "fhir", "fhir-internal", {
                "secretName": "fhir-int-tls", "dnsNames": ["fhir-int.health.example.org"],
                "privateKey": {"algorithm": "ECDSA", "size": 256},
                "issuerRef": {"name": "acme-health-internal-ca", "kind": "ClusterIssuer"}},
                apiVersion="cert-manager.io/v1")]},
        "get configmap istio -n istio-system -o json": not_found(
            'Error from server (NotFound): namespaces "istio-system" not found'),
    }

    def answer_gcp(argv: List[str]) -> Answer:
        rest, _ = strip(argv[1:], "--project")
        return lookup(gcp, " ".join(rest))

    def answer_k8s(argv: List[str]) -> Answer:
        assert argv[1:3] == ["--context", KUBE], argv
        return lookup(k8s, " ".join(argv[3:]))

    pq = ("X25519MLKEM768",)
    old = ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1")
    endpoints = {
        "203.0.113.10": endpoint("203.0.113.10", ("hl-portal", "ecc-ca"), pq=pq),
        "portal.health.example.org": endpoint("203.0.113.10", ("hl-portal", "ecc-ca"), pq=pq),
        "203.0.113.11": endpoint("203.0.113.11", ("hl-fhir", "rsa-ca"), versions=old, pq=pq),
        "fhir.health.example.org": endpoint("203.0.113.11", ("hl-fhir", "rsa-ca"), versions=old, pq=pq),
        "203.0.113.12": endpoint("203.0.113.12", ("hl-lab", "rsa-ca"), versions=old),
        "lab-results.health.example.org": endpoint("203.0.113.12", ("hl-lab", "rsa-ca"), versions=old),
        "ehr.internal.health.example.org": unreachable("10.20.0.15"),
        "203.0.113.20": endpoint("203.0.113.20", ("hl-apiserver", "gke-ca")),
        "203.0.113.21": endpoint("203.0.113.21", ("hl-app", "rsa-ca"), pq=pq),
        "app.health.example.org": endpoint("203.0.113.21", ("hl-app", "rsa-ca"), pq=pq),
        "fhir-int.health.example.org": unreachable("10.20.0.30"),
    }
    return {"answers": {"gcloud": answer_gcp, "kubectl": answer_k8s}, "endpoints": endpoints,
            "args": dict(gcp=True, k8s=True, gcp_project=PROJECT, kube_context=KUBE)}


# ================================================================================================ Acme Logistics
SUB = "00000000-0000-0000-0000-000000000001"
TENANT = "00000000-0000-0000-0000-0000000000aa"
VAULT = "https://kv-logistics-prod.vault.example.net"


def logistics(c: Certs) -> Dict[str, Any]:
    for name, spec, cn, issuer in (("lg-track", "rsa:2048", "track.logistics.example.net", "rsa-ca"),
                                   ("lg-edi", "rsa:2048", "edi.logistics.example.net", "rsa-ca"),
                                   ("lg-www", "ec:P-256", "www.logistics.example.net", "ecc-ca"),
                                   ("lg-shipper", "rsa:2048", "shipper.logistics.example.net", "rsa-ca")):
        c.make(name, spec, cn, *LEAF, issuer=issuer, sans=(cn,))
    rg = f"/subscriptions/{SUB}/resourceGroups"

    def gw(name, group, public, host, policy):
        fe = {"name": "frontend", **({"publicIPAddress": {"id": f"{rg}/{group}/providers/Microsoft.Network/"
                                                                 f"publicIPAddresses/pip-{name}"}}
                                     if public else {"privateIPAddress": "10.30.0.10"})}
        return {"name": name, "resourceGroup": group, "location": "eastus2",
                "id": f"{rg}/{group}/providers/Microsoft.Network/applicationGateways/{name}",
                "sku": {"name": "WAF_v2", "tier": "WAF_v2"}, "frontendIPConfigurations": [fe],
                "httpListeners": [{"name": "https", "protocol": "Https", "hostNames": [host]}],
                **({"sslPolicy": policy} if policy is not None else {})}

    keys = {"receipt-signing": {"kty": "EC-HSM", "crv": "P-256", "x": b64url(32, "rx"), "y": b64url(32, "ry"),
                                "key_ops": ["sign", "verify"]},
            "manifest-encryption": {"kty": "RSA-HSM", "n": b64url(256, "manifest"), "e": "AQAB",
                                    "key_ops": ["encrypt", "decrypt", "wrapKey", "unwrapKey"]},
            "customs-filing-signing": {"kty": "RSA", "n": b64url(384, "customs"), "e": "AQAB",
                                       "key_ops": ["sign", "verify"]}}
    vault_certs = {"edi-partner-mtls": "lg-edi", "shipper-portal-tls": "lg-shipper"}
    az: Dict[str, Any] = {
        "account show": {"id": SUB, "name": "Acme Logistics Production (example)", "tenantId": TENANT,
                         "state": "Enabled", "isDefault": True, "environmentName": "AzureCloud",
                         "user": {"name": "00000000-0000-0000-0000-0000000000b1", "type": "servicePrincipal"}},
        "network application-gateway list": [
            gw("agw-tracking", "rg-edge", True, "track.logistics.example.net",
               {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S"}),
            gw("agw-carrier-edi", "rg-partners", True, "edi.logistics.example.net",
               {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}),
            gw("agw-ops-internal", "rg-ops", False, "ops.internal.logistics.example.net",
               {"policyType": "CustomV2", "minProtocolVersion": "TLSv1_2",
                "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]})],
        "afd profile list": [{"name": "afd-logistics", "resourceGroup": "rg-edge", "location": "Global",
                              "sku": {"name": "Premium_AzureFrontDoor"}}],
        "afd custom-domain list --profile-name afd-logistics --resource-group rg-edge": [
            {"name": "www-logistics", "hostName": "www.logistics.example.net", "domainValidationState": "Approved",
             "tlsSettings": {"certificateType": "ManagedCertificate", "minimumTlsVersion": "TLS12",
                             "serverTlsGroupPolicy": "Standard"}},
            {"name": "shipper-portal", "hostName": "shipper.logistics.example.net", "domainValidationState": "Approved",
             "tlsSettings": {"certificateType": "CustomerCertificate", "minimumTlsVersion": "TLS12"}}],
        "keyvault list": [{"name": "kv-logistics-prod", "resourceGroup": "rg-security", "location": "eastus2",
                           "id": f"{rg}/rg-security/providers/Microsoft.KeyVault/vaults/kv-logistics-prod"}],
        "keyvault key list --vault-name kv-logistics-prod": [
            {"kid": f"{VAULT}/keys/{k}", "name": k, "attributes": {"enabled": True}} for k in keys],
        "keyvault certificate list --vault-name kv-logistics-prod": [
            {"id": f"{VAULT}/certificates/{n}", "name": n, "attributes": {"enabled": True}} for n in vault_certs],
        "storage account list": [
            {"name": "stlogisticsdocs", "resourceGroup": "rg-data", "kind": "StorageV2", "minimumTlsVersion": "TLS1_0",
             "publicNetworkAccess": "Enabled"},
            {"name": "stlogisticsarchive", "resourceGroup": "rg-data", "kind": "StorageV2",
             "minimumTlsVersion": "TLS1_2", "publicNetworkAccess": "Disabled"}],
        "sql server list": [
            {"name": "sql-shipments", "resourceGroup": "rg-data", "minimalTlsVersion": "1.2",
             "publicNetworkAccess": "Disabled", "fullyQualifiedDomainName": "sql-shipments.database.example.net"},
            {"name": "sql-legacy-billing", "resourceGroup": "rg-data", "minimalTlsVersion": "None",
             "publicNetworkAccess": "Enabled",
             "fullyQualifiedDomainName": "sql-legacy-billing.database.example.net"}],
    }
    for k, key in keys.items():
        az[f"keyvault key show --id {VAULT}/keys/{k}"] = {
            "key": {"kid": f"{VAULT}/keys/{k}/{'0' * 31}1", **key},
            "attributes": {"enabled": True, "created": "2024-05-02T10:00:00+00:00", "recoveryLevel": "Recoverable"}}
    for n, leaf in vault_certs.items():
        az[f"keyvault certificate show --id {VAULT}/certificates/{n}"] = {
            "id": f"{VAULT}/certificates/{n}", "name": n, "cer": c.der_b64(leaf),
            "policy": {"keyProperties": {"keyType": "RSA", "keySize": 2048, "exportable": False}},
            "attributes": {"enabled": True, "expires": "2027-04-03T00:00:00+00:00"}}

    def answer(argv: List[str]) -> Answer:
        rest, _ = strip(argv[1:])
        return lookup(az, " ".join(rest))

    pq = ("X25519MLKEM768", "SecP256r1MLKEM768")
    endpoints = {
        "track.logistics.example.net": endpoint("198.51.100.10", ("lg-track", "rsa-ca")),
        "edi.logistics.example.net": endpoint("198.51.100.20", ("lg-edi", "rsa-ca"),
                                              versions=("TLSv1.2", "TLSv1.1", "TLSv1")),
        "ops.internal.logistics.example.net": unreachable("10.30.0.10"),
        "www.logistics.example.net": endpoint("198.51.100.30", ("lg-www", "ecc-ca"), pq=pq),
        "shipper.logistics.example.net": endpoint("198.51.100.40", ("lg-shipper", "rsa-ca")),
    }
    return {"answers": {"az": answer}, "endpoints": endpoints, "args": dict(azure=True)}


# ================================================================================================ build
COMPANIES: Dict[str, Tuple[Callable[[Certs], Dict[str, Any]], str]] = {
    "acme-payments": (payments, "nist"),
    "acme-health": (health, "nist"),
    "acme-logistics": (logistics, "eo14412"),
}
# the infra flags for each example: the same ones its README shows
FLAGS = {"acme-payments": ["--aws", "--regions", REGION],
         "acme-health": ["--gcp", "--gcp-project", PROJECT, "--k8s", "--kube-context", KUBE],
         "acme-logistics": ["--azure"]}


def record(name: str, certs: Certs) -> List[Path]:
    """Run the engine's collectors and probe against the fake estate; save the replay files."""
    _base, _k8s, run_collectors, probe_all, targets_from_args = _engine()
    spec = COMPANIES[name][0](certs)
    answers = spec["answers"]
    cloud = make_fake_cloud(lambda argv: answers[argv[0]](argv))
    args = dict(local=False, k8s=False, aws=False, gcp=False, azure=False, kube_context=None, namespace=None,
                aws_profile=None, regions=None, gcp_project=None, subscription=None, timeout=5, record=None,
                replay=None)
    args.update(spec["args"])
    results = run_collectors(types.SimpleNamespace(**args), cloud)
    problems = [(n, e) for n, inv in results.items() for e in inv["errors"]]
    if problems:
        raise SystemExit(f"{name}: the collectors reported errors: {problems}")
    with tempfile.TemporaryDirectory(prefix="pqc-synthetic-") as out:
        for n, inv in results.items():
            Path(out, f"infra-{n}.json").write_text(json.dumps(inv), encoding="utf-8")
        tls, _ssh = targets_from_args(types.SimpleNamespace(targets="", ssh="", targets_file=None, from_iac=False,
                                                            from_infra=True, target=out, out=out))
    unknown = sorted({t["host"] for t in tls} - set(spec["endpoints"]))
    if unknown:
        raise SystemExit(f"{name}: no fake endpoint for {unknown}")
    probe = make_fake_cloud(probe_answerer(certs, spec["endpoints"]))
    os.environ.pop("PQC_OPENSSL", None)
    inv = probe_all(tls, [], timeout=5, runner=probe, workers=1)
    if inv["errors"] and any("unreachable" not in e["error"] for e in inv["errors"]):
        raise SystemExit(f"{name}: probe errors: {inv['errors']}")
    replay = EXAMPLES / name / "inputs" / "replay"
    replay.mkdir(parents=True, exist_ok=True)
    for old in replay.glob("*.json"):
        old.unlink()
    written = []
    for collector in sorted(cloud.calls):
        cloud.write(collector, replay / f"{collector}.json")
        written.append(replay / f"{collector}.json")
    probe.write("probe", replay / "probe.json")
    return written + [replay / "probe.json"]


def render(name: str, dest: Path, pdf: bool = True) -> None:
    """Copy the fake repository into a temp dir named after the company and run the documented commands."""
    inputs = EXAMPLES / name / "inputs"
    with tempfile.TemporaryDirectory(prefix="pqc-example-") as tmp:
        root = Path(tmp) / name
        shutil.copytree(inputs / "repo", root)
        (root / ".pqc").mkdir()
        for n in ("context.json", "annotations.json"):
            if (inputs / n).exists():
                shutil.copy2(inputs / n, root / ".pqc" / n)
        env = {k: v for k, v in os.environ.items() if k != "PQC_OPENSSL"}
        replay = str(inputs / "replay")
        for step in (["infra", str(root), *FLAGS[name], "--replay", replay],
                     ["probe", str(root), "--from-infra", "--replay", replay],
                     ["all", str(root), "--profile", COMPANIES[name][1], "--as-of", AS_OF] + (["--pdf"] if pdf else [])):
            r = subprocess.run([sys.executable, str(PQC), *step], env=env, capture_output=True, text=True,
                               check=False)
            if r.returncode != 0:
                raise SystemExit(f"{name}: pqc.py {step[0]} failed ({r.returncode}):\n{r.stdout}\n{r.stderr}")
        dest.mkdir(parents=True, exist_ok=True)
        for p in dest.iterdir():
            if p.name not in ("inputs", "README.md"):
                shutil.rmtree(p) if p.is_dir() else p.unlink()
        for p in sorted((root / "pqc-audit-report").iterdir()):
            (shutil.copytree if p.is_dir() else shutil.copy2)(p, dest / p.name)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n", 1)[0])
    ap.add_argument("names", nargs="*", metavar="name", help=f"examples to build: {', '.join(COMPANIES)} (default: all)")
    ap.add_argument("--record", action="store_true", help="rebuild inputs/replay from the fake estates first")
    ap.add_argument("--no-pdf", action="store_true", help="skip the PDFs (faster)")
    a = ap.parse_args()
    names = a.names or list(COMPANIES)
    bad = [n for n in names if n not in COMPANIES]
    if bad:
        ap.error(f"unknown example(s) {', '.join(bad)}: choose from {', '.join(COMPANIES)}")
    if a.record:
        certs = Certs()
        try:
            public_cas(certs)
            for n in names:
                for p in record(n, certs):
                    print(f"recorded {p.relative_to(ROOT)}")
        finally:
            certs.close()
    for n in names:
        render(n, EXAMPLES / n, pdf=not a.no_pdf)
        print(f"rendered examples/{n}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())

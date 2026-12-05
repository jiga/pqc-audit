"""Google Cloud collector (read-only gcloud list/describe calls).

Load-balancer TLS (target HTTPS/SSL proxies + their SSL policies, incl. the implicit COMPATIBLE default),
SSL certificates (public PEM only), Cloud KMS key algorithms and Cloud SQL server CAs.
Needed IAM: roles/viewer (plus roles/cloudasset.viewer to find KMS keys quickly).
"""
from __future__ import annotations

from typing import Any, Dict, List

from ..asn1 import parse_pem_blocks
from ..scanners.configs import _kms_spec_findings, _min_version_findings
from ..scanners.material import _cert_findings
from .base import Collector, unknown

GCP_TLS = {"TLS_1_0": "1.0", "TLS_1_1": "1.1", "TLS_1_2": "1.2", "TLS_1_3": "1.3"}


def _cert_hosts(c: Dict[str, Any]) -> List[str]:
    return list(c.get("subjectAlternativeNames") or (c.get("managed") or {}).get("domains") or [])


def _tail(url: str) -> str:
    return str(url or "").rstrip("/").rsplit("/", 1)[-1]


class GcpCollector(Collector):
    name = "gcp"

    def collect(self) -> None:
        if not self.r.have("gcloud"):
            self.errors.append({"command": "gcloud", "error": "gcloud CLI not found"})
            return
        proj = getattr(self.args, "gcp_project", None) or \
            (self.sh(["gcloud", "config", "get-value", "project"], quiet=True) or "").strip()
        if not proj or proj == "(unset)":
            self.errors.append({"command": "gcloud config get-value project", "error": "no project: pass --gcp-project"})
            return
        self.project = proj
        self.target = f"gcp:{proj}"
        self.common = ["--project", proj, "--format", "json"]
        self._load_balancers()
        self._kms()
        self._sql()

    def g(self, argv: List[str], quiet: bool = False, fallback: bool = False) -> Any:
        return self.js(["gcloud"] + argv + self.common, quiet=quiet, fallback=fallback)

    def comp(self) -> str:
        return f"gcp:{self.project}"

    def res(self, kind: str, name: str) -> str:
        return f"gcp:{self.project}:{kind}:{name}"

    # ---------------------------------------------------------------- LB / TLS
    def _load_balancers(self) -> None:
        policies = {p.get("name"): p for p in self.g(["compute", "ssl-policies", "list"]) or []}
        certs = {c.get("name"): c for c in self.g(["compute", "ssl-certificates", "list"]) or []}
        exposure: Dict[str, str] = {}
        addresses: Dict[str, List[str]] = {}            # target proxy -> the frontend IPs that forward to it
        for fr in self.g(["compute", "forwarding-rules", "list"], quiet=True) or []:
            scheme = str(fr.get("loadBalancingScheme", ""))
            exposure[_tail(fr.get("target", ""))] = "internet" if scheme.startswith("EXTERNAL") else "internal"
            if fr.get("IPAddress") and "443" in str(fr.get("portRange", "")):
                addresses.setdefault(_tail(fr.get("target", "")), []).append(fr["IPAddress"])
                if scheme.startswith("EXTERNAL"):
                    self.host(fr["IPAddress"], 443, f"forwarding rule {fr.get('name')}")
        for kind in ("target-https-proxies", "target-ssl-proxies"):
            for px in self.g(["compute", kind, "list"], quiet=True) or []:
                self.stats["tls_proxies"] += 1
                name = px.get("name", "?")
                exp = exposure.get(name, "")
                pol_name = _tail(px.get("sslPolicy", ""))
                pol = policies.get(pol_name)
                res = self.res(kind.rstrip("s").replace("proxie", "proxy"), name)
                for ip in addresses.get(name, []):
                    self.serves(res, ip, 443)
                if pol is None:
                    self.add("GCP-LB-TLS-POLICY", dict(
                        algorithm="TLS1.0", primitive="protocol", function="transport", remediation="legacy-tls",
                        title="Load balancer uses the default SSL policy (COMPATIBLE, TLS 1.0+)",
                        evidence=f"{name} has no sslPolicy. Google's default COMPATIBLE profile accepts TLS 1.0 "
                                 "and 1.1"),
                        res, self.comp(), snippet="sslPolicy=(default COMPATIBLE)", exposure=exp)
                else:
                    mv = GCP_TLS.get(str(pol.get("minTlsVersion", "TLS_1_0")), "1.0")
                    for d in _min_version_findings(mv):
                        d["evidence"] = f"SSL policy {pol_name}: profile {pol.get('profile')}, minTlsVersion {mv}"
                        self.add("GCP-LB-TLS-POLICY", d, res, self.comp(), snippet=f"sslPolicy={pol_name}", exposure=exp)
                self.add("GCP-LB-KEX", dict(
                    algorithm="ECDH", primitive="key-agreement", function="key-establishment",
                    remediation="cloud-tls-policy", confidence="low",
                    title="Load balancer key-exchange groups are not visible in its SSL policy",
                    evidence=f"{name}: GCP SSL policies do not list key-exchange groups. Probe the frontend",
                    status_override=unknown("Probe the frontend to see whether it negotiates ML-KEM")),
                    res, self.comp(), snippet=f"proxy {name}", exposure=exp)
                for cu in px.get("sslCertificates") or []:
                    c = certs.get(_tail(cu))
                    if c:
                        for h in _cert_hosts(c):         # the proxy serves its certificates' names
                            self.serves(res, h, 443)
                        self._cert(c, exp)

    def _cert(self, c: Dict[str, Any], exposure: str) -> None:
        name = c.get("name", "?")
        key = ("cert", name)
        if key in self._seen:
            return
        self._seen.add(key)
        self.stats["ssl_certificates"] += 1
        for h in _cert_hosts(c):
            self.host(h, 443, f"ssl certificate {name}")
        pem = c.get("certificate") or ""
        blocks = [b for b in parse_pem_blocks(pem) if b[2].get("type") == "certificate"]
        for idx, (label, _off, inf) in enumerate(blocks[:2]):  # leaf + issuing CA
            for f in _cert_findings(inf, self.res("ssl-certificate", name), 0, label):
                f.extra.update(chain_index=idx, gcp_type=c.get("type"))
                self.keep(f, self.comp(), exposure=exposure)

    # ---------------------------------------------------------------- KMS
    def _kms(self) -> None:
        keys: List[Dict[str, Any]] = []
        # Cloud Asset search is a shortcut: without the API or roles/cloudasset.viewer, keys are listed per location
        found = self.g(["asset", "search-all-resources", "--scope", f"projects/{self.project}",
                        "--asset-types", "cloudkms.googleapis.com/CryptoKey"], quiet=True, fallback=True)
        if isinstance(found, list):
            for a in found[:300]:
                full = str(a.get("name", "")).replace("//cloudkms.googleapis.com/", "")
                k = self.g(["kms", "keys", "describe", full], quiet=True)
                if isinstance(k, dict):
                    keys.append(k)
        else:
            for loc in self.g(["kms", "locations", "list"], quiet=True) or []:
                lid = loc.get("locationId")
                for ring in self.g(["kms", "keyrings", "list", "--location", lid], quiet=True) or []:
                    keys.extend(self.g(["kms", "keys", "list", "--keyring", _tail(ring.get("name")),
                                        "--location", lid], quiet=True) or [])
        for k in keys:
            alg = (k.get("versionTemplate") or {}).get("algorithm") or (k.get("primary") or {}).get("algorithm", "")
            self.stats["kms_keys"] += 1
            for d in _kms_spec_findings(alg, "Cloud KMS"):
                d["evidence"] += f", purpose {k.get('purpose')}, protection {(k.get('versionTemplate') or {}).get('protectionLevel')}"
                self.add("GCP-KMS-KEY", d, self.res("kms", str(k.get("name", "?")).split("/locations/", 1)[-1]),
                         self.comp(), action=5, snippet=f"algorithm={alg}")

    # ---------------------------------------------------------------- SQL
    def _sql(self) -> None:
        for db in self.g(["sql", "instances", "list"], quiet=True) or []:
            self.stats["sql_instances"] += 1
            name = db.get("name", "?")
            ipc = (db.get("settings") or {}).get("ipConfiguration") or {}
            exp = "internet" if ipc.get("ipv4Enabled") and ipc.get("authorizedNetworks") else "internal"
            pem = (db.get("serverCaCert") or {}).get("cert", "")
            for label, _off, inf in parse_pem_blocks(pem)[:1]:
                for f in _cert_findings(inf, self.res("sql", name), 0, label):
                    f.rule_id, f.remediation, f.fix_type = "GCP-SQL-CA", "db-tls", "config"
                    f.title = f"Cloud SQL server CA ({f.algorithm})"
                    self.keep(f, self.comp(), exposure=exp)


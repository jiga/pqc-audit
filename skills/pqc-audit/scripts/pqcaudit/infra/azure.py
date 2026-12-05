"""Azure collector (read-only az list/show calls).

Application Gateway SSL policies, Front Door custom-domain TLS, Key Vault key and certificate algorithms
(public parts only), and minimum TLS versions of Storage accounts and Azure SQL servers.
Needed roles: Reader on the subscription; Key Vault Reader / "Key Vault Crypto/Certificate User" for key details.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from ..asn1 import parse_der
from ..scanners.configs import _aws_policy_findings, _groups_findings, _min_version_findings
from ..scanners.material import _cert_findings
from .base import Collector, b64, unknown

MAX_VAULT_ITEMS = 200
# Front Door predefined TLS key-exchange policies (learn.microsoft.com/azure/frontdoor/tls-key-exchange-policy);
# "Custom" lists its groups in serverTlsGroups.  Hybrid groups apply to TLS 1.3 connections only.
AFD_GROUP_POLICIES = {"standard": "SecP256r1MLKEM768 X25519MLKEM768 prime256v1 secp384r1 secp521r1",
                      "enhanced": "SecP256r1MLKEM768 prime256v1 secp384r1 secp521r1"}
AZ_TLS = {"TLS1_0": "1.0", "TLS1_1": "1.1", "TLS1_2": "1.2", "TLS1_3": "1.3", "TLS10": "1.0", "TLS11": "1.1",
          "TLS12": "1.2", "TLS13": "1.3", "TLSV1_0": "1.0", "TLSV1_1": "1.1", "TLSV1_2": "1.2", "TLSV1_3": "1.3",
          "1.0": "1.0", "1.1": "1.1", "1.2": "1.2", "1.3": "1.3"}


class AzureCollector(Collector):
    name = "azure"

    def collect(self) -> None:
        if not self.r.have("az"):
            self.errors.append({"command": "az", "error": "az CLI not found"})
            return
        sub = getattr(self.args, "subscription", None)
        self.common = ["--output", "json"] + (["--subscription", sub] if sub else [])
        acct = self.az(["account", "show"])
        if not acct:
            return
        self.sub = acct.get("id", sub or "unknown")
        self.target = f"azure:{self.sub}"
        self._app_gateways()
        self._front_door()
        self._key_vaults()
        self._storage()
        self._sql()

    def az(self, argv: List[str], quiet: bool = False) -> Any:
        return self.js(["az"] + argv + self.common, quiet=quiet)

    def comp(self, rg: str = "") -> str:
        return f"azure:{self.sub}/{rg}" if rg else f"azure:{self.sub}"

    def res(self, kind: str, name: str, rg: str = "") -> str:
        return f"azure:{self.sub}:{rg or '-'}:{kind}:{name}"

    # ---------------------------------------------------------------- edge
    def _app_gateways(self) -> None:
        for gw in self.az(["network", "application-gateway", "list"]) or []:
            self.stats["app_gateways"] += 1
            name, rg = gw.get("name", "?"), gw.get("resourceGroup", "")
            public = any(fe.get("publicIPAddress") for fe in gw.get("frontendIPConfigurations") or [])
            exp = "internet" if public else "internal"
            res = self.res("application-gateway", name, rg)
            for ls in gw.get("httpListeners") or []:
                for h in (ls.get("hostNames") or []) + ([ls["hostName"]] if ls.get("hostName") else []):
                    if str(ls.get("protocol", "")).lower() == "https":
                        self.host(h, 443, f"app gateway {name}", resource=res)
            pol = gw.get("sslPolicy") or {}
            pname = pol.get("policyName") or ""
            if pname:
                ds = _aws_policy_findings(pname, "App Gateway")
            elif pol.get("minProtocolVersion"):
                mv = AZ_TLS.get(str(pol["minProtocolVersion"]).upper(), "1.2")
                ds = _min_version_findings(mv) + [dict(
                    algorithm="ECDH", primitive="key-agreement", function="key-establishment",
                    remediation="cloud-tls-policy", title="App Gateway custom TLS policy without post-quantum key exchange",
                    evidence=f"custom policy, min {mv}, cipher suites {len(pol.get('cipherSuites') or [])}")]
            else:
                ds = [dict(algorithm="TLS1.0", primitive="protocol", function="transport", remediation="legacy-tls",
                           title="App Gateway has no explicit SSL policy", confidence="medium",
                           evidence="No sslPolicy. Older gateways default to AppGwSslPolicy20150501 (TLS 1.0+)",
                           status_override=unknown("The default policy depends on the API version. Set an explicit "
                                                   "policy"))]
            for d in ds:
                self.add("AZURE-APPGW-TLS-POLICY", d, res, self.comp(rg), snippet=f"sslPolicy={pname or json.dumps(pol)[:80]}",
                         exposure=exp)

    def _front_door(self) -> None:
        for prof in self.az(["afd", "profile", "list"], quiet=True) or []:
            pname, rg = prof.get("name", "?"), prof.get("resourceGroup", "")
            for dom in self.az(["afd", "custom-domain", "list", "--profile-name", pname, "--resource-group", rg],
                               quiet=True) or []:
                self.stats["front_door_domains"] += 1
                host = dom.get("hostName", "?")
                tls = dom.get("tlsSettings") or {}
                res = self.res("afd-custom-domain", host, rg)
                self.host(host, 443, f"front door {pname}", resource=res)
                mv = AZ_TLS.get(str(tls.get("minimumTlsVersion", "TLS12")).upper(), "1.2")
                for d in _min_version_findings(mv):
                    self.add("AZURE-AFD-TLS", d, res, self.comp(rg), snippet=f"minimumTlsVersion={mv}", host=host,
                             exposure="internet")
                self.add("AZURE-AFD-KEX", self._afd_kex(tls), res, self.comp(rg), snippet=f"tlsSettings for {host}",
                         host=host, exposure="internet")

    @staticmethod
    def _afd_kex(tls: Dict[str, Any]) -> Dict[str, Any]:
        """Key exchange from the domain's TLS key-exchange policy (tlsSettings.serverTlsGroupPolicy, API 2026-07-01+).

        Cipher-suite settings (cipherSuiteSetType, customizedCipherSuiteSet) say nothing about the group, so a domain
        without a readable policy stays unknown."""
        pol = str(tls.get("serverTlsGroupPolicy") or "")
        groups = " ".join(str(g) for g in tls.get("serverTlsGroups") or []) if pol.lower() == "custom" else \
            AFD_GROUP_POLICIES.get(pol.lower(), "")
        if not groups:
            shown = f"serverTlsGroupPolicy={pol}" if pol else "no serverTlsGroupPolicy (az CLI older than API 2026-07-01?)"
            return dict(algorithm="ECDH", primitive="key-agreement", function="key-establishment",
                        remediation="cloud-tls-policy", confidence="low",
                        title="Front Door domain key exchange not confirmed post-quantum",
                        evidence=f"tlsSettings: {shown}. Probe the domain to confirm",
                        status_override=unknown("The key-exchange policy is not readable. Probe the domain to confirm "
                                                "the negotiated group"))
        d = _groups_findings(groups)[0]
        d.update(title=f"Front Door key-exchange policy {pol}", remediation="cloud-tls-policy",
                 evidence=f"serverTlsGroupPolicy={pol}: {groups}"[:200])
        if pol.lower() != "custom":
            d["confidence"] = "medium"   # predefined policy contents as documented, not read from the resource
        return d

    # ---------------------------------------------------------------- vaults
    def _key_vaults(self) -> None:
        for v in self.az(["keyvault", "list"]) or []:
            vname, rg = v.get("name", "?"), v.get("resourceGroup", "")
            self.stats["key_vaults"] += 1
            for k in (self.az(["keyvault", "key", "list", "--vault-name", vname], quiet=True) or [])[:MAX_VAULT_ITEMS]:
                kd = self.az(["keyvault", "key", "show", "--id", k.get("kid", "")], quiet=True) or {}
                self._vault_key(kd.get("key") or {}, vname, rg, k.get("name") or str(k.get("kid", "")).split("/")[-1])
            for c in (self.az(["keyvault", "certificate", "list", "--vault-name", vname], quiet=True) or [])[:MAX_VAULT_ITEMS]:
                cd = self.az(["keyvault", "certificate", "show", "--id", c.get("id", "")], quiet=True) or {}
                self._vault_cert(cd, vname, rg, c.get("name") or str(c.get("id", "")).split("/")[-1])

    def _vault_key(self, key: Dict[str, Any], vname: str, rg: str, kname: str) -> None:
        kty = str(key.get("kty", "")).upper()
        if not kty or kty.startswith("OCT"):
            return
        self.stats["vault_keys"] += 1
        if kty.startswith("RSA"):
            n = key.get("n") or ""
            size = len(b64(n.replace("-", "+").replace("_", "/"))) * 8 if n else 2048
            d = dict(algorithm="RSA", key_size=size, primitive="signature", function="authentication",
                     remediation="kms", title="Key Vault RSA key", evidence=f"{vname}/{kname}: {kty} {size}")
        elif kty.startswith("EC"):
            crv = key.get("crv") or "P-256"
            d = dict(algorithm="ECDSA", curve="secp256k1" if crv == "P-256K" else crv, primitive="signature",
                     function="authentication", remediation="kms", title="Key Vault EC key",
                     evidence=f"{vname}/{kname}: {kty} {crv}")
        else:
            d = dict(algorithm=kty, primitive="signature", function="authentication", remediation="kms",
                     title=f"Key Vault {kty} key", evidence=f"{vname}/{kname}: {kty}")
        self.add("AZURE-KV-KEY", d, self.res("keyvault-key", f"{vname}/{kname}", rg), self.comp(rg), action=5,
                 snippet=f"kty={kty}")

    def _vault_cert(self, cd: Dict[str, Any], vname: str, rg: str, cname: str) -> None:
        cer = cd.get("cer")
        if not cer:
            return
        self.stats["vault_certificates"] += 1
        try:
            inf = parse_der(b64(cer), "CERTIFICATE")
        except ValueError:
            return
        if inf.get("type") != "certificate":
            return
        for f in _cert_findings(inf, self.res("keyvault-certificate", f"{vname}/{cname}", rg), 0, "CERTIFICATE"):
            self.keep(f, self.comp(rg))

    # ---------------------------------------------------------------- data
    def _storage(self) -> None:
        for sa in self.az(["storage", "account", "list"], quiet=True) or []:
            self.stats["storage_accounts"] += 1
            mv = AZ_TLS.get(str(sa.get("minimumTlsVersion", "TLS1_0")).upper(), "1.0")
            for d in _min_version_findings(mv):
                if d["algorithm"] == "TLS1.2":
                    continue  # TLS 1.2 is the platform floor; PQ is controlled by Azure, not the account
                self.add("AZURE-STORAGE-MINTLS", d, self.res("storage-account", sa.get("name", "?"), sa.get("resourceGroup", "")),
                         self.comp(sa.get("resourceGroup", "")), snippet=f"minimumTlsVersion={mv}",
                         exposure="internet" if sa.get("publicNetworkAccess", "Enabled") == "Enabled" else "internal")

    def _sql(self) -> None:
        for s in self.az(["sql", "server", "list"], quiet=True) or []:
            self.stats["sql_servers"] += 1
            raw = str(s.get("minimalTlsVersion") or "None")
            mv = AZ_TLS.get(raw.upper(), "1.0")
            for d in _min_version_findings(mv):
                if d["algorithm"] == "TLS1.2":
                    continue
                d["evidence"] = f"minimalTlsVersion={raw}" + (" (no minimum enforced)" if raw == "None" else "")
                self.add("AZURE-SQL-MINTLS", d, self.res("sql-server", s.get("name", "?"), s.get("resourceGroup", "")),
                         self.comp(s.get("resourceGroup", "")), snippet=f"minimalTlsVersion={raw}",
                         host=s.get("fullyQualifiedDomainName", ""),
                         exposure="internet" if s.get("publicNetworkAccess", "Enabled") == "Enabled" else "internal")

"""AWS collector (read-only describe/list calls through the user's aws CLI credentials).

ELBv2 listeners (TLS security policy, incl. PQ/CNSA2 policies), CloudFront viewer TLS, API Gateway custom
domains (v1 + v2), ACM certificates, ACM Private CA key/signing algorithms, KMS asymmetric key specs, RDS
server CA, EC2 SSH key pairs.  Needed IAM: the AWS managed ReadOnlyAccess / SecurityAudit policy is enough.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from ..scanners.configs import (_acm_key_findings, _aws_policy_findings, _cloudfront_findings, _kms_spec_findings,
                                _rds_ca_findings)
from .base import Collector

ACM_TYPES = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"
MAX_KMS_KEYS = 500


class AwsCollector(Collector):
    name = "aws"

    def collect(self) -> None:
        if not self.r.have("aws"):
            self.errors.append({"command": "aws", "error": "aws CLI not found"})
            return
        prof = getattr(self.args, "aws_profile", None)
        self.common = ["--output", "json"] + (["--profile", prof] if prof else [])
        ident = self.aws(["sts", "get-caller-identity"])
        if not ident:
            return
        self.account = ident.get("Account", "unknown")
        self.target = f"aws:{self.account}"
        regions = [r.strip() for r in (getattr(self.args, "regions", None) or "").split(",") if r.strip()]
        if not regions:
            # the CLI's own precedence: env beats the profile (`configure get` doesn't report env-only regions);
            # read through fact() so a replay sees the recording machine's environment, not this one's
            env = [str(self.r.fact(["env", v], lambda v=v: os.environ.get(v), self.name) or "").strip()
                   for v in ("AWS_REGION", "AWS_DEFAULT_REGION")]
            region = next((e for e in env if e), "")
            if not region:
                out = self.sh(["aws", "configure", "get", "region"] + (["--profile", prof] if prof else []), quiet=True)
                region = (out or "").strip()
            regions = [region or "us-east-1"]
        # certificate ARN -> the endpoints that serve it (listeners, API Gateway domains, CloudFront aliases)
        self.cert_users: Dict[str, List[Tuple[str, int]]] = {}
        self._cloudfront()
        for region in regions:
            self.region = region
            self._elbv2()
            self._apigw()
            self._acm()
            self._acm_pca()
            self._kms()
            self._rds()
            self._ec2_keypairs()

    # -------------------------------------------------------------- helpers
    def aws(self, argv: List[str], region: Optional[str] = None, quiet: bool = False) -> Any:
        return self.js(["aws"] + argv + (["--region", region] if region else []) + self.common, quiet=quiet)

    def comp(self, region: str = "") -> str:
        return f"aws:{self.account}/{region or 'global'}"

    def res(self, svc: str, rid: str, region: str = "") -> str:
        return f"aws:{self.account}:{region or 'global'}:{svc}:{rid}"

    # -------------------------------------------------------------- services
    def _elbv2(self) -> None:
        r = self.region
        lbs = (self.aws(["elbv2", "describe-load-balancers"], r) or {}).get("LoadBalancers", [])
        for lb in lbs:
            self.stats["load_balancers"] += 1
            exposure = "internet" if lb.get("Scheme") == "internet-facing" else "internal"
            dns = lb.get("DNSName", "")
            ls = (self.aws(["elbv2", "describe-listeners", "--load-balancer-arn", lb["LoadBalancerArn"]], r) or {})
            for li in ls.get("Listeners", []):
                if li.get("Protocol") not in ("HTTPS", "TLS"):
                    continue
                pol = li.get("SslPolicy", "")
                port = int(li.get("Port", 443))
                res = self.res("elbv2", f"listener/{lb.get('LoadBalancerName')}:{li.get('Port')}", r)
                self.host(dns, port, f"elbv2 {lb.get('LoadBalancerName')}", resource=res)
                for c in li.get("Certificates") or []:
                    self.cert_users.setdefault(str(c.get("CertificateArn")), []).append((dns, port))
                for d in _aws_policy_findings(pol, "ELB"):
                    self.add("AWS-ELB-TLS-POLICY", d, res, self.comp(r), snippet=f"SslPolicy={pol}",
                             host=dns, exposure=exposure, extra={"arn": li.get("ListenerArn")})

    def _cloudfront(self) -> None:
        dl = (self.aws(["cloudfront", "list-distributions"]) or {}).get("DistributionList") or {}
        for dist in dl.get("Items", []) or []:
            self.stats["cloudfront"] += 1
            vc = dist.get("ViewerCertificate") or {}
            aliases = (dist.get("Aliases") or {}).get("Items") or []
            host = aliases[0] if aliases else dist.get("DomainName", "")
            res = self.res("cloudfront", f"distribution/{dist.get('Id')}")
            for a in aliases or [dist.get("DomainName", "")]:
                self.host(a, 443, f"cloudfront {dist.get('Id')}", resource=res)
                if vc.get("ACMCertificateArn"):
                    self.cert_users.setdefault(str(vc["ACMCertificateArn"]), []).append((a, 443))
            if vc.get("CloudFrontDefaultCertificate"):
                continue
            mp = vc.get("MinimumProtocolVersion", "")
            for d in _cloudfront_findings(mp):
                self.add("AWS-CLOUDFRONT-MINPROTO", d, res, self.comp(), host=host,
                         snippet=f"MinimumProtocolVersion={mp}", exposure="internet")

    def _apigw(self) -> None:
        r = self.region
        for dn in (self.aws(["apigateway", "get-domain-names"], r, quiet=True) or {}).get("items", []):
            self.stats["apigw_domains"] += 1
            pol = dn.get("securityPolicy", "TLS_1_0")
            name = dn.get("domainName", "?")
            private = "PRIVATE" in str((dn.get("endpointConfiguration") or {}).get("types"))
            res = self.res("apigateway", f"domain/{name}", r)
            self.host(name, 443, "api gateway", resource=res)
            for k in ("certificateArn", "regionalCertificateArn"):
                if dn.get(k):
                    self.cert_users.setdefault(str(dn[k]), []).append((name, 443))
            for d in self._apigw_policy(pol):
                self.add("AWS-APIGW-TLS-POLICY", d, res, self.comp(r),
                         host=name, snippet=f"securityPolicy={pol}", exposure="internal" if private else "internet")
        for dn in (self.aws(["apigatewayv2", "get-domain-names"], r, quiet=True) or {}).get("Items", []):
            name = dn.get("DomainName", "?")
            for cfg in dn.get("DomainNameConfigurations") or []:
                pol = cfg.get("SecurityPolicy", "TLS_1_2")
                res = self.res("apigatewayv2", f"domain/{name}", r)
                self.host(name, 443, "api gateway v2", resource=res)
                if cfg.get("CertificateArn"):
                    self.cert_users.setdefault(str(cfg["CertificateArn"]), []).append((name, 443))
                for d in self._apigw_policy(pol):
                    self.add("AWS-APIGW-TLS-POLICY", d, res, self.comp(r),
                             host=name, snippet=f"SecurityPolicy={pol}", exposure="internet")

    @staticmethod
    def _apigw_policy(pol: str) -> List[Dict[str, Any]]:
        if pol.upper() == "TLS_1_0":
            return [dict(algorithm="TLS1.0", primitive="protocol", function="transport", remediation="legacy-tls",
                         evidence=f"API Gateway security policy {pol} permits TLS 1.0 and 1.1",
                         title="API Gateway domain allows legacy TLS")]
        return _aws_policy_findings(pol, "API Gateway")

    def _acm(self) -> None:
        r = self.region
        certs = (self.aws(["acm", "list-certificates", "--includes", f"keyTypes={ACM_TYPES}"], r) or {}) \
            .get("CertificateSummaryList", [])
        for c in certs:
            self.stats["acm_certificates"] += 1
            alg = str(c.get("KeyAlgorithm", "")).replace("-", "_").upper()
            name = c.get("DomainName", "?")
            arn_tail = str(c.get("CertificateArn", "")).rsplit("/", 1)[-1][:12]
            res = self.res("acm", f"certificate/{arn_tail}", r)
            for h, port in self.cert_users.get(str(c.get("CertificateArn", "")), []):
                self.serves(res, h, port)
            for d in _acm_key_findings(alg):
                d["evidence"] += f", {name}, type {c.get('Type', '?')}, in use {c.get('InUse', '?')}, " \
                                 f"expires {str(c.get('NotAfter', ''))[:10]}"
                self.add("AWS-ACM-CERT-KEY", d, res, self.comp(r),
                         action=4, snippet=f"{name} KeyAlgorithm={alg}", host=name)

    def _acm_pca(self) -> None:
        r = self.region
        for ca in (self.aws(["acm-pca", "list-certificate-authorities"], r, quiet=True) or {}) \
                .get("CertificateAuthorities", []):
            self.stats["private_cas"] += 1
            cfg = ca.get("CertificateAuthorityConfiguration") or {}
            ka, sa = cfg.get("KeyAlgorithm", ""), cfg.get("SigningAlgorithm", "")
            cn = ((cfg.get("Subject") or {}).get("CommonName")) or ca.get("Arn", "?").rsplit("/", 1)[-1]
            norm = ka.upper().replace("PRIME256V1", "P256").replace("SECP384R1", "P384").replace("SECP521R1", "P521")
            ds = _kms_spec_findings(norm, "AWS Private CA")
            for d in ds:
                d.update(function="pki-ca", remediation="pki-ca", fix_type="cert-reissue", nsa_action=3,
                         title=f"Private CA {cn} key ({d['algorithm']})",
                         evidence=f"{d['evidence']}, signing {sa}, type {ca.get('Type')}, status {ca.get('Status')}")
                self.add("AWS-PCA-KEY", d, self.res("acm-pca", f"ca/{cn}", r), self.comp(r), action=3,
                         snippet=f"KeyAlgorithm={ka} SigningAlgorithm={sa}")

    def _kms(self) -> None:
        r = self.region
        keys = (self.aws(["kms", "list-keys"], r) or {}).get("Keys", [])
        if len(keys) > MAX_KMS_KEYS:
            self.notes.append(f"{r}: {len(keys)} KMS keys. The collector described only the first {MAX_KMS_KEYS}")
        for k in keys[:MAX_KMS_KEYS]:
            md = (self.aws(["kms", "describe-key", "--key-id", k["KeyId"]], r, quiet=True) or {}).get("KeyMetadata") or {}
            if not md or md.get("KeyState") == "PendingDeletion":
                continue
            self.stats["kms_keys"] += 1
            spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or ""
            for d in _kms_spec_findings(spec, "AWS KMS"):
                d["evidence"] += f", usage {md.get('KeyUsage')}, manager {md.get('KeyManager')}"
                self.add("AWS-KMS-KEY-SPEC", d, self.res("kms", f"key/{k['KeyId']}", r), self.comp(r), action=5,
                         snippet=f"KeySpec={spec} KeyUsage={md.get('KeyUsage')}")

    def _rds(self) -> None:
        r = self.region
        for db in (self.aws(["rds", "describe-db-instances"], r, quiet=True) or {}).get("DBInstances", []):
            self.stats["rds_instances"] += 1
            ca = db.get("CACertificateIdentifier", "")
            ep = (db.get("Endpoint") or {})
            name = db.get("DBInstanceIdentifier", "?")
            for d in _rds_ca_findings(ca) if ca else []:
                self.add("AWS-RDS-CA", d, self.res("rds", f"db/{name}", r), self.comp(r), action=4,
                         snippet=f"CACertificateIdentifier={ca}", host=ep.get("Address", ""),
                         exposure="internet" if db.get("PubliclyAccessible") else "internal")

    def _ec2_keypairs(self) -> None:
        r = self.region
        for kp in (self.aws(["ec2", "describe-key-pairs"], r, quiet=True) or {}).get("KeyPairs", []):
            self.stats["ec2_key_pairs"] += 1
            kt = str(kp.get("KeyType", "rsa")).lower()
            alg = "EdDSA" if kt == "ed25519" else "RSA"
            self.add("AWS-EC2-KEYPAIR", dict(
                algorithm=alg, key_size=2048 if alg == "RSA" else None, primitive="signature", function="authentication",
                remediation="ssh-keys", fix_type="config", title=f"EC2 SSH key pair ({kt})",
                evidence=f"key pair {kp.get('KeyName')} type {kt}"),
                self.res("ec2", f"key-pair/{kp.get('KeyName')}", r), self.comp(r), action=5,
                snippet=f"KeyName={kp.get('KeyName')} KeyType={kt}")


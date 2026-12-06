"""Configuration and Infrastructure-as-Code analysis.

Covers TLS terminators (nginx, Apache httpd, HAProxy, Envoy, Traefik, Caddy, Tomcat, Spring),
OpenSSH, OpenSSL config, strongSwan/Libreswan IPsec, java.security, Kubernetes
(cert-manager, ingress-nginx, Istio), Terraform (AWS/GCP/Azure/tls provider) and
CloudFormation.  Each check yields Findings with exact file:line evidence.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from ..links import endpoint, endpoint_finding, iac_hostnames
from ..model import (CLASSICALLY_BROKEN, INFO, PQ_NONCOMPLIANT, PQ_PRESTANDARD, PQ_SAFE, QUANTUM_VULNERABLE,
                     Finding)
from ..rules.algorithms import CLASSICAL_GROUPS, classify, classify_group_list, norm_curve, nsa_flag_groups
from ..rules.infer import infer_protocol
from .common import make_finding

CONFIG_EXT = (".conf", ".cfg", ".cnf", ".ini", ".properties", ".yaml", ".yml", ".toml", ".json", ".tf", ".hcl",
              ".tfvars", ".env", ".xml", ".tpl", ".j2", ".template", ".config", ".security", ".swanctl", ".secrets")
CONFIG_NAMES = ("Caddyfile", "sshd_config", "ssh_config", "java.security", "haproxy.cfg", "ipsec.conf", "swanctl.conf",
                "nginx.conf", "httpd.conf", "ssl.conf", "openssl.cnf", "Dockerfile")


_MAN_PAGE = re.compile(r"\.[0-9]$")  # sshd_config.5 / ssh_config.0 are manual pages, not configuration


def is_config_file(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in CONFIG_NAMES or name.endswith(CONFIG_EXT) or \
        (name.startswith(("sshd_config", "ssh_config")) and not _MAN_PAGE.search(name))


def config_kinds(rel: str, text: str) -> Set[str]:
    name = rel.rsplit("/", 1)[-1].lower()
    low_rel = rel.lower()
    k: Set[str] = set()
    if re.search(r"\bssl_(?:protocols|certificate|ecdh_curve|ciphers|conf_command)\b", text) or \
            ("nginx" in low_rel and name.endswith(".conf")):
        k.add("nginx")
    if re.search(r"(?m)^[ \t]*SSL(?:Protocol|Engine|OpenSSLConfCmd|CipherSuite)\b", text):
        k.add("apache")
    if "haproxy" in low_rel or re.search(r"(?m)^[ \t]*(?:ssl-default-bind|ssl-default-server)", text):
        k.add("haproxy")
    if "tls_minimum_protocol_version" in text or "ecdh_curves" in text or "envoy.transport_sockets.tls" in text:
        k.add("envoy")
    if re.search(r"\bminVersion\s*[:=]\s*['\"]?VersionTLS", text) or "curvePreferences" in text:
        k.add("traefik")
    if name == "caddyfile":
        k.add("caddy")
    if name.startswith("sshd_config") or "/sshd_config.d/" in low_rel:
        k.add("sshd")
    elif name.startswith("ssh_config") or name == "config" and "/.ssh/" in low_rel or \
            re.search(r"(?m)^[ \t]*(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\b", text):
        k.add("ssh")
    if name.endswith(".cnf") or "openssl" in name:
        k.add("openssl")
    if name in ("swanctl.conf", "strongswan.conf") or name.endswith(".swanctl") or \
            re.search(r"(?m)^[ \t]*(?:esp_)?proposals[ \t]*=", text):
        k.add("strongswan")
    if name == "ipsec.conf" or re.search(r"(?m)^[ \t]*(?:ike|esp|phase2alg)[ \t]*=", text):
        k.add("libreswan")
    if name == "java.security" or "jdk.tls." in text:
        k.add("java-security")
    if name.endswith(".xml") and re.search(r"sslEnabledProtocols|sslProtocol|<Connector", text):
        k.add("tomcat")
    if "server.ssl." in text or re.search(r"(?m)^[ \t]*ssl:[ \t]*$", text) and "enabled-protocols" in text:
        k.add("spring")
    if name.endswith((".yaml", ".yml", ".json")) and re.search(r"(?m)^[ \t]*\"?apiVersion\"?[ \t]*:", text):
        k.add("k8s")
    if name.endswith((".tf", ".hcl", ".tf.json")):
        k.add("terraform")
    if name.endswith((".yaml", ".yml", ".json", ".template")) and re.search(r"AWS::[A-Za-z0-9]+::", text):
        k.add("cfn")
    if _MCUBOOT_SIGNATURE.search(text):
        k.add("mcuboot")
    k.add("generic")
    return k


# ------------------------------------------------------------- classifiers

_PROTO_TOKENS = re.compile(r"([+\-!]?)(SSLv2|SSLv3|TLSv1\.3|TLSv1\.2|TLSv1\.1|TLSv1(?:\.0)?|tls1\.[0-3]|all|ALL)\b", re.I)


def protocols_enabled(value: str) -> Set[str]:
    enabled: Set[str] = set()
    all_set = {"SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}
    for sign, tok in _PROTO_TOKENS.findall(value):
        if tok.lower() == "all":
            enabled |= all_set if sign != "-" else set()
            if sign == "-":
                enabled.clear()
            continue
        p = infer_protocol(tok.replace(".", "_")) or infer_protocol(tok)
        if not p:
            continue
        if sign in ("-", "!"):
            enabled.discard(p)
        else:
            enabled.add(p)
    return enabled


def _proto_findings(value: str) -> List[dict]:
    en = protocols_enabled(value)
    if not en:
        return []
    out = []
    legacy = sorted(p for p in en if p in ("SSLv2", "SSLv3", "TLS1.0", "TLS1.1"))
    if legacy:
        out.append(dict(algorithm=legacy[0], primitive="protocol", function="transport", remediation="legacy-tls",
                        evidence=f"enabled protocols include {', '.join(legacy)}", title="Legacy SSL/TLS versions enabled",
                        variant="LEGACY"))
    if "TLS1.3" not in en:
        out.append(dict(algorithm="TLS1.2", primitive="protocol", function="transport", remediation="tls-config",
                        evidence="TLS 1.3 is not enabled, so no post-quantum key exchange is possible",
                        title="TLS 1.3 not enabled (TLS 1.2 or lower only)", variant="NO-TLS13"))
    elif "TLS1.2" in en:
        out.append(dict(algorithm="TLS1.2", primitive="protocol", function="transport", remediation="tls-config",
                        evidence="TLS 1.2 is still enabled together with 1.3 (classical-only downgrade path)",
                        title="TLS 1.2 still enabled (classical-only fallback)", confidence="low", variant="TLS12"))
    return out


def _min_version_findings(value: str) -> List[dict]:
    p = infer_protocol(value.replace(".", "_")) or infer_protocol(value)
    if not p:
        v = value.strip().strip("'\"")
        p = {"1.0": "TLS1.0", "1.1": "TLS1.1", "1.2": "TLS1.2", "1.3": "TLS1.3", "1_0": "TLS1.0", "1_1": "TLS1.1",
             "1_2": "TLS1.2", "1_3": "TLS1.3"}.get(v)
    if p in ("SSLv2", "SSLv3", "TLS1.0", "TLS1.1"):
        return [dict(algorithm=p, primitive="protocol", function="transport", remediation="legacy-tls",
                     evidence=f"minimum protocol {value.strip()}", title="Minimum TLS version allows legacy protocols")]
    if p == "TLS1.2":
        return [dict(algorithm="TLS1.2", primitive="protocol", function="transport", remediation="tls-config",
                     evidence=f"minimum protocol {value.strip()}, so TLS 1.2 (classical-only) is still accepted",
                     title="Minimum TLS version is 1.2 (classical-only fallback allowed)", confidence="low")]
    return []


def _groups_findings(value: str) -> List[dict]:
    cls = classify_group_list(value)
    label = ", ".join(cls["groups"]) if cls["groups"] else CLASSICAL_GROUPS  # type: ignore[arg-type]
    return [dict(algorithm=label, primitive="key-agreement", function="key-establishment", remediation="tls-config",
                 evidence=f"groups: {' '.join(value.split())[:160]}", title="TLS key-exchange groups",
                 status_override=cls, extra={"groups": cls["groups"]})]


def _ssh_removal(value: str) -> bool:
    """OpenSSH `-a,b` removes a and b from the defaults: the line enables nothing."""
    return value.strip().startswith("-")


def _ssh_kex_findings(value: str) -> List[dict]:
    v = value.lower()
    out = []
    if _ssh_removal(v):
        return out          # defaults remain: reported by CFG-SSH-KEX-DEFAULT
    if re.search(r"diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|group-exchange-sha1", v):
        out.append(dict(algorithm="DH", key_size=1024, primitive="key-agreement", function="key-establishment",
                        remediation="ssh-kex", evidence="SHA-1 or 1024-bit DH key exchange enabled",
                        title="Weak SSH key exchange enabled",
                        status_override={"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False,
                                         "note": "SHA-1-based or small-group DH"}))
    if "mlkem1024nistp384" in v:
        cls = classify("mlkem1024nistp384-sha384")
        alg = "mlkem1024nistp384-sha384"
    elif "mlkem768x25519" in v:
        cls, alg = classify("mlkem768x25519-sha256"), "mlkem768x25519-sha256"
    elif "mlkem768nistp256" in v:
        cls, alg = classify("mlkem768nistp256-sha256"), "mlkem768nistp256-sha256"
    elif "sntrup761" in v:
        cls, alg = classify("sntrup761x25519-sha512"), "sntrup761x25519-sha512"
    else:
        cls, alg = dict(classify("ECDH"), nsa_flagged=nsa_flag_groups(v)), "ECDH/DH (SSH)"
    out.append(dict(algorithm=alg, primitive="key-agreement", function="key-establishment", remediation="ssh-kex",
                    evidence=f"KexAlgorithms {value.strip()[:140]}", title="SSH key exchange algorithms",
                    status_override=cls))
    return out


def _ssh_hostkey_findings(value: str) -> List[dict]:
    v = value.lower()
    out: List[dict] = []
    if _ssh_removal(v):
        return out
    if re.search(r"\bssh-dss\b|(?:^|[,\s+])ssh-rsa(?:,|$|\s)", v):
        out.append(dict(algorithm="RSA", primitive="signature", function="authentication", remediation="ssh-hostkeys",
                        evidence="ssh-dss or ssh-rsa (SHA-1) signatures accepted", title="SHA-1 SSH signatures accepted",
                        status_override={"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False,
                                         "note": "ssh-rsa uses SHA-1. ssh-dss is DSA-1024"}))
    if re.search(r"mldsa44-ed25519@openssh\.com", v):
        out.append(dict(algorithm="ssh-mldsa44-ed25519 (OpenSSH 10.4 experimental)", primitive="signature",
                        function="authentication", remediation="ssh-hostkeys", evidence=value.strip()[:160],
                        title="Experimental OpenSSH 10.4 ML-DSA key type (regenerate as ssh-mldsa44-ed25519 on 10.6+)",
                        status_override={"status": PQ_PRESTANDARD, "nist_pq_safe": False, "cnsa2_compliant": False,
                                         "note": "OpenSSH 10.6 dropped the @openssh.com experimental names"}))
    if re.search(r"(?:^|[,\s])ssh-mldsa44-ed25519(?:,|$|\s)", v):
        out.append(dict(algorithm="ssh-mldsa44-ed25519", primitive="signature", function="authentication",
                        remediation="ssh-hostkeys", evidence=value.strip()[:160],
                        title="SSH post-quantum hybrid signatures (ML-DSA-44 + Ed25519) enabled"))
        classical = [a for a in re.split(r"[,\s]+", v) if a and "mldsa" not in a]
        if not classical:
            return out
    flag = "EdDSA or P-256 (a curve other than P-384 and P-521)" if re.search(r"ed25519|nistp256", v) else None
    out.append(dict(algorithm="RSA/ECDSA/EdDSA", primitive="signature", function="authentication",
                    remediation="ssh-hostkeys", evidence=value.strip()[:160],
                    title="SSH host/user key algorithms are classical", confidence="medium",
                    extra={"nsa_flagged": flag} if flag else None))
    return out


def _ssh_cipher_findings(value: str) -> List[dict]:
    v = value.lower()
    if not _ssh_removal(v) and re.search(r"3des|arcfour|blowfish|cast128|-cbc\b|hmac-md5|hmac-sha1\b|umac-64", v):
        return [dict(algorithm="3DES" if "3des" in v else ("RC4" if "arcfour" in v else "HMAC-SHA1"),
                     primitive="symmetric", function="transport", remediation="weak-cipher",
                     evidence=value.strip()[:160], title="Weak SSH cipher/MAC enabled")]
    return []


def _ipsec_findings(value: str) -> List[dict]:
    v = value.lower()
    out = []
    if re.search(r"modp(?:768|1024|1536)|\bdh(?:1|2|5)\b|3des|\bdes\b|md5|sha1(?![\d_])|-sha1\b", v):
        out.append(dict(algorithm="DH", key_size=1024, primitive="key-agreement", function="key-establishment",
                        remediation="ipsec-ike", evidence=value.strip()[:160], title="Weak IKE/ESP proposal",
                        status_override={"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False,
                                         "note": "small MODP group, SHA-1, 3DES or MD5"}))
    if "mlkem1024" in v:
        cls = classify("ML-KEM-1024")
        alg = "ML-KEM-1024 (RFC 9370 additional KE)"
    elif re.search(r"mlkem(?:768|512)", v):
        cls, alg = classify("ML-KEM-768"), "ML-KEM-768 (RFC 9370 additional KE)"
    else:
        cls, alg = classify("ECDH"), "ECDH/MODP (IKEv2)"
    out.append(dict(algorithm=alg, primitive="key-agreement", function="key-establishment", remediation="ipsec-ike",
                    evidence=value.strip()[:160], title="IKEv2/IPsec key exchange", status_override=cls))
    return out


def _java_disabled(value: str) -> List[dict]:
    v = value.replace(" ", "")
    missing = [p for p in ("TLSv1", "TLSv1.1", "SSLv3") if not re.search(rf"(?:^|,){re.escape(p)}(?:,|$)", v)]
    if missing:
        return [dict(algorithm={"TLSv1": "TLS1.0", "TLSv1.1": "TLS1.1", "SSLv3": "SSLv3"}[missing[0]],
                     primitive="protocol", function="transport", remediation="legacy-tls",
                     evidence=f"jdk.tls.disabledAlgorithms does not disable {', '.join(missing)}",
                     title="Legacy TLS re-enabled in java.security")]
    return []


def _is_ref(v: str) -> bool:
    """Terraform/CFN references (var.x, module.y, google_x.y.id, !Ref, ${...}) are not literal values."""
    v = v.strip().strip("'\"")
    return (not v) or v.startswith(("var.", "local.", "module.", "data.", "${", "!", "aws_", "google_", "azurerm_")) \
        or v.count(".") >= 2


def _cloudfront_findings(value: str) -> List[dict]:
    v = value.strip().strip("'\"")
    if _is_ref(v) or "1.3" in v:
        return []
    if v.lower().startswith("tlsv1.2"):
        return [dict(algorithm="TLS1.2", primitive="protocol", function="transport", remediation="cloud-tls-policy",
                     evidence=f"CloudFront minimum protocol {v} (TLS 1.2 clients get classical key exchange)",
                     title="CloudFront minimum protocol TLS 1.2", confidence="low")]
    return [dict(algorithm="TLS1.0", primitive="protocol", function="transport", remediation="legacy-tls",
                 evidence=f"CloudFront minimum protocol {v} permits TLS 1.0 and 1.1", title="CloudFront allows legacy TLS")]


def _opensearch_policy(value: str) -> List[dict]:
    v = value.strip().strip("'\"")
    if _is_ref(v):
        return []
    return _min_version_findings("1.0" if "1-0" in v else "1.2" if "1-2" in v else v)


# AWS ELB / API GW / Transfer / Azure App Gateway policy names
def _aws_policy_findings(value: str, kind: str) -> List[dict]:
    v = value.strip().strip("'\"")
    if _is_ref(v):
        return []
    lv = v.lower()
    out = []
    legacy = re.search(r"2015-|2016-08|tls-1-0|tls-1-1|tls13-1-[01]-|tls_1_0|tlsv1_2016|tlsv1\.1_2016|^tlsv1$|^sslv3$|"
                       r"fs-2018-06|fs-1-1|20150501|20170401$|2018-11", lv)
    if legacy:
        out.append(dict(algorithm="TLS1.0", primitive="protocol", function="transport", remediation="legacy-tls",
                        evidence=f"{kind} policy {v} permits TLS 1.0 and 1.1", title=f"{kind} policy allows legacy TLS"))
    if "cnsa2" in lv:
        out.append(dict(algorithm="MLKEM1024", primitive="kem", function="key-establishment",
                        remediation="none", evidence=f"{kind} policy {v} uses ML-KEM-1024 and P-384 (CNSA 2.0)",
                        title=f"{kind} CNSA 2.0 TLS policy",
                        status_override={"status": PQ_SAFE, "nist_pq_safe": True, "cnsa2_compliant": True,
                                         "note": "CNSA 2.0 TLS policy (ML-KEM-1024)"}, confidence="medium"))
    elif "pq" in lv:
        out.append(dict(algorithm="X25519MLKEM768/SecP384r1MLKEM1024", primitive="key-agreement", function="key-establishment",
                        remediation="cloud-tls-policy", evidence=f"{kind} policy {v} enables hybrid ML-KEM key exchange",
                        title=f"{kind} post-quantum TLS policy",
                        status_override={"status": PQ_NONCOMPLIANT, "nist_pq_safe": True, "cnsa2_compliant": False,
                                         "note": "Hybrid post-quantum policy (also offers non-CNSA groups). "
                                                 "NSS endpoints should use a CNSA2 policy"},
                        confidence="medium"))
    else:
        out.append(dict(algorithm="ECDH", primitive="key-agreement", function="key-establishment",
                        remediation="cloud-tls-policy", evidence=f"{kind} policy {v} has no post-quantum key exchange",
                        title=f"{kind} TLS policy without post-quantum key exchange"))
    return out


def _kms_spec_findings(value: str, provider: str) -> List[dict]:
    v = value.strip().strip("'\"").upper()
    if v.startswith(("SYMMETRIC", "HMAC", "GOOGLE_SYMMETRIC", "AES")):
        return []
    m = re.search(r"ML[_-]?DSA[_-]?(44|65|87)", v)
    if m:
        alg = f"ML-DSA-{m.group(1)}"
        return [dict(algorithm=alg, primitive="signature", function="authentication", remediation="kms",
                     evidence=f"{provider} key spec {v}", title=f"{provider} PQ signing key ({alg})")]
    m = re.search(r"ML[_-]?KEM[_-]?(512|768|1024)", v)
    if m:
        alg = f"ML-KEM-{m.group(1)}"
        return [dict(algorithm=alg, primitive="kem", function="key-establishment", remediation="kms",
                     evidence=f"{provider} key spec {v}", title=f"{provider} PQ KEM key ({alg})")]
    if "SLH_DSA" in v:
        return [dict(algorithm="SLH-DSA", primitive="signature", function="authentication", remediation="kms",
                     evidence=f"{provider} key spec {v}", title=f"{provider} SLH-DSA key")]
    size = re.search(r"(?:RSA[_-]?(?:\w+_)?)(1024|2048|3072|4096)|_(2048|3072|4096)_", v)
    if v.startswith("RSA") or "RSA" in v:
        ks = int((size.group(1) or size.group(2))) if size else None
        decrypt = "DECRYPT" in v or "OAEP" in v
        return [dict(algorithm="RSA", key_size=ks, primitive="pke" if decrypt else "signature",
                     function="data-at-rest" if decrypt else "authentication", remediation="kms",
                     evidence=f"{provider} key spec {v}", title=f"{provider} RSA key")]
    em = re.search(r"ED(?:WARDS)?(25519|448)", v)   # AWS ECC_NIST_EDWARDS25519, GCP EC_SIGN_ED25519
    if em:
        return [dict(algorithm="EdDSA", curve=f"Ed{em.group(1)}", primitive="signature", function="authentication",
                     remediation="kms", evidence=f"{provider} key spec {v}", title=f"{provider} EdDSA key")]
    cm = re.search(r"P[_-]?(256|384|521)|SECG_P256K1|SECP256K1", v)
    if v.startswith(("ECC", "EC")) or cm:
        curve = {"256": "P-256", "384": "P-384", "521": "P-521"}.get(cm.group(1) if cm and cm.group(1) else "", "secp256k1"
                                                                      if cm else None)
        return [dict(algorithm="ECDSA", curve=curve, primitive="signature", function="authentication", remediation="kms",
                     evidence=f"{provider} key spec {v}", title=f"{provider} EC key")]
    return []


def _acm_key_findings(value: str) -> List[dict]:
    v = value.strip().strip("'\"").upper()
    m = re.match(r"RSA_(\d+)", v)
    if m:
        return [dict(algorithm="RSA", key_size=int(m.group(1)), primitive="signature", function="certificate",
                     remediation="cert-reissue", evidence=f"certificate key algorithm {v}", title="Certificate key (RSA)",
                     fix_type="cert-reissue", nsa_action=4)]
    m = re.match(r"EC_(\w+)", v)
    if m:
        return [dict(algorithm="ECDSA", curve=norm_curve(m.group(1)), primitive="signature", function="certificate",
                     remediation="cert-reissue", evidence=f"certificate key algorithm {v}", title="Certificate key (ECDSA)",
                     fix_type="cert-reissue", nsa_action=4)]
    return []


def _rds_ca_findings(value: str) -> List[dict]:
    v = value.strip().strip("'\"").lower()
    if "ecc384" in v:
        return [dict(algorithm="ECDSA", curve="P-384", primitive="signature", function="certificate", remediation="db-tls",
                     evidence=f"RDS CA {v}", title="Database server CA (ECDSA P-384)", fix_type="config", nsa_action=4)]
    m = re.search(r"rsa(\d+)", v)
    ks = int(m.group(1)) if m else 2048
    return [dict(algorithm="RSA", key_size=ks, primitive="signature", function="certificate", remediation="db-tls",
                 evidence=f"RDS CA {v}", title="Database server CA (RSA)", fix_type="config", nsa_action=4)]


def _keyalg_findings(alg: str, size: Optional[str], curve: Optional[str], what: str, function: str = "certificate",
                     remediation: str = "cert-reissue") -> List[dict]:
    a = alg.strip().strip("'\"").upper()
    if a.startswith("RSA"):
        bits = int(size) if size and size.isdigit() and len(size) <= 6 else 2048   # bounded: file-wide attribute
        return [dict(algorithm="RSA", key_size=bits, primitive="signature",
                     function=function, remediation=remediation, evidence=f"{what}: RSA {size[:12] if size else '(default 2048)'}",
                     title=f"{what} uses RSA", fix_type="cert-reissue" if function == "certificate" else "config")]
    if a.startswith(("EC", "ECDSA")):
        cv = norm_curve(curve) if curve else {"256": "P-256", "384": "P-384", "521": "P-521"}.get(size or "", "P-256")
        return [dict(algorithm="ECDSA", curve=cv, primitive="signature", function=function, remediation=remediation,
                     evidence=f"{what}: ECDSA {cv}", title=f"{what} uses ECDSA",
                     fix_type="cert-reissue" if function == "certificate" else "config")]
    if a.startswith(("ED25519", "ED448")):
        return [dict(algorithm="EdDSA", primitive="signature", function=function, remediation=remediation,
                     evidence=f"{what}: {a}", title=f"{what} uses EdDSA",
                     fix_type="cert-reissue" if function == "certificate" else "config")]
    if "ML-DSA" in a or "MLDSA" in a:
        return [dict(algorithm=a.replace("MLDSA", "ML-DSA-"), primitive="signature", function=function,
                     remediation="none", evidence=f"{what}: {a}", title=f"{what} uses ML-DSA")]
    return []


# ------------------------------------------------------------ line rules

LineRule = Tuple[str, Set[str], "re.Pattern[str]", Callable[[str], List[dict]], int]


def _L(rid: str, kinds: Iterable[str], pattern: str, fn: Callable[[str], List[dict]], action: int = 2) -> LineRule:
    return (rid, set(kinds), re.compile(pattern), fn, action)


LINE_RULES: List[LineRule] = [
    _L("CFG-NGINX-PROTOCOLS", {"nginx"}, r"^\s*ssl_protocols\s+([^;#]+)", _proto_findings),
    _L("CFG-NGINX-GROUPS", {"nginx"}, r"^\s*ssl_(?:ecdh_curve|conf_command\s+(?:Groups|Curves))\s+([^;#]+)", _groups_findings),
    _L("CFG-APACHE-PROTOCOLS", {"apache"}, r"^\s*SSLProtocol\s+(.+)$", _proto_findings),
    _L("CFG-APACHE-GROUPS", {"apache"}, r"^\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(.+)$", _groups_findings),
    _L("CFG-HAPROXY-MINVER", {"haproxy"}, r"\bssl-min-ver\s+(\S+)", _min_version_findings),
    _L("CFG-HAPROXY-GROUPS", {"haproxy"}, r"(?:ssl-default-bind-curves|ssl-default-server-curves|\bcurves)\s+(\S+)",
       _groups_findings),
    _L("CFG-HAPROXY-NO-TLS13", {"haproxy"}, r"\b(no-tlsv13)\b",
       lambda v: [dict(algorithm="TLS1.2", primitive="protocol", function="transport", remediation="tls-config",
                       evidence="no-tlsv13 disables TLS 1.3", title="TLS 1.3 disabled")]),
    _L("CFG-ENVOY-MINVER", {"envoy"}, r"tls_minimum_protocol_version\"?\s*:\s*['\"]?(\w+)", _min_version_findings),
    _L("CFG-ENVOY-MAXVER", {"envoy"}, r"tls_maximum_protocol_version\"?\s*:\s*['\"]?(TLSv1_[012])",
       lambda v: _proto_findings(v.replace("_", "."))),
    _L("CFG-ENVOY-GROUPS", {"envoy"}, r"ecdh_curves\"?\s*:\s*\[([^\]]+)\]", _groups_findings),
    _L("CFG-TRAEFIK-MINVER", {"traefik"}, r"minVersion\s*[:=]\s*['\"]?(VersionTLS1[0-3])", _min_version_findings),
    _L("CFG-TRAEFIK-GROUPS", {"traefik"}, r"curvePreferences\s*[:=]\s*\[([^\]]+)\]", _groups_findings),
    _L("CFG-CADDY-PROTOCOLS", {"caddy"}, r"^\s*protocols\s+(tls1\.[0-3])", _min_version_findings),
    _L("CFG-CADDY-GROUPS", {"caddy"}, r"^\s*curves\s+(.+)$", _groups_findings),
    _L("CFG-SSH-KEX", {"sshd", "ssh"}, r"^\s*KexAlgorithms\s+(\S+)", _ssh_kex_findings, 5),
    _L("CFG-SSH-HOSTKEYALGS", {"sshd", "ssh"}, r"^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
                                               r"CASignatureAlgorithms)\s+(\S+)", _ssh_hostkey_findings, 5),
    _L("CFG-SSH-HOSTKEY", {"sshd"}, r"^\s*HostKey\s+\S*ssh_host_(rsa|dsa|ecdsa|ed25519)_key",
       lambda v: _ssh_hostkey_findings({"rsa": "rsa-sha2-512", "dsa": "ssh-dss", "ecdsa": "ecdsa-sha2-nistp256",
                                        "ed25519": "ssh-ed25519"}[v]), 5),
    _L("CFG-SSH-CIPHERS", {"sshd", "ssh"}, r"^\s*(?:Ciphers|MACs)\s+(\S+)", _ssh_cipher_findings, 5),
    _L("CFG-OPENSSL-MINPROTO", {"openssl"}, r"^\s*MinProtocol\s*=\s*(\S+)", _min_version_findings),
    _L("CFG-OPENSSL-GROUPS", {"openssl"}, r"^\s*(?:Groups|Curves)\s*=\s*(\S+)", _groups_findings),
    _L("CFG-STRONGSWAN-PROPOSALS", {"strongswan"}, r"^\s*(?:esp_)?proposals\s*=\s*(\S+)", _ipsec_findings, 5),
    _L("CFG-LIBRESWAN-IKE", {"libreswan"}, r"^\s*(?:ike|esp|phase2alg)\s*=\s*(\S+)", _ipsec_findings, 5),
    _L("CFG-JAVA-NAMEDGROUPS", {"java-security", "generic"}, r"jdk\.tls\.namedGroups\s*[=:]\s*['\"]?([^'\"\n]+)", _groups_findings),
    _L("CFG-JAVA-DISABLED", {"java-security"}, r"^\s*jdk\.tls\.disabledAlgorithms\s*=\s*(.+)$", _java_disabled),
    _L("CFG-TOMCAT-PROTOCOLS", {"tomcat"}, r"(?:sslEnabledProtocols|protocols)\s*=\s*\"([^\"]+)\"", _proto_findings),
    _L("CFG-SPRING-PROTOCOLS", {"spring", "generic"}, r"(?:server\.ssl\.enabled-protocols|enabled-protocols)\s*[=:]\s*\[?([^\]\n#]+)",
       _proto_findings),
    _L("CFG-K8S-INGRESS-PROTOCOLS", {"k8s"}, r"ssl-protocols\"?\s*:\s*['\"]?([^'\"\n]+)", _proto_findings),
    _L("CFG-K8S-INGRESS-GROUPS", {"k8s"}, r"ssl-ecdh-curve\"?\s*:\s*['\"]?([^'\"\n]+)", _groups_findings),
    _L("CFG-ISTIO-MINVER", {"k8s"}, r"minProtocolVersion\"?\s*:\s*['\"]?(TLSV1_[0-3]|TLS_AUTO)", _min_version_findings),
    _L("CFG-MIN-TLS", {"generic", "terraform", "cfn"},
       r"(?i)\b(?:min(?:imum)?_?tls_?version|min_?tls|tls_?min_?version|ssl_?min_?version|min_?protocol_?version|"
       r"minimumTlsVersion|minimalTlsVersion|MinimumTLSVersion|min_tls_version)\b\"?\s*[=:]\s*['\"]?([\w.]+)",
       _min_version_findings),
    _L("CFG-AWS-ELB-POLICY", {"terraform", "cfn"}, r"\b(?:ssl_policy|SslPolicy)\b\"?\s*[=:]\s*['\"]?([\w\-.]+)",
       lambda v: _aws_policy_findings(v, "ELB")),
    _L("CFG-AWS-CLOUDFRONT-MINPROTO", {"terraform", "cfn"},
       r"\b(?:minimum_protocol_version|MinimumProtocolVersion)\b\"?\s*[=:]\s*['\"]?([\w.\-]+)", _cloudfront_findings),
    _L("CFG-AWS-OPENSEARCH-TLS", {"terraform", "cfn"},
       r"\b(?:tls_security_policy|TLSSecurityPolicy)\b\"?\s*[=:]\s*['\"]?([\w.\-]+)", _opensearch_policy),
    _L("CFG-AWS-APIGW-POLICY", {"terraform", "cfn"}, r"\b(?:security_policy|SecurityPolicy)\b\"?\s*[=:]\s*['\"]?([\w\-.]+)",
       lambda v: _aws_policy_findings(v, "API Gateway")),
    _L("CFG-AWS-TRANSFER-POLICY", {"terraform", "cfn"},
       r"\b(?:security_policy_name|SecurityPolicyName)\b\"?\s*[=:]\s*['\"]?([\w\-.]+)",
       lambda v: _aws_policy_findings(v, "Transfer Family SSH/FTPS")),
    _L("CFG-AWS-KMS-SPEC", {"terraform", "cfn"},
       r"\b(?:customer_master_key_spec|key_spec|KeySpec|CustomerMasterKeySpec)\b\"?\s*[=:]\s*['\"]?([\w\-]+)",
       lambda v: _kms_spec_findings(v, "AWS KMS"), 5),
    _L("CFG-AWS-ACM-KEYALG", {"terraform", "cfn"}, r"\b(?:key_algorithm|KeyAlgorithm)\b\"?\s*[=:]\s*['\"]?(RSA_\d+|EC_\w+)",
       _acm_key_findings, 4),
    _L("CFG-AWS-RDS-CA", {"terraform", "cfn"}, r"\b(?:ca_cert_identifier|CACertificateIdentifier)\b\"?\s*[=:]\s*['\"]?([\w\-]+)",
       _rds_ca_findings, 4),
    _L("CFG-GCP-KMS-ALG", {"terraform"}, r"\balgorithm\s*=\s*\"((?:RSA|EC|PQ|ML)_[\w]+)\"",
       lambda v: _kms_spec_findings(v, "GCP KMS/CAS"), 5),
    _L("CFG-AZURE-KV-KEYTYPE", {"terraform"}, r"\bkey_type\s*=\s*\"(RSA|RSA-HSM|EC|EC-HSM)\"",
       lambda v: _keyalg_findings(v, None, None, "Azure Key Vault key", function="authentication", remediation="kms"), 5),
    _L("CFG-AZURE-APPGW-POLICY", {"terraform"}, r"\bpolicy_name\s*=\s*\"(AppGwSslPolicy\d+S?)\"",
       lambda v: _aws_policy_findings(v, "Azure App Gateway")),
]


# ------------------------------------------------------------ block rules

_HCL_RESOURCE = re.compile(r'(?m)^[ \t]*resource[ \t]+"([\w\-]+)"[ \t]+"([\w\-]+)"\s*\{')


class _Block(NamedTuple):
    rtype: str
    name: str
    line: int       # line of the `resource` header
    start: int      # offset of the header
    body: str
    offset: int     # offset of the body (just after "{")


def _hcl_blocks(text: str) -> List[_Block]:
    """Terraform resource blocks.

    A body ends at the brace closing its "{", and never runs past the next `resource` header (resources are top-level
    in HCL): an unbalanced brace in a string cannot pull the next resource's attributes into this one. All braces are
    paired in one pass, so many unclosed blocks stay linear."""
    heads = list(_HCL_RESOURCE.finditer(text))
    if not heads:
        return []
    close: Dict[int, int] = {}
    stack: List[int] = []
    for b in re.finditer(r"[{}]", text):
        if b.group() == "{":
            stack.append(b.start())
        elif stack:
            close[stack.pop()] = b.start()
    out: List[_Block] = []
    line, prev = 1, 0
    for k, m in enumerate(heads):
        line += text.count("\n", prev, m.start())
        prev = m.start()
        stop = min(close.get(m.end() - 1, len(text)), heads[k + 1].start() if k + 1 < len(heads) else len(text))
        out.append(_Block(m.group(1), m.group(2), line, m.start(), text[m.end():stop], m.end()))
    return out


def _attr_match(body: str, key: str):
    # `key = "value"` or `key = value`, optionally followed by an HCL comment (# ..., // ..., /* ... */)
    return re.search(rf'(?m)^[ \t]*{key}[ \t]*=[ \t]*(?:"([^"\n]*)"|([^\s"#/]+))[ \t]*(?:(?:#|//|/\*).*)?$', body)


def _attr(body: str, key: str) -> Optional[str]:
    m = _attr_match(body, key)
    if not m:
        return None
    return (m.group(1) if m.group(1) is not None else m.group(2)).strip() or None


# Azure Key Vault keys: key_type, key_size and curve are attributes of one block, so the size/curve is read there.
# Certificates nest key_type in certificate_policy.key_properties and get their own block finding (TF-AZURERM-...).
_AZ_KV_KEYS = ("azurerm_key_vault_key", "azurerm_key_vault_managed_hardware_security_module_key")
_AZ_KV_OWNED = _AZ_KV_KEYS + ("azurerm_key_vault_certificate",)
_AZ_KV_KEYTYPE = ("RSA", "RSA-HSM", "EC", "EC-HSM")


def _azure_kv_key(text: str, rel: str, b: _Block) -> List[Finding]:
    m = _attr_match(b.body, "key_type")
    kt = _attr(b.body, "key_type")
    if not m or kt not in _AZ_KV_KEYTYPE:
        return []
    # reported on the key_type line, with the line rule's id and snippet, so finding ids do not move
    pos = b.offset + m.start()
    end = text.find("\n", pos)
    snippet = text[pos:end if end >= 0 else len(text)].strip()
    return [_mk("CFG-AZURE-KV-KEYTYPE", d, rel, b.line + text.count("\n", b.start, pos), snippet, 5)
            for d in _keyalg_findings(kt, _attr(b.body, "key_size"), _attr(b.body, "curve"), "Azure Key Vault key",
                                      function="authentication", remediation="kms")]


def _block_lines(text: str, blocks: List[_Block], types: Tuple[str, ...]) -> Set[int]:
    """Line numbers covered by the resource blocks of these types (blocks never overlap, so this stays linear)."""
    lines: Set[int] = set()
    for b in blocks:
        if b.rtype in types:
            lines.update(range(b.line, b.line + text.count("\n", b.start, b.offset + len(b.body)) + 1))
    return lines


def _terraform_blocks(text: str, rel: str, blocks: List[_Block]) -> List[Finding]:
    out: List[Finding] = []
    for b in blocks:
        rtype, name, line, body = b.rtype, b.name, b.line, b.body
        if rtype in _AZ_KV_KEYS:
            out.extend(_azure_kv_key(text, rel, b))
            continue
        res = f"{rtype}.{name}"
        found: List[dict] = []
        if rtype == "tls_private_key" or rtype == "tls_self_signed_cert" and _attr(body, "algorithm"):
            alg = _attr(body, "algorithm") or "RSA"
            found = _keyalg_findings(alg, _attr(body, "rsa_bits"), _attr(body, "ecdsa_curve"), f"Terraform {res}",
                                     function="certificate")
        elif rtype == "aws_acm_certificate" and not _attr(body, "key_algorithm") and _attr(body, "domain_name") \
                and not _attr(body, "private_key"):
            found = _acm_key_findings("RSA_2048")
            for d in found:
                d["evidence"] += " (ACM default, key_algorithm is not set)"
        elif rtype in ("aws_lb_listener", "aws_alb_listener") and re.search(r'protocol\s*=\s*"(HTTPS|TLS)"', body) \
                and not _attr(body, "ssl_policy"):
            found = [dict(algorithm="ECDH", primitive="key-agreement", function="key-establishment",
                          remediation="cloud-tls-policy",
                          evidence="An HTTPS or TLS listener without ssl_policy uses the AWS default policy",
                          title="Load balancer listener relies on default TLS policy (no PQ)", confidence="medium")]
        elif rtype == "azurerm_key_vault_certificate":
            kt = _attr(body, "key_type")
            if kt:
                found = _keyalg_findings(kt, _attr(body, "key_size"), _attr(body, "curve"), f"Azure certificate {name}")
        for d in found:
            out.append(_mk("TF-" + rtype.upper().replace("_", "-"), d, rel, line, f'resource "{rtype}" "{name}"', 4))
    return out


def _yaml_docs(text: str) -> Iterable[Tuple[int, str]]:
    """Yield (first_line_number, document_text) for each '---' separated YAML document."""
    seps = list(re.finditer(r"(?m)^---[^\n]*$", text))
    starts = [0] + [m.end() for m in seps]
    stops = [m.start() for m in seps] + [len(text)]
    for s, e in zip(starts, stops):
        yield text.count("\n", 0, s) + 1, text[s:e]


def _k8s_docs(text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    for start_line, doc in _yaml_docs(text):
        if not re.search(r"(?m)^kind:\s*Certificate\s*$", doc) or "cert-manager.io" not in doc:
            continue
        alg = re.search(r"(?m)^[ \t]+algorithm:[ \t]*['\"]?(\w+)", doc)
        size = re.search(r"(?m)^[ \t]+size:[ \t]*(\d+)", doc)
        name = re.search(r"(?m)^[ \t]+name:[ \t]*(\S+)", doc)
        ns = re.search(r"(?m)^[ \t]+namespace:[ \t]*['\"]?([\w.-]+)", doc)
        secret = re.search(r"(?m)^[ \t]+secretName:[ \t]*['\"]?([\w.-]+)", doc)
        found = _keyalg_findings(alg.group(1) if alg else "RSA", size.group(1) if size else None, None,
                                 f"cert-manager Certificate {name.group(1) if name else ''}".strip())
        anchor = alg.start() if alg else max(doc.find("kind:"), 0)
        ln = start_line + doc[:anchor].count("\n")
        for d in found:
            if not alg:
                d["evidence"] += " (privateKey.algorithm is not set, so cert-manager defaults to RSA 2048)"
            if ns and secret:                       # the TLS secret it writes: links it to the live secret
                d["extra"] = {**(d.get("extra") or {}), "k8s_secret": f"{ns.group(1)}/{secret.group(1)}"}
            out.append(_mk("K8S-CERTMANAGER-KEY", d, rel, ln, (alg.group(0) if alg else "kind: Certificate").strip(), 4))
    return out


# MCUboot signature type (mcuboot boot/zephyr/Kconfig and Zephyr sysbuild, read 2026-12-05): the bootloader verifies
# each image with this algorithm. BOOT_SIGNATURE_TYPE_RSA_LEN is 2048 (the default) or 3072. NONE checks only a hash.
_MCUBOOT_SIGNATURE = re.compile(r"(?m)^[ \t]*(?:SB_)?CONFIG_BOOT_SIGNATURE_TYPE_(RSA|ECDSA_P256|ED25519)"
                                r"[ \t]*=[ \t]*y\b")
_MCUBOOT_RSA_LEN = re.compile(r"(?m)^[ \t]*(?:SB_)?CONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN[ \t]*=[ \t]*(\d{4})\b")


def _mcuboot_findings(text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    for m in _MCUBOOT_SIGNATURE.finditer(text):
        kind = m.group(1)
        d: Dict[str, Any] = dict(primitive="signature", function="firmware-signing", remediation="firmware-signing",
                                 fix_type="code", title="MCUboot image signature")
        if kind == "RSA":
            size = _MCUBOOT_RSA_LEN.search(text)
            d.update(algorithm="RSA", key_size=int(size.group(1)) if size else None,
                     evidence=f"MCUboot verifies images with RSA-{size.group(1)}" if size else
                     "MCUboot verifies images with RSA. This file does not set the RSA length. The MCUboot default "
                     "is 2048")
        elif kind == "ECDSA_P256":
            d.update(algorithm="ECDSA", curve="P-256", evidence="MCUboot verifies images with ECDSA P-256")
        else:
            d.update(algorithm="EdDSA", evidence="MCUboot verifies images with Ed25519")
        out.append(_mk("CFG-MCUBOOT-SIGNATURE", d, rel, text.count("\n", 0, m.start()) + 1, m.group(0).strip(), 4))
    return out


def _absence_checks(kinds: Set[str], text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    if "nginx" in kinds and re.search(r"(?m)^[ \t]*(?:listen\s+[^;]*\bssl\b|ssl_certificate\s)", text) and \
            not re.search(r"(?m)^[ \t]*ssl_(?:ecdh_curve|conf_command\s+(?:Groups|Curves))", text):
        ln = _first_line(text, r"(?m)^[ \t]*(?:listen\s+[^;]*\bssl\b|ssl_certificate\s)")
        out.append(_mk("CFG-NGINX-GROUPS-DEFAULT", dict(
            algorithm="ECDH", primitive="key-agreement", function="key-establishment", remediation="tls-config",
            evidence="ssl_ecdh_curve is not set. The groups come from the linked OpenSSL defaults (post-quantum only "
                     "if OpenSSL >= 3.5)",
            title="TLS server relies on library-default key-exchange groups", confidence="medium"), rel, ln, "", 2))
    if "sshd" in kinds and not re.search(r"(?m)^[ \t]*KexAlgorithms[ \t]+[^-\s]", text):
        out.append(_mk("CFG-SSH-KEX-DEFAULT", dict(
            algorithm="ECDH/DH (SSH)", primitive="key-agreement", function="key-establishment", remediation="ssh-kex",
            evidence="KexAlgorithms is not set. OpenSSH >= 10.0 defaults to mlkem768x25519-sha256. Older versions are "
                     "classical",
            title="SSH key exchange relies on OpenSSH defaults", confidence="low"), rel, 1, "", 5))
    return out


def _first_line(text: str, pattern: str) -> int:
    m = re.search(pattern, text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def _mk(rid: str, d: dict, rel: str, line: int, snippet: str, action: int) -> Finding:
    d = dict(d)
    if d.get("variant"):
        rid = f"{rid}-{d['variant']}"      # e.g. CFG-NGINX-PROTOCOLS-NO-TLS13: distinct issue per TLS state
    d.pop("variant", None)
    title = d.pop("title", rid)
    f = make_finding(rule_id=rid, category="config", title=title, algorithm=d.pop("algorithm"),
                     primitive=d.pop("primitive"), function=d.pop("function"), path=rel, line=line, snippet=snippet,
                     evidence=d.pop("evidence", ""), key_size=d.pop("key_size", None), curve=d.pop("curve", None),
                     fix_type=d.pop("fix_type", "config"), remediation=d.pop("remediation", None),
                     confidence=d.pop("confidence", "high"), nsa_action=d.pop("nsa_action", action),
                     status_override=d.pop("status_override", None), extra=d.pop("extra", None))
    return f


def scan_config(text: str, rel: str) -> List[Finding]:
    kinds = config_kinds(rel, text)
    out: List[Finding] = []
    lines = text.splitlines()
    active = [r for r in LINE_RULES if r[1] & kinds]
    for idx, line in enumerate(lines, 1):
        s = line.lstrip()
        if not s or s.startswith(("#", "//", ";")) or len(line) > 2000:
            continue
        for rid, _kinds, rx, fn, action in active:
            m = rx.search(line)
            if not m:
                continue
            for d in fn(m.group(1)):
                out.append(_mk(rid, d, rel, idx, line.strip(), action))
    if "terraform" in kinds:
        blocks = _hcl_blocks(text)
        # key_type inside a Key Vault key/certificate block is read by the block rules with its size and curve
        owned = _block_lines(text, blocks, _AZ_KV_OWNED)
        out = [f for f in out if not (f.rule_id == "CFG-AZURE-KV-KEYTYPE" and f.line in owned)]
        out.extend(_terraform_blocks(text, rel, blocks))
    if "k8s" in kinds:
        out.extend(_k8s_docs(text, rel))
    if "mcuboot" in kinds:
        out.extend(_mcuboot_findings(text, rel))
    out.extend(_absence_checks(kinds, text, rel))
    # multi-line YAML group lists (envoy/traefik/istio):  ecdh_curves:\n - X25519 ...
    for m in re.finditer(r"(?m)^([ \t]*)(ecdh_curves|curvePreferences|ecdhCurves)[ \t]*:[ \t]*\n((?:\1[ \t]*-[ \t]*\S+[ \t]*\n?)+)", text):
        value = " ".join(re.findall(r"-\s*['\"]?([\w\-]+)", m.group(3)))
        ln = text.count("\n", 0, m.start()) + 1
        for d in _groups_findings(value):
            out.append(_mk("CFG-YAML-GROUPS", d, rel, ln, m.group(0).strip().splitlines()[0], 2))
    out = _dedupe(out)
    # TLS findings take the host names their file names: they link them to the live endpoint (links.py)
    hosts = [endpoint(h) for h in iac_hostnames(text)] if any(endpoint_finding(f) for f in out) else []
    for f in out:
        if hosts and endpoint_finding(f):
            f.extra["endpoints"] = list(hosts)
    return out


def _dedupe(fs: List[Finding]) -> List[Finding]:
    seen: Dict[Tuple[str, int, str], Finding] = {}
    for f in fs:
        key = (f.path, f.line, f.algorithm + f.title)
        if key not in seen:
            seen[key] = f
    return list(seen.values())


__all__ = ["scan_config", "is_config_file", "config_kinds", "protocols_enabled",
           "INFO", "PQ_SAFE", "PQ_PRESTANDARD", "QUANTUM_VULNERABLE"]

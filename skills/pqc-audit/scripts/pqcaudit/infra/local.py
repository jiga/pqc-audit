"""Local host collector (read-only): crypto runtimes, OpenSSL/OpenSSH/Java configuration, SSH host and
user public keys, and the system trust store.  Never reads private keys."""
from __future__ import annotations

import os
import platform
import re
import socket
from collections import Counter
from typing import List, Optional, Tuple

from ..asn1 import parse_pem_blocks
from ..model import PQ_NONCOMPLIANT, QUANTUM_VULNERABLE, Finding
from ..scanners.configs import _ssh_kex_findings, scan_config
from ..scanners.material import scan_material
from .base import Collector, info, unknown, version_tuple

V = Tuple[int, ...]

# name, argv, version regex, NIST-PQ minimum, CNSA-2.0 minimum (None = never), what the minimum brings
RUNTIMES: List[Tuple[str, List[str], str, V, Optional[V], str]] = [
    ("OpenSSL", ["openssl", "version"], r"OpenSSL (\d+)\.(\d+)\.(\d+)", (3, 5, 0), (3, 5, 0),
     "OpenSSL 3.5+ has ML-KEM, ML-DSA, SLH-DSA and hybrid TLS groups, including SecP384r1MLKEM1024 "
     "(X25519MLKEM768 is the default)"),
    ("OpenSSH", ["ssh", "-V"], r"OpenSSH_(\d+)\.(\d+)", (9, 9), None,
     "OpenSSH 9.9+ has mlkem768x25519-sha256 (the default from 10.0). OpenSSH 10.6+ has ssh-mldsa44-ed25519 "
     "post-quantum host and user keys. Upstream OpenSSH has no ML-KEM-1024 (CNSA 2.0) key exchange"),
    ("Go", ["go", "version"], r"go(\d+)\.(\d+)(?:\.(\d+))?", (1, 24), (1, 26),
     "Go 1.24+ has crypto/mlkem and X25519MLKEM768 as the default. Go 1.26+ adds SecP384r1MLKEM1024. "
     "Go 1.27+ adds crypto/mldsa"),
    ("Java", ["java", "-version"], r'version "(\d+)(?:\.(\d+))?', (27,), (27,),
     "JDK 24+ has ML-KEM and ML-DSA APIs (JEP 496 and 497). JDK 27+ adds hybrid TLS groups (JEP 527)"),
    ("Node.js", ["node", "--version"], r"v(\d+)\.(\d+)\.(\d+)", (24, 7, 0), (24, 7, 0),
     "Node 24.7+ has ML-KEM and ML-DSA in node:crypto. Its TLS groups come from the bundled OpenSSL 3.5"),
    ("Python ssl", ["python3", "-c", "import ssl,sys;print(sys.version.split()[0], ssl.OPENSSL_VERSION)"],
     r"OpenSSL (\d+)\.(\d+)\.(\d+)", (3, 5, 0), (3, 5, 0),
     "Python linked to OpenSSL 3.5+ gets post-quantum groups by default. SSLContext.set_groups() needs Python "
     "3.15"),
    (".NET", ["dotnet", "--version"], r"^(\d+)\.(\d+)", (10,), (10,),
     ".NET 10+ has System.Security.Cryptography.MLKem and MLDsa (the platform cryptography must support them)"),
]

TRUST_STORES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem")


def _fmt(v: V) -> str:
    return ".".join(str(x) for x in v)


class LocalCollector(Collector):
    name = "local"

    def collect(self) -> None:
        hn = self.r.fact(["hostname"], socket.gethostname, self.name) or "localhost"
        self.system = self.r.fact(["platform"], platform.system, self.name) or ""
        self.home = self.r.fact(["home"], lambda: os.path.expanduser("~"), self.name) or "~"
        self.target = self.comp = f"host:{hn}"
        self.prefix = f"host:{hn}:"
        self.ssh_version: Optional[V] = None
        self._runtimes()
        self._openssl_config()
        self._ssh()
        self._trust_store()
        self._java_security()

    def res(self, path: str) -> str:
        if self.home and path.startswith(self.home + "/"):
            path = "~" + path[len(self.home):]
        return self.prefix + path

    # ----------------------------------------------------------------- runtimes
    def _runtimes(self) -> None:
        for name, argv, rx, nist_min, cnsa_min, what in RUNTIMES:
            if not self.r.have(argv[0]):
                continue
            out = self.sh(argv, quiet=True, both=True)
            if out is None:
                continue
            first = out.strip().splitlines()[0] if out.strip() else ""
            if name == "OpenSSL" and "LibreSSL" in out:
                self.add("HOST-RUNTIME", dict(
                    algorithm=first[:40], primitive="library", function="capability", fix_type="library-upgrade",
                    remediation="runtime-upgrade", title="LibreSSL is the default openssl",
                    evidence=f"{first}. The post-quantum support of LibreSSL differs from OpenSSL. Check the release notes "
                             "for ML-KEM groups",
                    status_override=unknown("Verify that LibreSSL supports ML-KEM hybrid groups")),
                    self.res(argv[0]), self.comp, action=5, snippet=first)
                continue
            v = version_tuple(out, rx)
            if not v:
                continue
            if name == "OpenSSH":
                self.ssh_version = v
            label = f"Python {first.split()[0]} (OpenSSL {_fmt(v)})" if name == "Python ssl" else f"{name} {_fmt(v)}"
            if v < nist_min:
                st = {"status": QUANTUM_VULNERABLE, "nist_pq_safe": False, "cnsa2_compliant": False,
                      "note": f"Below {name} {_fmt(nist_min)}, so no standard post-quantum key exchange"}
                title = f"{label} cannot negotiate post-quantum key exchange"
            elif cnsa_min is None or v < cnsa_min:
                cnsa = (f"CNSA 2.0 parameters need {name} {_fmt(cnsa_min)}" if cnsa_min else
                        f"No {name} version has CNSA 2.0 parameters")
                st = {"status": PQ_NONCOMPLIANT, "nist_pq_safe": True, "cnsa2_compliant": False,
                      "note": f"Post-quantum capable (NIST). {cnsa}"}
                title = f"{label} is PQ-capable but not at CNSA 2.0 parameters"
            else:
                st = info(f"{name} {_fmt(v)} supports CNSA 2.0 post-quantum algorithms")
                title = f"{label} supports post-quantum algorithms"
            self.add("HOST-RUNTIME", dict(
                algorithm=label, primitive="library", function="capability", fix_type="library-upgrade",
                remediation="ssh-kex" if name == "OpenSSH" else "runtime-upgrade", title=title,
                evidence=f"{first[:120]}. {what}", status_override=st),
                self.res(argv[0]), self.comp, action=5, snippet=first[:120], extra={"runtime": name, "version": _fmt(v)})

    # ----------------------------------------------------------------- configs
    def _scan(self, path: str, rewrite: Optional[dict] = None) -> List[Finding]:
        text = self.r.read(path, self.name)
        if text is None:
            return []
        self.stats["files_read"] += 1
        kept = []
        for f in scan_config(text, self.res(path)):
            if rewrite and f.rule_id in rewrite:
                continue
            k = self.keep(f, self.comp, category="infra")
            if k:
                kept.append(k)
        return kept

    def _openssl_config(self) -> None:
        out = self.sh(["openssl", "version", "-d"], quiet=True) if self.r.have("openssl") else None
        m = re.search(r'OPENSSLDIR:\s*"([^"]+)"', out or "")
        if m:
            self.openssldir = m.group(1)
            self._scan(os.path.join(m.group(1), "openssl.cnf"))

    def _ssh(self) -> None:
        default_kex = ""
        if self.r.have("ssh"):
            out = self.sh(["ssh", "-G", "-F", "/dev/null", "pqc-audit.invalid"], quiet=True) or ""
            m = re.search(r"(?m)^kexalgorithms\s+(\S+)", out)
            if m:
                default_kex = m.group(1)
                ver = f"OpenSSH {_fmt(self.ssh_version)}" if self.ssh_version else "OpenSSH"
                for d in _ssh_kex_findings(default_kex):
                    d = dict(d, title=f"SSH client default key exchange ({ver})",
                             evidence=f"compiled-in default KexAlgorithms: {default_kex[:150]}")
                    self.add("HOST-SSH-CLIENT-KEX", d, self.res("ssh (built-in defaults)"), self.comp, action=5)
        for p in ["/etc/ssh/ssh_config"] + self.r.glob("/etc/ssh/ssh_config.d/*", self.name) + \
                [os.path.join(self.home, ".ssh", "config")]:
            self._scan(p)
        sshd_files = ["/etc/ssh/sshd_config"] + self.r.glob("/etc/ssh/sshd_config.d/*", self.name)
        sets_kex = False
        for p in sshd_files:
            text = self.r.read(p, self.name) or ""
            sets_kex = sets_kex or bool(re.search(r"(?m)^[ \t]*KexAlgorithms\s", text))
        for p in sshd_files:
            self._scan(p, rewrite={"CFG-SSH-KEX-DEFAULT": True})
        if not sets_kex and default_kex and any(self.r.read(p, self.name) for p in sshd_files):
            for d in _ssh_kex_findings(default_kex):
                d = dict(d, title="sshd key exchange uses OpenSSH defaults", confidence="medium",
                         evidence=f"no KexAlgorithms in sshd_config; this host's OpenSSH defaults: {default_kex[:140]}")
                self.add("HOST-SSHD-KEX-DEFAULT", d, self.res("/etc/ssh/sshd_config"), self.comp, action=5)
        for p in self.r.glob("/etc/ssh/ssh_host_*_key.pub", self.name):
            self._pubkeys(p, "HOST-SSH-HOSTKEY", "SSH host key", "ssh-hostkeys")
        for p in self.r.glob(os.path.join(self.home, ".ssh", "*.pub"), self.name):
            self._pubkeys(p, "HOST-SSH-USERKEY", "SSH user key", "ssh-keys")
        ak = os.path.join(self.home, ".ssh", "authorized_keys")
        self._pubkeys(ak, "HOST-SSH-AUTHORIZED-KEY", "Authorized SSH login key", "ssh-keys")

    def _pubkeys(self, path: str, rule: str, what: str, remediation: str) -> None:
        text = self.r.read(path, self.name)
        if not text:
            return
        for f in scan_material(text, self.res(path)):
            if f.rule_id != "SSH-PUBKEY":
                continue
            f.rule_id = rule
            f.title = f.title.replace("SSH public key", what)
            f.remediation = remediation
            self.keep(f, self.comp, category="infra")

    # ----------------------------------------------------------------- trust
    def _trust_store(self) -> None:
        stores: List[Tuple[str, str]] = []
        if self.system == "Darwin" and self.r.have("security"):
            pem = self.sh(["security", "find-certificate", "-a", "-p",
                           "/System/Library/Keychains/SystemRootCertificates.keychain"], quiet=True)
            if pem:
                stores.append(("macOS System Roots", pem))
        for p in TRUST_STORES + ((os.path.join(self.openssldir, "cert.pem"),) if getattr(self, "openssldir", "") else ()):
            text = self.r.read(p, self.name)
            if text and "BEGIN CERTIFICATE" in text:
                stores.append((p, text))
                if self.system != "Darwin":
                    break
        for label, pem in stores:
            algs: Counter = Counter()
            for _label, _off, inf in parse_pem_blocks(pem):
                if inf.get("type") == "certificate":
                    algs[str(inf.get("key_algorithm") or "unknown")] += 1
            if not algs:
                continue
            n = sum(algs.values())
            pq = sum(c for a, c in algs.items() if a.startswith(("ML-DSA", "SLH-DSA")))
            summary = ", ".join(f"{a} {c}" for a, c in algs.most_common())
            st = info(f"Post-quantum roots: {pq}") if pq else \
                {"status": QUANTUM_VULNERABLE, "nist_pq_safe": False, "cnsa2_compliant": False,
                 "note": "No ML-DSA roots of trust yet"}
            self.add("HOST-TRUST-STORE", dict(
                algorithm="RSA/ECDSA" if not pq else "ML-DSA", primitive="signature", function="pki-ca",
                fix_type="vendor", remediation="pki-ca", confidence="medium",
                title=f"System trust store has {'no ' if not pq else ''}post-quantum roots",
                evidence=f"{label}: {n} roots ({summary})", status_override=st),
                self.res(label), self.comp, action=3, extra={"roots": dict(algs)})

    def _java_security(self) -> None:
        if not self.r.have("java"):
            return
        out = self.sh(["java", "-XshowSettings:properties", "-version"], quiet=True, both=True) or ""
        m = re.search(r"(?m)^[ \t]*java\.home = (.+)$", out)
        if not m:
            return
        home = m.group(1).strip()
        for p in (os.path.join(home, "conf", "security", "java.security"),
                  os.path.join(home, "lib", "security", "java.security")):
            if self._scan(p) or self.r.read(p, self.name) is not None:
                break

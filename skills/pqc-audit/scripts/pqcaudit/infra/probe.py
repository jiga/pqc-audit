"""Live endpoint probes: which key-exchange groups, protocol versions and certificates a TLS or SSH
endpoint actually offers.  This is the ground truth behind NSA action 2 ("TLS 1.3 with PQ/hybrid groups").

TLS uses `openssl s_client` (OpenSSL >= 3.5 needed for the ML-KEM groups; override the binary with the
PQC_OPENSSL environment variable).  Every group is offered ALONE, so a successful handshake proves the server
accepts it:  SecP384r1MLKEM1024 (CNSA 2.0 hybrid), MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, classical.
SSH uses `ssh -vv` with every authentication method disabled: the server's KEXINIT proposal (key exchange and
host-key algorithms) is read and the client disconnects without logging in or running anything.

Only hosts the user lists, or that come from their own IaC / infra inventory, are probed.
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from ..asn1 import parse_pem_blocks
from ..model import read_json
from ..rules.algorithms import classify_group_list
from ..scanners.configs import _proto_findings, _ssh_hostkey_findings, _ssh_kex_findings
from ..scanners.material import _cert_findings
from .base import Collector, Runner, version_tuple

PQ_GROUPS = ["SecP384r1MLKEM1024", "MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768"]
CLASSICAL = "X25519:secp256r1:secp384r1:secp521r1:x448:ffdhe2048:ffdhe3072"
ALL_GROUPS = ":".join(PQ_GROUPS) + ":" + CLASSICAL   # first probe: let the server pick its preferred group
LEGACY = [("TLSv1.2", ["-tls1_2"]), ("TLSv1.1", ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"]),
          ("TLSv1", ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"])]
SHOWN = {"TLSv1.3": "TLS 1.3", "TLSv1.2": "TLS 1.2", "TLSv1.1": "TLS 1.1", "TLSv1": "TLS 1.0"}
SCHEMES = {"https": 443, "tls": 443, "smtp": 25, "submission": 587, "imap": 143, "pop3": 110, "ftp": 21,
           "postgres": 5432, "mysql": 3306, "ldap": 389, "xmpp": 5222, "ssh": 22}
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 5432: "postgres", 3306: "mysql",
                  389: "ldap", 5222: "xmpp"}
UNREACHABLE = re.compile(r"connect:errno|Connection refused|timed out|nodename nor servname|Name or service not known|"
                         r"No route to host|Network is unreachable|getaddrinfo|BIO_lookup|Could not resolve", re.I)
MAX_TARGETS = 256
VALID_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$")


# ---------------------------------------------------------------- targets
def redact(raw: str) -> str:
    """A target as typed, minus anything up to its last '@' (user:password): safe to show in messages."""
    return re.sub(r"^((?:[A-Za-z0-9+]+://)?).*@", r"\1***@", raw.strip())


def _parse(raw: str, default_port: int = 443, ssh_only: bool = False) -> Tuple[Optional[Dict[str, Any]], str]:
    """host[:port], [IPv6]:port, bare IPv6 or scheme://[user@]host[:port][/path] -> (target, "");
    (None, reason) when invalid; (None, "") for blanks and comments.  Credentials are dropped, never kept."""
    s = raw.strip()
    if not s or s.startswith("#"):
        return None, ""
    scheme = ""
    m = re.match(r"^([a-z0-9+]+)://(.*)$", s, re.I)
    if m:
        scheme, s = m.group(1).lower(), m.group(2)
    if ssh_only and scheme != "ssh":
        return None, f"--ssh takes host[:port] or ssh://host[:port], not {scheme}://"
    authority = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" in s and "@" not in authority:           # e.g. a password with a '/': which part is the host is unclear
        return None, "'@' after the host name: percent-encode the user info, or leave it out"
    s = authority.rsplit("@", 1)[-1]
    port_s: Optional[str] = None
    m6 = re.match(r"^\[([^\]]*)\](?::(.*))?$", s)
    if m6:
        host, port_s = m6.group(1), m6.group(2)
    elif s.count(":") == 1:
        host, port_s = s.split(":")
    else:
        host = s                                    # a name, or a bare IPv6 address (default port)
    if port_s is not None and not (port_s.isascii() and port_s.isdigit()):
        return None, "port is not a number"
    port = int(port_s) if port_s else None
    if port is not None and not 0 < port < 65536:
        return None, f"port {port} out of range"
    # targets can come from repo IaC (untrusted): accept only DNS names / IP literals, never anything that a
    # CLI could read as an option (e.g. "-oProxyCommand=...")
    if m6 or ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None, "not a valid IPv6 address"
    elif not VALID_HOST.match(host):
        return None, "not a valid host name"
    port = port or SCHEMES.get(scheme) or default_port
    starttls = scheme if scheme in ("smtp", "imap", "pop3", "ftp", "postgres", "mysql", "ldap", "xmpp") else \
        ("smtp" if scheme == "submission" else STARTTLS_PORTS.get(port, "") if not scheme else "")
    return {"host": host.lower(), "port": port, "starttls": starttls, "ssh": scheme == "ssh" or port == 22}, ""


def parse_target(raw: str, default_port: int = 443) -> Optional[Dict[str, Any]]:
    return _parse(raw, default_port)[0]


def _hostport(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


HOST_PATTERNS = [
    re.compile(r"(?m)^[ \t]*server_name\s+([^;#]+);"),                                  # nginx
    re.compile(r"(?m)^[ \t]*Server(?:Name|Alias)[ \t]+(.+)$"),                              # apache
    re.compile(r"(?m)^[ \t]*(?:-[ \t]*)?host:[ \t]*[\"']?([A-Za-z0-9.-]+)"),                   # k8s ingress rules
    re.compile(r"\b(?:domain_name|hostname|server_name|fqdn)\s*=\s*\"([A-Za-z0-9.-]+)\""),  # terraform
    re.compile(r"Host(?:SNI)?\(`([A-Za-z0-9.-]+)`\)"),                                 # traefik rules
]
# YAML lists read only under keys that hold endpoint names (ingress / Istio tls.hosts, Gateway API hostnames,
# cert-manager dnsNames, Traefik domains + sans, CloudFormation SubjectAlternativeNames): other lists - CI runner
# labels, build matrices, registry allow-lists - hold dotted names that are not endpoints
YAML_HOST_KEY = re.compile(r"^([ \t]*(?:-[ \t]+)?)(?:hosts|hostnames|dnsNames|domains|sans|subjectAlternativeNames)"
                           r"[ \t]*:[ \t]*(.*)$", re.I)
YAML_ITEM = re.compile(r"^([ \t]*)-[ \t]*(.*)$")
SKIP_HOSTS = re.compile(r"(^|\.)(localhost|example\.(com|org|net)|invalid|test|local|cluster\.local)$|^_$|\*|\$|\{", re.I)
# container registries: image references, not the user's endpoints
REGISTRY_HOSTS = re.compile(r"^(?:(?:index\.|registry-1\.)?docker\.io|ghcr\.io|quay\.io|(?:[\w-]+\.)?gcr\.io|"
                            r"registry\.gitlab\.com|mcr\.microsoft\.com|public\.ecr\.aws|registry\.k8s\.io|"
                            r"[\w.-]+\.(?:pkg\.dev|azurecr\.io)|\d+\.dkr\.ecr\.[\w-]+\.amazonaws\.com)$", re.I)


def _yaml_host_lists(text: str) -> List[str]:
    out: List[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = YAML_HOST_KEY.match(line)
        if not m:
            continue
        rest = re.sub(r"\s#.*$", "", m.group(2)).strip()
        if rest.startswith("["):                    # flow list: hosts: [a.example.io, b.example.io]
            out += rest.strip("[]").split(",")
            continue
        if rest:                                    # a scalar, block scalar or mapping value: not a list
            continue
        col = len(m.group(1).expandtabs())
        for nxt in lines[i + 1:]:
            if not nxt.strip() or nxt.lstrip().startswith("#"):
                continue
            item = YAML_ITEM.match(nxt)
            if not item or len(item.group(1).expandtabs()) < col:
                break
            out.append(item.group(2))
    return out


def hosts_from_iac(target: str) -> List[Dict[str, Any]]:
    from ..scanners.common import WalkOptions, read_text, walk
    from ..scanners.configs import is_config_file
    found: Dict[str, Dict[str, Any]] = {}
    for ap, rel in walk(target, WalkOptions()):
        if not is_config_file(rel):
            continue
        text = read_text(ap) or ""
        for value in [m.group(1) for rx in HOST_PATTERNS for m in rx.finditer(text)] + _yaml_host_lists(text):
            for h in value.split():
                h = h.strip("\"';,").lower().rstrip(".")
                if "." not in h or not VALID_HOST.match(h) or SKIP_HOSTS.search(h) or REGISTRY_HOSTS.match(h) or \
                        re.match(r"^[\d.]+$", h) or re.search(r"\.(conf|ya?ml|json|tf|pem|crt|key|txt|sh|py|js|html)$", h):
                    continue
                found.setdefault(f"{h}:443", {"host": h, "port": 443, "starttls": "", "ssh": False,
                                              "source": f"iac:{rel}"})
    return list(found.values())


def hosts_from_infra(outdir: str) -> List[Dict[str, Any]]:
    import glob
    found = []
    for p in sorted(glob.glob(os.path.join(outdir, "infra-*.json"))):
        for h in (read_json(p) or {}).get("hosts", []):
            t = parse_target(_hostport(str(h["host"]), h["port"]))
            if t:
                t["source"] = f"infra:{h.get('source', os.path.basename(p))}"
                found.append(t)
    return found


def targets_from_args(args: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    raw: List[Tuple[str, int, str, bool]] = []      # text, default port, source, --ssh
    for t in (getattr(args, "targets", None) or "").split(","):
        raw.append((t, 443, "cli", False))
    for t in (getattr(args, "ssh", None) or "").split(","):
        if t.strip():
            raw.append((t if "://" in t else f"ssh://{t.strip()}", 22, "cli", True))
    tf = getattr(args, "targets_file", None)
    if tf:
        with open(tf, encoding="utf-8") as fh:
            raw.extend((line.split("#", 1)[0], 443, f"file:{os.path.basename(tf)}", False) for line in fh)
    targets: List[Dict[str, Any]] = []
    bad: List[str] = []
    for s, dport, src, ssh_only in raw:
        t, why = _parse(s, dport, ssh_only)
        if t:
            t["source"] = src
            targets.append(t)
        elif why:
            bad.append(f"{redact(s)} ({why})")
    # the user typed these: refuse rather than probe something else (IaC / infra hosts are filtered instead)
    if bad:
        raise SystemExit(f"invalid target{'s' if len(bad) > 1 else ''}: " + "; ".join(bad[:10]))
    target_dir = os.path.abspath(getattr(args, "target", ".") or ".")
    if getattr(args, "from_iac", False):
        targets.extend(hosts_from_iac(target_dir))
    if getattr(args, "from_infra", False):
        out = os.path.abspath(getattr(args, "out", None) or os.path.join(target_dir, "pqc-audit-report"))
        targets.extend(hosts_from_infra(out))
    seen, tls, ssh = set(), [], []
    for t in targets:
        key = (t["host"], t["port"])
        if key in seen:
            continue
        seen.add(key)
        (ssh if t["ssh"] else tls).append(t)
    return tls[:MAX_TARGETS], ssh[:MAX_TARGETS]


# ---------------------------------------------------------------- probing
def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


class ProbeCollector(Collector):
    name = "probe"

    def __init__(self, runner: Runner, timeout: int):
        super().__init__(runner, None)
        self.timeout = timeout
        self.openssl = os.environ.get("PQC_OPENSSL", "openssl")
        self.results: List[Dict[str, Any]] = []

    def check_client(self) -> Optional[str]:
        out = self.r.run([self.openssl, "version"], collector=self.name)
        v = version_tuple(out.stdout, r"OpenSSL (\d+)\.(\d+)\.(\d+)")
        if out.rc != 0 or not v:
            return f"{self.openssl} not usable ({(out.stderr or out.stdout).strip()[:80]})"
        if v < (3, 5, 0):
            return (f"{out.stdout.strip()} cannot offer ML-KEM groups: install OpenSSL >= 3.5 and set "
                    f"PQC_OPENSSL=/path/to/openssl")
        return None

    def s_client(self, t: Dict[str, Any], extra: List[str]) -> Tuple[int, str]:
        host = t["host"]
        argv = [self.openssl, "s_client", "-connect", _hostport(host, t["port"])]
        if not _is_ip(host):
            argv += ["-servername", host]
        if t.get("starttls"):
            argv += ["-starttls", t["starttls"]]
        res = self.r.run(argv + extra, timeout=self.timeout, collector=self.name)
        return res.rc, res.stdout + "\n" + res.stderr

    def probe_tls(self, t: Dict[str, Any]) -> Dict[str, Any]:
        host, port = t["host"], t["port"]
        rec: Dict[str, Any] = {"host": host, "port": port, "type": "tls", "source": t.get("source", ""),
                               "groups": {}, "versions": {}}
        _rc, out = self.s_client(t, ["-showcerts", "-groups", ALL_GROUPS])
        if not self._handshake_ok(out) and UNREACHABLE.search(out):
            rec["error"] = "unreachable"
            rec["detail"] = " | ".join(out.strip().splitlines()[-2:])[:300]
            return rec
        self._chain(rec, out)
        for g in PQ_GROUPS + ["classical"]:
            _rc, o = self.s_client(t, ["-tls1_3", "-groups", CLASSICAL if g == "classical" else g, "-brief"])
            ok = "Protocol version: TLSv1.3" in o
            neg = re.search(r"Negotiated TLS1\.3 group: (\S+)", o)
            rec["groups"][g] = (neg.group(1) if neg else "yes") if ok else False
        rec["versions"]["TLSv1.3"] = any(v for v in rec["groups"].values())
        for ver, flags in LEGACY:
            _rc, o = self.s_client(t, flags + ["-brief"])
            rec["versions"][ver] = f"Protocol version: {ver}\n" in o + "\n"
            if rec["versions"][ver] and not rec.get("certs"):
                self._chain(rec, self.s_client(t, flags + ["-showcerts"])[1])
        if not any(rec["versions"].values()):
            rec["error"] = "handshake failed"
            rec["detail"] = " | ".join(out.strip().splitlines()[-2:])[:300]
        return rec

    @staticmethod
    def _handshake_ok(out: str) -> bool:
        return bool(re.search(r"(?m)^(?:New, TLS|Protocol version: )", out))

    @staticmethod
    def _chain(rec: Dict[str, Any], out: str) -> None:
        if not ProbeCollector._handshake_ok(out):
            return
        g = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
        rec["preferred_group"] = g.group(1) if g else rec.get("preferred_group")
        sig = re.search(r"Peer signature type: (\S+)", out)
        rec["peer_signature"] = sig.group(1) if sig else rec.get("peer_signature")
        rec["certs"] = [(label, inf) for label, _o, inf in parse_pem_blocks(out) if inf.get("type") == "certificate"]

    def tls_findings(self, rec: Dict[str, Any]) -> None:
        host, port = rec["host"], rec["port"]
        res, comp = f"endpoint:{host}:{port}", f"endpoint:{host}"
        accepted = [g for g in PQ_GROUPS if rec["groups"].get(g)]
        rejected = [g for g in PQ_GROUPS if not rec["groups"].get(g)]
        classical = bool(rec["groups"].get("classical"))
        cls = classify_group_list(" ".join(accepted))
        detail = (f"accepts {', '.join(accepted) or 'no ML-KEM group'}; rejects {', '.join(rejected) or 'none'}; "
                  f"classical groups {'accepted' if classical else 'refused'}"
                  + (f"; server prefers {rec['preferred_group']}" if rec.get("preferred_group") else ""))
        if rec["versions"].get("TLSv1.3") or rec["versions"].get("TLSv1.2"):
            alg = accepted[0] if accepted else "ECDHE (classical)"
            self.add("PROBE-TLS-KEX", dict(
                algorithm=alg, primitive="key-agreement", function="key-establishment", remediation="tls-config",
                title="Endpoint negotiates CNSA 2.0 post-quantum key exchange" if cls["cnsa2_compliant"] else
                "Endpoint negotiates hybrid post-quantum key exchange (not CNSA 2.0)" if cls["nist_pq_safe"] else
                "Endpoint offers only classical key exchange",
                evidence=detail, status_override=cls,
                extra={"groups": rec["groups"], "versions": rec["versions"]}),
                res, comp, category="endpoint", host=host, snippet=f"{host}:{port} groups")
        enabled = [v for v in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3") if rec["versions"].get(v)]
        for d in _proto_findings(" ".join(enabled)):
            d["evidence"] = f"handshake succeeded with {', '.join(SHOWN[v] for v in enabled)}"
            d["title"] = d["title"].replace("enabled", "accepted")
            self.add("PROBE-TLS-PROTOCOL", d, res, comp, category="endpoint", host=host,
                     snippet=f"{host}:{port} protocols")
        for idx, (label, inf) in enumerate(rec.get("certs", [])[:2]):
            for f in _cert_findings(inf, res, 0, label, as_of=self.r.recorded_on):
                f.rule_id = "PROBE-TLS-CERT" if idx == 0 and f.rule_id == "CERT-KEY" else \
                    ("PROBE-TLS-CA" if f.rule_id in ("CERT-CA-KEY", "CERT-KEY") else f.rule_id)
                f.extra.update(chain_index=idx, peer_signature=rec.get("peer_signature"))
                self.keep(f, comp, host=host)

    def probe_ssh(self, t: Dict[str, Any]) -> Dict[str, Any]:
        host, port = t["host"], t["port"]
        rec: Dict[str, Any] = {"host": host, "port": port, "type": "ssh", "source": t.get("source", "")}
        argv = ["ssh", "-vv", "-F", "/dev/null", "-p", str(port), "-l", "pqc-audit-probe", "-N",
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", f"ConnectTimeout={self.timeout}", "-o", "PubkeyAuthentication=no",
                "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no",
                # never read the user's keys or agent: nothing to offer, and -vv would log paths + fingerprints
                "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/dev/null", "-o", "IdentityAgent=none", host]
        res = self.r.run(argv, timeout=self.timeout + 5, collector=self.name)
        out = res.stderr + res.stdout
        m = re.search(r"peer server KEXINIT proposal\s*\n(?:.*\n)*?.*?KEX algorithms: (\S+)\s*\n.*?host key algorithms: (\S+)",
                      out)
        if not m:
            rec["error"] = "unreachable" if UNREACHABLE.search(out) else "no SSH KEXINIT seen"
            rec["detail"] = " | ".join(out.strip().splitlines()[-2:])[:300]
            return rec
        rec["kex"] = [k for k in m.group(1).split(",") if not k.startswith(("ext-info", "kex-strict"))]
        rec["hostkeys"] = m.group(2).split(",")
        sv = re.search(r"remote software version (\S+)", out)
        rec["software"] = sv.group(1) if sv else None
        neg = re.search(r"kex: algorithm: (\S+)", out)
        rec["negotiated"] = neg.group(1) if neg else None
        return rec

    def ssh_findings(self, rec: Dict[str, Any]) -> None:
        host, port = rec["host"], rec["port"]
        res, comp = f"endpoint:{host}:{port}", f"endpoint:{host}"
        kex = ",".join(rec["kex"])
        for d in _ssh_kex_findings(kex):
            d["evidence"] = f"server offers KEX {kex[:160]}" + (f" ({rec['software']})" if rec.get("software") else "")
            self.add("PROBE-SSH-KEX", d, res, comp, category="endpoint", action=5, host=host,
                     snippet=f"{host}:{port} ssh kex", extra={"software": rec.get("software")})
        for d in _ssh_hostkey_findings(",".join(rec["hostkeys"])):
            d["evidence"] = f"server host key algorithms {','.join(rec['hostkeys'])[:160]}"
            self.add("PROBE-SSH-HOSTKEY", d, res, comp, category="endpoint", action=5, host=host,
                     snippet=f"{host}:{port} ssh hostkeys")


def probe_all(tls_targets: List[Dict[str, Any]], ssh_targets: List[Dict[str, Any]], timeout: int = 8,
              runner: Optional[Runner] = None, workers: int = 8) -> Dict[str, Any]:
    runner = runner or Runner(timeout=timeout)
    c = ProbeCollector(runner, timeout)
    results: List[Dict[str, Any]] = []
    if tls_targets:
        err = c.check_client()
        if err:
            c.errors.append({"command": "openssl version", "error": err})
        else:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                results += list(ex.map(c.probe_tls, tls_targets))
    if ssh_targets:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results += list(ex.map(c.probe_ssh, ssh_targets))
    stats: Counter = Counter()
    for rec in results:
        if rec.get("error"):
            c.errors.append({"command": f"{rec['type']} {rec['host']}:{rec['port']}",
                             "error": f"{rec['error']}: {rec.get('detail', '')}"})
            stats[f"{rec['type']}_failed"] += 1
            continue
        stats[f"{rec['type']}_ok"] += 1
        (c.tls_findings if rec["type"] == "tls" else c.ssh_findings)(rec)
    env = c.envelope()
    for rec in results:
        rec.pop("certs", None)
    # probes run in parallel, so the log is in completion order: sort it so a replay writes the same file
    env.update(kind="probe", target="endpoints", stats={**env["stats"], **stats}, endpoints=results,
               commands=sorted(env["commands"]))
    for p in runner.save():
        env.setdefault("recorded", []).append(p)
    return env


__all__ = ["probe_all", "targets_from_args", "parse_target", "hosts_from_iac", "hosts_from_infra"]

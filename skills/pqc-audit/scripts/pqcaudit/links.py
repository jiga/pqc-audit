"""Resource identity: findings that different sources report for the same resource and problem.

One load balancer listener with a legacy TLS policy can be reported three times: by the IaC scan (the file that sets
the policy), by the cloud inventory (the live listener) and by the TLS probe (the endpoint). Each finding carries
resource keys:

  tls:<host>:<port>        an endpoint: the one the probe connected to, the ones a cloud or Kubernetes resource serves
                           (`extra.endpoints`, recorded by the collectors), or the host names a config file names
  cert:<sha256>            a certificate, by fingerprint (probe chain, cloud and Kubernetes certificates, PEM files)
  k8s-secret:<ns>/<name>   a Kubernetes TLS secret, and the cert-manager Certificate that writes it

Two findings link when they come from different sources (the repository, each collector, the probe), share a key and
describe the same problem: same component, status, primitive and function, and the same algorithm except for protocol
and key-agreement findings, which each source names its own way ("ECDH", "ECDHE (classical)"). `risk.score_all` moves
each linked cluster into one issue: the one from the source where the fix is made.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Sequence, Set, Tuple

from .model import Finding

# protocol and key-exchange findings name the same weakness differently per source; everything else must agree
LOOSE_ALGORITHM = {"protocol", "key-agreement"}
# where the fix is made: the IaC or code first, then the cloud resource; the probe only observes
SOURCE_RANK = {"repo": 0, "probe": 2}
SOURCE_LABEL = {"repo": "the repository scan", "probe": "the live TLS probe", "aws": "the AWS inventory",
                "gcp": "the Google Cloud inventory", "azure": "the Azure inventory", "k8s": "the Kubernetes inventory",
                "local": "the host inventory"}
# config findings that describe a TLS endpoint, and so take the host names their file names
ENDPOINT_PRIMITIVES = {"protocol", "key-agreement"}
ENDPOINT_FUNCTIONS = {"certificate", "pki-ca"}

# ------------------------------------------------------------------ host names named in IaC / config files

HOST_PATTERNS = [
    # the value starts with a non-space, so \s+ and the value never split a run of blanks between them (a line of
    # blanks with no ';' was quadratic)
    re.compile(r"(?m)^[ \t]*server_name\s+([^;#\s][^;#]*);"),                             # nginx
    re.compile(r"(?m)^[ \t]*Server(?:Name|Alias)[ \t]+(.+)$"),                              # apache
    re.compile(r"(?m)^[ \t]*(?:-[ \t]*)?host:[ \t]*[\"']?([A-Za-z0-9.-]+)"),                   # k8s ingress rules
    re.compile(r"\b(?:domain_name|host_name|hostname|server_name|fqdn)\s*=\s*\"([A-Za-z0-9.-]+)\""),  # terraform
    re.compile(r"Host(?:SNI)?\(`([A-Za-z0-9.-]+)`\)"),                                 # traefik rules
]
# YAML lists read only under keys that hold endpoint names (ingress / Istio tls.hosts, Gateway API hostnames,
# cert-manager dnsNames, Traefik domains + sans, CloudFormation SubjectAlternativeNames): other lists - CI runner
# labels, build matrices, registry allow-lists - hold dotted names that are not endpoints
YAML_HOST_KEY = re.compile(r"^([ \t]*(?:-[ \t]+)?)(?:hosts|hostnames|dnsNames|domains|sans|subjectAlternativeNames)"
                           r"[ \t]*:[ \t]*(.*)$", re.I)
YAML_ITEM = re.compile(r"^([ \t]*)-[ \t]*(.*)$")
VALID_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$")
SKIP_HOSTS = re.compile(r"(^|\.)(localhost|invalid|test|local|cluster\.local)$|^_$|\*|\$|\{", re.I)
# documentation domains (RFC 2606): never probed, but they still name the same endpoint in two sources
PLACEHOLDER_HOSTS = re.compile(r"(^|\.)example\.(com|org|net)$", re.I)
# container registries: image references, not the user's endpoints
REGISTRY_HOSTS = re.compile(r"^(?:(?:index\.|registry-1\.)?docker\.io|ghcr\.io|quay\.io|(?:[\w-]+\.)?gcr\.io|"
                            r"registry\.gitlab\.com|mcr\.microsoft\.com|public\.ecr\.aws|registry\.k8s\.io|"
                            r"[\w.-]+\.(?:pkg\.dev|azurecr\.io)|\d+\.dkr\.ecr\.[\w-]+\.amazonaws\.com)$", re.I)
NOT_A_HOST = re.compile(r"\.(conf|ya?ml|json|tf|pem|crt|key|txt|sh|py|js|html)$")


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


def iac_hostnames(text: str, placeholders: bool = True) -> List[str]:
    """Host names a config or IaC file names, in order of appearance. `placeholders=False` drops the documentation
    domains (example.com/.org/.net), which are never worth probing."""
    out: Dict[str, None] = {}
    for value in [m.group(1) for rx in HOST_PATTERNS for m in rx.finditer(text)] + _yaml_host_lists(text):
        for h in value.split():
            h = h.strip("\"';,").lower().rstrip(".")
            if "." not in h or not VALID_HOST.match(h) or SKIP_HOSTS.search(h) or REGISTRY_HOSTS.match(h) or \
                    re.match(r"^[\d.]+$", h) or NOT_A_HOST.search(h) or \
                    (not placeholders and PLACEHOLDER_HOSTS.search(h)):
                continue
            out.setdefault(h)
    return list(out)


# ------------------------------------------------------------------ keys

def endpoint(host: str, port: Any = 443) -> str:
    """The normal form of an endpoint key: lower-case host, IPv6 in brackets."""
    h = str(host or "").strip().rstrip(".").lower()
    return f"[{h}]:{port}" if ":" in h else f"{h}:{port}"


def endpoint_finding(f: Finding) -> bool:
    return f.primitive in ENDPOINT_PRIMITIVES or f.function in ENDPOINT_FUNCTIONS


def source_of(f: Finding) -> str:
    return str(f.extra.get("collector") or "repo")


def source_rank(f: Finding) -> int:
    return SOURCE_RANK.get(source_of(f), 1)


def source_label(source: str) -> str:
    return SOURCE_LABEL.get(source, f"the {source} collector")


def resource_keys(f: Finding) -> Set[str]:
    keys = {"tls:" + str(e) for e in f.extra.get("endpoints") or []}
    if f.extra.get("fingerprint_sha256"):
        keys.add("cert:" + str(f.extra["fingerprint_sha256"]).lower())
    if f.extra.get("k8s_secret"):
        keys.add("k8s-secret:" + str(f.extra["k8s_secret"]))
    return keys


def problem(f: Finding) -> Tuple[str, str, str, str, str]:
    """What must agree, besides a shared key, for two findings to be the same issue."""
    alg = "" if f.primitive in LOOSE_ALGORITHM else f.algorithm.upper()
    return (f.component, f.status, f.primitive, f.function, alg)


def clusters(findings: Sequence[Finding]) -> List[List[int]]:
    """Indices of findings that describe the same resource and problem, as reported by at least two sources.
    Components must already be resolved (`context.resolve`)."""
    buckets: Dict[Tuple[Any, ...], List[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        p = problem(f)
        for k in sorted(resource_keys(f)):
            buckets[(p, k)].append(i)
    parent = list(range(len(findings)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for members in buckets.values():
        if len({source_of(findings[i]) for i in members}) < 2:
            continue                                # one source reporting a resource twice is not a duplicate
        for j in members[1:]:
            a, b = root(members[0]), root(j)
            if a != b:
                parent[max(a, b)] = min(a, b)
    out: Dict[int, List[int]] = defaultdict(list)
    for i in range(len(findings)):
        out[root(i)].append(i)
    return [m for m in out.values() if len(m) > 1]


__all__ = ["iac_hostnames", "endpoint", "endpoint_finding", "resource_keys", "problem", "clusters", "source_of",
           "source_rank", "source_label", "HOST_PATTERNS"]

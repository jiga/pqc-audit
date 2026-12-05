"""Dependency manifests, runtime versions and container base images."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..model import INFO, PQ_PRESTANDARD, PQ_SAFE, QUANTUM_VULNERABLE, Finding
from ..rules.deps_rules import BASE_IMAGE_OPENSSL, LIBS, RUNTIME_PQ_MIN
from .common import make_finding

MANIFESTS = {
    "package.json": "npm", "package-lock.json": "npm-lock", "requirements.txt": "pypi", "pyproject.toml": "pypi-toml",
    "Pipfile": "pypi-toml", "poetry.lock": "pypi-lock", "uv.lock": "pypi-lock", "go.mod": "go", "pom.xml": "maven",
    "build.gradle": "gradle", "build.gradle.kts": "gradle", "Cargo.toml": "cargo", "Gemfile": "gem",
    "Gemfile.lock": "gem-lock", "composer.json": "composer", "packages.config": "nuget-config",
    "Package.swift": "swift", "Podfile": "pod", "global.json": "dotnet-global", ".nvmrc": "node-version",
    ".node-version": "node-version", ".java-version": "java-version", ".tool-versions": "tool-versions",
}


def manifest_kind(rel: str) -> Optional[str]:
    name = rel.rsplit("/", 1)[-1]
    if name in MANIFESTS:
        return MANIFESTS[name]
    if re.match(r"requirements[-_.\w]*\.txt$", name) or name == "constraints.txt":
        return "pypi"
    if name.endswith((".csproj", ".fsproj", ".vbproj")) or name == "Directory.Build.props":
        return "nuget"
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith((".dockerfile", ".Dockerfile")) \
            or name == "Containerfile":
        return "docker"
    return None


def _vt(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d{1,9}", v or "")     # bounded: a hostile 40,000-digit "version" must not crash int()
    return tuple(int(n) for n in nums[:3]) if nums else ()


def _lineno(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _lib_lookup(eco: str, name: str) -> Optional[Tuple[str, Tuple[str, str, str]]]:
    table = LIBS.get(eco, {})
    if name in table:
        return name, table[name]
    for key, info in table.items():
        if eco in ("maven", "go") and (name.startswith(key) or key in name):
            return key, info
    return None


def _lib_finding(eco: str, name: str, version: str, rel: str, text: str) -> Optional[Finding]:
    hit = _lib_lookup(eco, name)
    if not hit:
        return None
    _key, (algs, kind, note) = hit
    line = _lineno(text, name)
    title = f"Crypto library: {name}" + (f" {version}" if version else "")
    if kind == "pq":
        # a capability, not a use: CNSA 2.0 compliance depends on the parameter sets the code selects
        override = {"status": PQ_SAFE, "nist_pq_safe": True, "cnsa2_compliant": False, "note": note}
        f = make_finding(rule_id="DEP-PQ-LIB", category="dependency", title=f"PQ library: {name}", algorithm=algs,
                         primitive="library", function="capability", path=rel, line=line, snippet=f"{name} {version}".strip(),
                         evidence=note, fix_type="library-upgrade", remediation="none", confidence="medium",
                         status_override=override, nsa_action=5)
        f.extra.update({"ecosystem": eco, "package": name, "version": version, "positive_signal": True})
        return f
    if kind == "prestandard":
        override = {"status": PQ_PRESTANDARD, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note}
        f = make_finding(rule_id="DEP-PRESTANDARD-PQ", category="dependency", title=f"Pre-standard PQ library: {name}",
                         algorithm=algs, primitive="library", function="capability", path=rel, line=line,
                         snippet=f"{name} {version}".strip(), evidence=note, fix_type="library-upgrade",
                         remediation="pre-standard-pq", status_override=override, nsa_action=5)
        f.extra.update({"ecosystem": eco, "package": name, "version": version})
        return f
    override = {"status": INFO, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note}
    f = make_finding(rule_id="DEP-CRYPTO-LIB", category="dependency", title=title, algorithm=algs, primitive="library",
                     function="capability", path=rel, line=line, snippet=f"{name} {version}".strip(),
                     evidence=f"{note} ({kind}). The code rules report the usage sites", fix_type="library-upgrade",
                     remediation="inventory", confidence="low", status_override=override, nsa_action=1)
    f.extra.update({"ecosystem": eco, "package": name, "version": version, "library_kind": kind})
    return f


def _runtime_finding(runtime: str, version: str, rel: str, line: int, snippet: str) -> Optional[Finding]:
    spec = RUNTIME_PQ_MIN.get(runtime)
    vt = _vt(version)
    if not spec or not vt:
        return None
    minimum, note, verify = spec
    if vt >= minimum:
        f = make_finding(rule_id="RUNTIME-PQ-CAPABLE", category="dependency",
                         title=f"{runtime} {version} supports standard PQ primitives", algorithm="ML-KEM/ML-DSA",
                         primitive="library", function="capability", path=rel, line=line, snippet=snippet, evidence=note,
                         fix_type="library-upgrade", remediation="none", confidence="medium",
                         status_override={"status": PQ_SAFE, "nist_pq_safe": True, "cnsa2_compliant": True, "note": note})
        f.extra.update({"runtime": runtime, "version": version, "positive_signal": True, "verify": verify})
        return f
    need = ".".join(str(x) for x in minimum)
    f = make_finding(rule_id="RUNTIME-NO-PQ", category="dependency",
                     title=f"{runtime} {version} predates native PQ support (needs >= {need})",
                     algorithm="runtime", primitive="library", function="capability", path=rel, line=line,
                     snippet=snippet, evidence=note, fix_type="library-upgrade", remediation="runtime-upgrade",
                     confidence="medium",
                     status_override={"status": QUANTUM_VULNERABLE, "nist_pq_safe": False, "cnsa2_compliant": False,
                                      "note": note})
    f.extra.update({"runtime": runtime, "version": version, "min_version": need, "verify": verify})
    return f


# ------------------------------------------------------------------ parsers

def _json_obj(text: str) -> Dict[str, Any]:
    """A JSON manifest's top-level object; {} for invalid JSON or any other shape (repo files can be anything)."""
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _section(data: Dict[str, Any], key: str) -> Dict[str, Any]:
    sec = data.get(key)
    return sec if isinstance(sec, dict) else {}


def _npm(text: str) -> Iterable[Tuple[str, str]]:
    data = _json_obj(text)
    return [(k, str(v)) for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            for k, v in _section(data, sec).items()]


def _npm_engines(text: str) -> Optional[str]:
    node = _section(_json_obj(text), "engines").get("node")
    return str(node) if isinstance(node, (str, int, float)) else None


def _npm_lock(text: str) -> Iterable[Tuple[str, str]]:
    out = []
    for k, v in _section(_json_obj(text), "packages").items():
        if k.startswith("node_modules/") and isinstance(v, dict):
            out.append((k.split("node_modules/")[-1], str(v.get("version", ""))))
    return out


def _pypi(text: str) -> Iterable[Tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[=<>!~]=?\s*([\w.*]+))?", line)
        if m and not line.startswith("-"):
            out.append((m.group(1).lower().replace("_", "-"), m.group(2) or ""))
    return out


def _pypi_toml(text: str) -> Iterable[Tuple[str, str]]:
    out = []
    for m in re.finditer(r"""["']([A-Za-z0-9_.\-]+)(?![A-Za-z0-9_.\-])(?:\[[^\]"'\n]*\])?\s*(?:[=<>!~]=?\s*([\w.*]+))?[^"'\n]*["']""", text):
        out.append((m.group(1).lower(), m.group(2) or ""))
    for m in re.finditer(r"(?m)^([A-Za-z0-9_.\-]+)\s*=\s*(?:\"([^\"]*)\"|\{[^}]*version\s*=\s*\"([^\"]*)\")", text):
        out.append((m.group(1).lower(), m.group(2) or m.group(3) or ""))
    return out


def _pypi_lock(text: str) -> Iterable[Tuple[str, str]]:
    return [(m.group(1).lower(), m.group(2)) for m in
            re.finditer(r'(?m)^name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text)]


def _gomod(text: str) -> Iterable[Tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in re.finditer(r"(?m)^[ \t]*(?:require[ \t]+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)[ \t]+(v[\w.\-+]+)", text)]


def _maven(text: str) -> Iterable[Tuple[str, str]]:
    out = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        blk = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)", blk)
        a = re.search(r"<artifactId>\s*([^<\s]+)", blk)
        v = re.search(r"<version>\s*([^<\s]+)", blk)
        if g and a:
            out.append((f"{g.group(1)}:{a.group(1)}", v.group(1) if v else ""))
    return out


def _gradle(text: str) -> Iterable[Tuple[str, str]]:
    return [(f"{m.group(1)}:{m.group(2)}", m.group(3) or "") for m in
            re.finditer(r"""["']([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?["']""", text)]


def _cargo(text: str) -> Iterable[Tuple[str, str]]:
    out = []
    in_deps = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_deps = "dependencies" in s
            continue
        if in_deps:
            m = re.match(r'^([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]*)"|\{.*?version\s*=\s*"([^"]*)")?', s)
            if m:
                out.append((m.group(1), m.group(2) or m.group(3) or ""))
    return out


def _gem(text: str) -> Iterable[Tuple[str, str]]:
    return [(m.group(1), m.group(2) or "") for m in
            re.finditer(r"""(?m)^[ \t]*gem\s+['"]([\w\-]+)['"](?:\s*,\s*['"][~><=\s]*([\d.]+)['"])?""", text)]


def _gem_lock(text: str) -> Iterable[Tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in re.finditer(r"(?m)^    ([\w\-]+) \(([\d.]+)\)", text)]


def _composer(text: str) -> Iterable[Tuple[str, str]]:
    data = _json_obj(text)
    return [(k, str(v)) for sec in ("require", "require-dev") for k, v in _section(data, sec).items()]


def _nuget(text: str) -> Iterable[Tuple[str, str]]:
    return [(m.group(1), m.group(2) or "") for m in
            re.finditer(r"""<(?:PackageReference|package)\s+(?:Include|id)="([^"]+)"(?:\s+[Vv]ersion="([^"]*)")?""", text)]


def _swift(text: str) -> Iterable[Tuple[str, str]]:
    out = [(m.group(1), m.group(2) or "") for m in
           re.finditer(r"""\.package\([^)]*url:\s*"[^"]*/([\w\-]+?)(?:\.git)?"[^)]*?(?:from:\s*"([^"]+)")?""", text)]
    out += [(m.group(1), m.group(2) or "") for m in re.finditer(r"""(?m)^[ \t]*pod\s+['"]([\w\-]+)['"](?:\s*,\s*['"][~>=\s]*([\d.]+))?""", text)]
    return out


PARSERS = {"npm": ("npm", _npm), "npm-lock": ("npm", _npm_lock), "pypi": ("pypi", _pypi),
           "pypi-toml": ("pypi", _pypi_toml), "pypi-lock": ("pypi", _pypi_lock), "go": ("go", _gomod),
           "maven": ("maven", _maven), "gradle": ("maven", _gradle), "cargo": ("cargo", _cargo), "gem": ("gem", _gem),
           "gem-lock": ("gem", _gem_lock), "composer": ("composer", _composer), "nuget": ("nuget", _nuget),
           "nuget-config": ("nuget", _nuget), "swift": ("swift", _swift), "pod": ("swift", _swift)}


def _runtimes(kind: str, text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []

    def add(runtime: str, version: Optional[str], needle: str) -> None:
        if version:
            f = _runtime_finding(runtime, version, rel, _lineno(text, needle), needle.strip())
            if f:
                out.append(f)

    if kind == "go":
        m = re.search(r"(?m)^toolchain\s+go([\d.]+)", text) or re.search(r"(?m)^go\s+([\d.]+)", text)
        if m:
            add("go", m.group(1), m.group(0))
    elif kind == "maven":
        m = re.search(r"<(?:maven\.compiler\.release|maven\.compiler\.target|java\.version|release)>\s*([\d.]+)", text)
        if m:
            add("java", m.group(1).replace("1.8", "8"), m.group(0))
    elif kind == "gradle":
        m = re.search(r"JavaLanguageVersion\.of\(\s*(\d+)\s*\)|sourceCompatibility\s*=\s*(?:JavaVersion\.VERSION_)?['\"]?([\d_.]+)", text)
        if m:
            v = (m.group(1) or m.group(2) or "").replace("_", ".").replace("1.8", "8")
            add("java", v, m.group(0))
    elif kind == "nuget":
        m = re.search(r"<TargetFrameworks?>\s*net(\d+\.\d+)", text)
        if m:
            add("dotnet", m.group(1), m.group(0))
    elif kind == "npm":
        eng = _npm_engines(text)
        if eng:
            v = re.search(r"\d+", eng)
            if v and not eng.strip().startswith(">"):
                add("node", v.group(0), eng)
    elif kind == "node-version":
        add("node", (text.strip().lstrip("v").split() or [""])[0], text.strip())
    elif kind == "java-version":
        add("java", (text.split() or [""])[0], text.strip())
    elif kind == "tool-versions":
        for m in re.finditer(r"(?m)^(golang|go|java|nodejs|node|dotnet)\s+(?:[a-z]+-)?([\d.]+)", text):
            rt = {"golang": "go", "nodejs": "node"}.get(m.group(1), m.group(1))
            add(rt, m.group(2), m.group(0))
    elif kind == "dotnet-global":
        m = re.search(r'"version"\s*:\s*"(\d+)', text)
        if m:
            add("dotnet", m.group(1), m.group(0))
    return out


_DOCKER_ARG = re.compile(r"""(?im)^[ \t]*ARG[ \t]+(\w+)=["']?([^"'\s]*)["']?[ \t]*$""")
_DOCKER_VAR = re.compile(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)")


def _docker_image(raw: str, args: Dict[str, str]) -> str:
    """Resolve `FROM ${REGISTRY}/ruby:${RUBY_VERSION}-slim` with the ARG defaults declared above it."""
    def sub(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(3)
        return args.get(name) or m.group(2) or m.group(0)
    return _DOCKER_VAR.sub(sub, raw)


def _docker(text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    for m in re.finditer(r"(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)", text):
        args = {a.group(1): a.group(2) for a in _DOCKER_ARG.finditer(text, 0, m.start()) if "$" not in a.group(2)}
        image = _docker_image(m.group(1), args).lower()
        if image.startswith("docker.io/"):
            image = image[len("docker.io/"):]
        line = text.count("\n", 0, m.start()) + 1
        snippet = m.group(0).strip()
        # language runtimes carried by official images
        rt = re.match(r"(?:.*/)?(golang|node|eclipse-temurin|openjdk|amazoncorretto|mcr\.microsoft\.com/dotnet/\w+):v?([\d.]+)", image)
        if rt:
            runtime = {"golang": "go", "node": "node"}.get(rt.group(1), "java")
            if "dotnet" in rt.group(1):
                runtime = "dotnet"
            f = _runtime_finding(runtime, rt.group(2), rel, line, snippet)
            if f:
                f.rule_id = f.rule_id.replace("RUNTIME", "IMAGE-RUNTIME")
                out.append(f)
        for pat, ver in BASE_IMAGE_OPENSSL:
            if re.search(pat, image):
                vs = ".".join(map(str, ver))
                f = _runtime_finding("openssl", vs, rel, line, snippet)
                if f:
                    f.rule_id = "IMAGE-OPENSSL-PQ-CAPABLE" if f.status == PQ_SAFE else "IMAGE-OPENSSL-NO-PQ"
                    f.title = (f"Base image {image} ships OpenSSL ~{vs} " +
                               ("(PQ-capable)" if f.status == PQ_SAFE else "(no ML-KEM / hybrid TLS)"))
                    f.extra.update({"image": image, "approximate": True, "verify": True})
                    f.evidence += (". The mapping is approximate. Verify it with "
                                   "`docker run --rm <image> openssl version`")
                    out.append(f)
                break
    return out


def scan_manifest(kind: str, text: str, rel: str) -> List[Finding]:
    if kind == "docker":
        return _docker(text, rel)
    out: List[Finding] = []
    if kind in PARSERS:
        eco, parser = PARSERS[kind]
        seen = set()
        for name, version in parser(text):
            if name in seen:
                continue
            seen.add(name)
            f = _lib_finding(eco, name, version, rel, text)
            if f:
                out.append(f)
    out.extend(_runtimes(kind, text, rel))
    return out

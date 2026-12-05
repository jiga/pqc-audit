"""Shared helpers for scanners: file walking, finding construction, path heuristics."""
from __future__ import annotations

import fnmatch
import os
import re
import stat
from typing import Iterator, Optional, Sequence, Tuple

from ..model import (CLASSICALLY_BROKEN, PQ_NONCOMPLIANT, PQ_PRESTANDARD, PQ_SAFE, QUANTUM_VULNERABLE, Finding)
from ..rules.algorithms import classify, nsa_flag

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", "dist", "build",
    "target", ".next", ".nuxt", ".svelte-kit", ".terraform", ".gradle", ".idea", ".vscode", "vendor", "Pods",
    "bower_components", "coverage", ".pytest_cache", ".mypy_cache", ".ruff_cache", "pqc-audit-report", ".pqc",
    ".cache", ".yarn", ".pnpm-store", "site-packages", "DerivedData", ".angular", "out",
)
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock.json", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico",
                 ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".jar", ".war", ".class", ".so", ".dylib",
                 ".dll", ".exe", ".o", ".a", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mov", ".mp3", ".wasm",
                 ".pyc", ".db", ".sqlite", ".parquet", ".bin", ".iso", ".dmg", ".psd", ".webp", ".avif")
BINARY_CRYPTO_SUFFIXES = (".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".keystore", ".bks", ".p7b", ".p7c",
                          ".gpg", ".pgp", ".age")

# Case-insensitive except where marked (?-i:...): a camel-case "Test" is a convention, "test" inside a word is not
# (Latest.java, KeyAttest.java, Contest.cs, attest/ stay production).
TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|_tests|__tests__|__mocks__|testdata|test-data|fixtures?|mocks?|examples?|samples?|e2e|"
    r"integration-tests|benchmarks?|benches|demo|regress|testsuites?|test-?framework|testing|[\w-]+-testing|"
    r"test-?utils?|test-?support|fuzz|fuzzing|docs?|documentation)(/|$)"
    # .NET test projects: BTCPayServer.Tests/ and Company.Product.Tests/, with a whole directory suffix.
    r"|(^|/)[\w.-]+\.Tests(/|$)"
    # Gradle / Kotlin Multiplatform test source sets: src/androidTest, src/commonTest, src/testFixtures, src/testDebug
    r"|(^|/)src/(?-i:[a-z][A-Za-z0-9]*Test|test[A-Z][A-Za-z0-9]*)(/|$)"
    # spec/ is RSpec / Jasmine: a test directory at the repository root, elsewhere only for Ruby/JS/TS files
    # (pkg/apis/spec/tls.go is a Go API package)
    r"|^specs?(/|$)|(^|/)specs?/.*\.(?:rb|rake|[cm]?[jt]sx?)$"
    r"|(^|/)tests\.(?:rs|py)$|_test\.go$|\.(test|spec)\.[cm]?[jt]sx?$|(?-i:Tests?)\.(?:java|kt|cs|swift)$"
    r"|_(?:unit|browser|api|perf)?tests?\.(?:c|cc|cpp|cxx|h|hh|hpp|m|mm)$"   # rsa_test.cc, crypto_unittest.cc
    r"|_spec\.rb$|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$", re.I)

MONOREPO_ROOTS = {"services", "apps", "packages", "libs", "lib", "cmd", "modules", "projects", "components",
                  "microservices", "functions", "lambdas", "plugins", "crates", "infra", "deploy", "charts"}

# BIP-32 extended keys in their Base58Check text form: a SLIP-132 prefix (xpub, xprv, ypub, zpub, tpub, ...) and 107
# more Base58 characters, 111 in all for every standard version. scanners/material.py decodes and reports them.
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XKEY_PREFIXES = tuple(c + kind for c in "xyztuvYZUV" for kind in ("pub", "prv"))
XKEY_RE = re.compile(r"(?<![A-Za-z0-9])[xyztuvYZUV]p(?:ub|rv)[" + BASE58 + r"]{107}(?![A-Za-z0-9])")
XKEY_SHOWN = 8      # characters of a key that outputs keep: the prefix and the start of the (public) depth field


def redact_xkeys(text: str) -> str:
    """Cut every extended key to its first characters. An xprv is a whole wallet and an xpub every address under it,
    and a code finding's snippet is the source line, so without this a key next to a derivation call would be copied
    into every report."""
    if "pub" not in text and "prv" not in text:
        return text
    return XKEY_RE.sub(lambda m: m.group(0)[:XKEY_SHOWN] + "...", text)


class WalkOptions:
    def __init__(self, excludes: Sequence[str] = (), include_vendored: bool = False, max_file_mb: float = 2.0):
        base = [] if include_vendored else list(DEFAULT_EXCLUDES)
        if include_vendored:
            base = [d for d in DEFAULT_EXCLUDES if d not in ("node_modules", "vendor", "site-packages", "Pods")]
        self.dir_excludes = set(base)
        self.glob_excludes = list(excludes)
        self.max_bytes = int(max_file_mb * 1024 * 1024)


def walk(root: str, opts: WalkOptions) -> Iterator[Tuple[str, str]]:
    """Yield (absolute_path, repo_relative_posix_path)."""
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in opts.dir_excludes and not d.endswith(".egg-info"))
        for name in sorted(filenames):
            ap = os.path.join(dirpath, name)
            rel = os.path.relpath(ap, root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in opts.glob_excludes):
                continue
            low = name.lower()
            if low.endswith(SKIP_SUFFIXES):
                continue
            try:
                st = os.lstat(ap)
            except OSError:
                continue
            # regular files only: a symlink may point outside the repo, a FIFO or device would block the read
            if not stat.S_ISREG(st.st_mode) or st.st_size > opts.max_bytes:
                continue
            yield ap, rel


def read_text(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")


def read_bytes(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def is_test_path(rel: str) -> bool:
    return bool(TEST_PATH_RE.search(rel))


def default_component(rel: str) -> str:
    parts = rel.split("/")
    if len(parts) == 1:
        return "(root)"
    if parts[0] in MONOREPO_ROOTS and len(parts) > 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def default_remediation(f: Finding) -> str:
    if f.status == PQ_PRESTANDARD:
        return "pre-standard-pq"
    if f.status == PQ_NONCOMPLIANT:
        return "pq-param-upgrade"
    if f.primitive == "hash":
        return "weak-hash"
    if f.primitive == "symmetric":
        return "weak-cipher"
    if f.primitive == "protocol":
        return "legacy-tls" if f.status == CLASSICALLY_BROKEN else "tls-code"
    if f.primitive in ("key-agreement", "pke", "kem"):
        return "kex-code"
    if f.primitive == "signature":
        return "sig-code"
    return "inventory"


def make_finding(*, rule_id: str, category: str, title: str, algorithm: str, primitive: str, function: str,
                 path: str = "", line: int = 0, snippet: str = "", evidence: str = "",
                 key_size: Optional[int] = None, curve: Optional[str] = None, fix_type: str = "code",
                 remediation: Optional[str] = None, confidence: str = "high", language: str = "",
                 nsa_action: Optional[int] = None, status_override: Optional[dict] = None,
                 extra: Optional[dict] = None) -> Finding:
    cls = status_override or classify(algorithm, key_size, curve)
    snippet, evidence = redact_xkeys(snippet), redact_xkeys(evidence)
    f = Finding(
        rule_id=rule_id, category=category, title=title, algorithm=str(cls.get("algorithm") or algorithm),
        primitive=primitive, function=function, path=path, line=line, snippet=snippet,
        evidence=evidence or str(cls.get("note", "")), key_size=key_size, curve=curve,
        status=str(cls["status"]), nist_pq_safe=bool(cls["nist_pq_safe"]), cnsa2_compliant=bool(cls["cnsa2_compliant"]),
        fix_type=fix_type, confidence=confidence, language=language, extra=dict(extra or {}),
    )
    if cls.get("cnsa1_interim_ok"):
        f.extra["cnsa1_interim_ok"] = True
    if f.status == QUANTUM_VULNERABLE:
        flag = f.extra.get("nsa_flagged") or cls.get("nsa_flagged") or nsa_flag(f.algorithm, curve)
        if flag:
            f.extra["nsa_flagged"] = flag
    else:
        f.extra.pop("nsa_flagged", None)
    note = str(cls.get("note") or "")
    if note and evidence and note not in evidence:
        f.extra["classification_note"] = note
    f.remediation = remediation or default_remediation(f)
    if f.status == PQ_SAFE and f.remediation in ("pq-param-upgrade",):
        f.remediation = "none"
    f.nsa_action = nsa_action if nsa_action else _default_action(f)
    f.in_test = is_test_path(path) if path and not path.startswith(("aws:", "gcp:", "azure:", "k8s:", "host:",
                                                                    "endpoint:", "asset:")) else False
    f.component = default_component(path) if path and "/" in path and ":" not in path.split("/")[0] else (
        "(root)" if path and ":" not in path else "")
    return f


def _default_action(f: Finding) -> int:
    if f.primitive == "protocol" or f.remediation in ("tls-code", "legacy-tls", "tls-config"):
        return 2
    if f.function == "pki-ca":
        return 3
    if f.category in ("certificate",) or f.function in ("code-signing", "firmware-signing", "certificate"):
        return 4
    if f.fix_type in ("hardware",):
        return 6
    return 5


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1

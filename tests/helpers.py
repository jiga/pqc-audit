"""Shared test helpers: import path, fixtures, OpenSSL detection, in-process CLI."""
from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "pqc-audit", "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
VULN = os.path.join(FIXTURES, "vulnerable-app")
PQ_GOOD = os.path.join(FIXTURES, "pq-good")
INFRA = os.path.join(FIXTURES, "infra")
AS_OF = "2026-12-03"

if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


def must(m: Optional[re.Match]) -> re.Match:
    """A regex match the test depends on: fail clearly instead of an AttributeError on None."""
    assert m is not None, "expected pattern not found"
    return m


def openssl_version() -> Optional[Tuple[int, ...]]:
    exe = os.environ.get("PQC_OPENSSL") or shutil.which("openssl")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else None


def openssl(*args: str, cwd: str) -> str:
    exe = os.environ.get("PQC_OPENSSL") or "openssl"
    return subprocess.run([exe, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


_V = openssl_version()
HAS_OPENSSL = _V is not None
HAS_PQ_OPENSSL = _V is not None and _V >= (3, 5)


def cli(*argv: str) -> Tuple[int, str]:
    """Run `pqc.py <argv>` in-process; returns (exit code, combined stdout+stderr)."""
    from pqcaudit.cli import main
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            rc = main(list(argv))
        except SystemExit as ex:  # argparse / explicit exits; like the interpreter, print a message exit to stderr
            if ex.code is not None and not isinstance(ex.code, int):
                print(ex.code, file=sys.stderr)
            rc = ex.code if isinstance(ex.code, int) else 1
    return rc or 0, buf.getvalue()


class TempRepo:
    """Copy a fixture into a temp dir; optionally add generated key material (never committed to the repo)."""

    def __init__(self, src: str = VULN, material: bool = False):
        self.tmp = tempfile.mkdtemp(prefix="pqc-test-")
        self.path = os.path.join(self.tmp, "repo")
        shutil.copytree(src, self.path)
        self.secrets: List[str] = []
        if material:
            self._material()

    def _material(self) -> None:
        if not HAS_OPENSSL:
            return
        d = os.path.join(self.path, "certs")
        os.makedirs(d, exist_ok=True)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.crt",
                "-days", "365", "-subj", "/CN=shop.internal", cwd=d)
        with open(os.path.join(d, "server.key"), encoding="utf-8") as fh:
            body = [ln for ln in fh.read().splitlines() if ln and not ln.startswith("-----")]
        self.secrets.extend(body[1:4])   # distinctive base64 lines of the private key

    def out(self) -> str:
        return os.path.join(self.tmp, "out")

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


def read_all_text(root: str) -> str:
    chunks = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if fn.endswith(".pdf"):
                continue
            with open(os.path.join(dp, fn), encoding="utf-8", errors="replace") as fh:
                chunks.append(fh.read())
    return "\n".join(chunks)


def read_all_files(root: str) -> Dict[str, str]:
    """{relative path: text} for every non-PDF file under root."""
    out = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith(".pdf"):
                p = os.path.join(dp, fn)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(p, root)] = fh.read()
    return out

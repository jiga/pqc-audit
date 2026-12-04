"""Shared plumbing for the read-only infrastructure collectors.

Every external command goes through a Runner so that a run can be
  * live      - executes the read-only CLI call,
  * recorded  - live, and every result is saved to <dir>/<collector>.json (review offline / build fixtures),
  * replayed  - answers come from recorded JSON (tests, or analysing data collected on another machine).
File reads and other host facts go through Runner.fact() for the same reason.

Collectors never write to the systems they inspect, never print secret material and
never read private keys: Kubernetes TLS secrets are fetched with a jsonpath that
returns only tls.crt.
"""
from __future__ import annotations

import glob as _glob
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from ..links import endpoint
from ..model import Finding, envelope, today_iso
from ..scanners.configs import _mk  # dict -> Finding helper shared with the config scanner


# Permission / credential failures (aws, gcloud, az, kubectl wording): a coverage gap that must reach the report,
# even from calls whose other failures (service not offered, CRD not installed, object not found) are expected.
DENIED = re.compile(r"AccessDenied|Unauthorized|not authorized|Forbidden|AuthorizationFailed|AuthorizationError|"
                    r"PERMISSION_DENIED|permission denied|does not have (?:\S+ ){0,4}permission|Required '\S+' permission|"
                    r"UNAUTHENTICATED|"
                    r"ExpiredToken|InvalidClientTokenId|security token included in the request is (?:expired|invalid)|"
                    r"Unable to locate credentials|AADSTS\d+|az login|Reauthentication|must be logged in", re.I)
# GCP reports a disabled API as PERMISSION_DENIED / 403: that is "not used here", not a missing grant
NOT_ENABLED = re.compile(r"SERVICE_DISABLED|has not been used in project|API \[?[\w.-]+\]? (?:is )?not enabled", re.I)


def denied(text: str) -> bool:
    return bool(DENIED.search(text or "")) and not NOT_ENABLED.search(text or "")


@dataclass
class Result:
    rc: int
    stdout: str
    stderr: str


class Runner:
    def __init__(self, timeout: int = 60, record_dir: Optional[str] = None, replay: Optional[str] = None):
        self.timeout = timeout
        self.record_dir = record_dir
        self.recorded: Dict[str, List[Dict[str, Any]]] = {}
        self.replay: Dict[str, Dict[str, Any]] = {}
        self.log: List[Tuple[str, str]] = []
        # the day the replayed answers were recorded: a replay reports what was true then, not today
        self.recorded_on: Optional[str] = None
        if replay:
            files = sorted(_glob.glob(os.path.join(replay, "*.json"))) if os.path.isdir(replay) else [replay]
            days = []
            for p in files:
                with open(p, encoding="utf-8") as fh:
                    data = json.load(fh)
                for e in data.get("commands", []):
                    self.replay[self._key(e["argv"])] = e
                if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(data.get("recorded_on", ""))):
                    days.append(data["recorded_on"])
            self.recorded_on = max(days) if days else None
        self.replaying = bool(replay)
        self._facts: Dict[str, Any] = {}

    @staticmethod
    def _key(argv: Sequence[str]) -> str:
        # timeouts are run parameters, not part of what was asked: replay matches regardless of their value
        return "\x1f".join(re.sub(r"^(ConnectTimeout=)\d+$", r"\1N", a) for a in argv)

    def have(self, tool: str) -> bool:
        if self.replaying:
            return any(k.split("\x1f", 1)[0] == tool for k in self.replay)
        return shutil.which(tool) is not None

    def run(self, argv: Sequence[str], timeout: Optional[int] = None, collector: str = "misc") -> Result:
        argv = list(argv)
        self.log.append((collector, " ".join(argv)[:300]))
        if self.replaying:
            e = self.replay.get(self._key(argv))
            if e is None:
                return Result(127, "", "not in replay data")
            out = e.get("stdout", "")
            if "stdout_json" in e:
                out = json.dumps(e["stdout_json"])
            return Result(int(e.get("rc", 0)), out, e.get("stderr", ""))
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                               timeout=timeout or self.timeout)
            res = Result(p.returncode, p.stdout, p.stderr)
        except FileNotFoundError:
            res = Result(127, "", f"{argv[0]}: command not found")
        except subprocess.TimeoutExpired as ex:
            res = Result(124, (ex.stdout or b"").decode("utf-8", "replace") if isinstance(ex.stdout, bytes)
                         else (ex.stdout or ""), f"timed out after {timeout or self.timeout}s")
        if self.record_dir is not None:
            self.recorded.setdefault(collector, []).append(
                {"argv": argv, "rc": res.rc, "stdout": res.stdout, "stderr": res.stderr[-200000:]})
        return res

    def fact(self, key: Sequence[str], fn: Callable[[], Any], collector: str = "misc") -> Any:
        """Non-command observations (file reads, globs, hostname) with the same record/replay behaviour."""
        argv = ["@fact"] + list(key)
        ck = self._key(argv)
        if ck in self._facts:
            return self._facts[ck]
        self.log.append((collector, " ".join(argv[1:])[:300]))
        if self.replaying:
            e = self.replay.get(self._key(argv))
            return None if e is None else e.get("value")
        try:
            value = fn()
        except OSError:
            value = None
        if self.record_dir is not None:
            self.recorded.setdefault(collector, []).append({"argv": argv, "value": value})
        self._facts[ck] = value
        return value

    def read(self, path: str, collector: str = "misc", limit: int = 4 << 20) -> Optional[str]:
        def _r() -> Optional[str]:
            if not os.path.isfile(path):
                return None
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(limit)
        return self.fact(["read", path], _r, collector)

    def glob(self, pattern: str, collector: str = "misc") -> List[str]:
        return self.fact(["glob", pattern], lambda: sorted(_glob.glob(os.path.expanduser(pattern))), collector) or []

    def save(self) -> List[str]:
        written = []
        if self.record_dir is None:
            return written
        os.makedirs(self.record_dir, exist_ok=True)
        for name, cmds in self.recorded.items():
            p = os.path.join(self.record_dir, f"{name}.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump({"collector": name, "recorded_on": today_iso(), "commands": cmds}, fh, indent=1)
            written.append(p)
        return written


class Collector:
    """Base class: accumulates findings, errors, probe-able hosts and stats for one collector run."""
    name = "base"

    def __init__(self, runner: Runner, args: Any):
        self.r = runner
        self.args = args
        self.findings: List[Finding] = []
        self.errors: List[Dict[str, str]] = []
        self.notes: List[str] = []
        self.hosts: Dict[str, Dict[str, Any]] = {}
        # resource id (a finding's path) -> the endpoints it serves: links its findings to the probe's (see links.py)
        self.endpoints: Dict[str, Set[str]] = {}
        self.stats: Counter = Counter()
        self.target = self.name
        self._seen: set = set()

    # -- commands ----------------------------------------------------------------
    def sh(self, argv: Sequence[str], quiet: bool = False, timeout: Optional[int] = None,
           both: bool = False, fallback: bool = False) -> Optional[str]:
        """Run a read-only command; stdout (plus stderr when both=True) or None on failure.

        Failures are logged in errors.  quiet=True drops expected ones (service or resource type not there), but a
        permission / credential failure is still logged: it means resources were not assessed.  fallback=True drops
        those as well, for a call whose data another call also fetches."""
        res = self.r.run(argv, timeout=timeout, collector=self.name)
        self.stats["commands"] += 1
        if res.rc != 0:
            text = (res.stderr or res.stdout).strip()
            if not quiet or (not fallback and denied(text)):
                msg = text.splitlines()
                self.errors.append({"command": " ".join(argv)[:240], "error": " | ".join(msg[-3:])[:400] or f"rc={res.rc}"})
            return None
        return res.stdout + ("\n" + res.stderr if both else "")

    def js(self, argv: Sequence[str], quiet: bool = False, fallback: bool = False) -> Any:
        out = self.sh(argv, quiet=quiet, fallback=fallback)
        if out is None:
            return None
        try:
            return json.loads(out or "null")
        except ValueError:
            self.errors.append({"command": " ".join(argv)[:240], "error": "output was not JSON"})
            return None

    # -- findings ----------------------------------------------------------------
    def add(self, rule_id: str, d: Dict[str, Any], resource: str, component: str, *, category: str = "infra",
            action: int = 2, snippet: str = "", host: str = "", exposure: str = "",
            extra: Optional[Dict[str, Any]] = None) -> Optional[Finding]:
        f = _mk(rule_id, d, resource, 0, snippet or d.get("evidence", "")[:200], action)
        return self.keep(f, component, category=category, host=host, exposure=exposure, extra=extra)

    def keep(self, f: Finding, component: str, *, category: Optional[str] = None, host: str = "", exposure: str = "",
             extra: Optional[Dict[str, Any]] = None) -> Optional[Finding]:
        if category:
            f.category = category
        f.component = component
        f.in_test = False
        f.extra.setdefault("collector", self.name)
        if host:
            f.extra["host"] = host
        if exposure:
            f.extra["exposure_hint"] = exposure
        if extra:
            f.extra.update(extra)
        key = (f.rule_id, f.path, f.algorithm, f.title, f.snippet)
        if key in self._seen:
            return None
        self._seen.add(key)
        self.findings.append(f)
        self.stats["findings"] += 1
        return f

    def host(self, host: str, port: int = 443, source: str = "", scheme: str = "", resource: str = "") -> None:
        """A host worth probing; `resource` (a finding path) names the resource that serves it."""
        host = (host or "").strip().rstrip(".").lower()
        if not host or "*" in host or " " in host:
            return
        key = f"{host}:{port}"
        if key not in self.hosts:
            self.hosts[key] = {"host": host, "port": port, "source": source, **({"scheme": scheme} if scheme else {})}
        if resource:
            self.serves(resource, host, port)

    def serves(self, resource: str, host: str, port: int = 443) -> None:
        """Record that a resource serves an endpoint, without adding a probe target (e.g. an internal address)."""
        host = (host or "").strip().rstrip(".").lower()
        if host and "*" not in host and " " not in host:
            self.endpoints.setdefault(resource, set()).add(endpoint(host, port))

    # -- output ------------------------------------------------------------------
    def envelope(self) -> Dict[str, Any]:
        occ: Counter = Counter()
        for f in self.findings:
            k = (f.rule_id, f.path, f.snippet)
            f.finalize(occ[k])
            occ[k] += 1
            if self.endpoints.get(f.path):
                f.extra["endpoints"] = sorted(self.endpoints[f.path])
        return envelope("infra", self.target, generated=self.r.recorded_on, payload={
            "collector": self.name,
            "stats": dict(self.stats),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "notes": self.notes,
            "hosts": sorted(self.hosts.values(), key=lambda h: (h["host"], h["port"])),
            "commands": [c for n, c in self.r.log if n == self.name],
        })

    def collect(self) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


def unknown(note: str) -> Dict[str, Any]:
    from ..model import UNKNOWN
    return {"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note}


def info(note: str) -> Dict[str, Any]:
    from ..model import INFO
    return {"status": INFO, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note}


def version_tuple(text: str, rx: str) -> Optional[Tuple[int, ...]]:
    m = re.search(rx, text or "")
    if not m:
        return None
    return tuple(int(g) for g in m.groups() if g is not None)


def b64(s: str) -> bytes:
    import base64
    s = (s or "").strip()
    return base64.b64decode(s + "=" * (-len(s) % 4))

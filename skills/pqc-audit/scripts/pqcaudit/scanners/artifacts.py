"""Reconcile known JavaScript build mirrors with the source findings that the same scan retained."""
from __future__ import annotations

import json
import os
from collections import Counter, defaultdict
from typing import Dict, List, Set, Tuple

from ..model import Finding

_BUILD_DIRS = {"lib.esm", "lib.commonjs"}
_SOURCE_EXTS = {
    ".js": (".ts", ".tsx", ".js", ".jsx"),
    ".jsx": (".tsx", ".jsx"),
    ".mjs": (".mts", ".mjs"),
    ".cjs": (".cts", ".cjs"),
}


def _source_candidates(path: str) -> Set[str]:
    """Mirror one package's build directory into its sibling src or src.ts directory. No basename-only matches."""
    parts = path.split("/")
    stem, ext = os.path.splitext(parts[-1])
    extensions = _SOURCE_EXTS.get(ext.lower(), ())
    if not extensions:
        return set()
    candidates = set()
    for i, part in enumerate(parts[:-1]):
        if part in _BUILD_DIRS:
            for source_dir in ("src", "src.ts"):
                for source_ext in extensions:
                    name = stem + source_ext
                    if not name.endswith((".d.ts", ".d.mts", ".d.cts")):
                        candidates.add("/".join(parts[:i] + [source_dir] + parts[i + 1:-1] + [name]))
    return candidates


def _signature(f: Finding) -> tuple:
    """Only findings with the same evidence and risk meaning can replace one another."""
    return (f.rule_id, f.algorithm, f.primitive, f.function, f.key_size, f.curve, f.status, f.in_test,
            f.nist_pq_safe, f.cnsa2_compliant, f.fix_type, f.remediation, f.confidence, f.nsa_action,
            " ".join(f.evidence.split()), json.dumps(f.extra, sort_keys=True))


def dedupe_compiled_code(findings: List[Finding], scanned_paths: Set[str]) -> Tuple[List[Finding], int]:
    """Keep the source occurrence of a code finding repeated in lib.esm or lib.commonjs.

    Each build file needs exactly one scanned source counterpart. Compare counts for each evidence signature
    independently per build file, so extra calls and output-only crypto remain visible. Material and all other
    non-code findings stay at every location. A missing, excluded, ambiguous or failed source keeps the output.
    """
    by_path: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        if f.category == "code":
            by_path[f.path].append(f)
    remaining: Dict[str, Counter] = {}
    kept: List[Finding] = []
    for f in findings:
        if f.category != "code":
            kept.append(f)
            continue
        if f.path not in remaining:
            candidates = _source_candidates(f.path) & scanned_paths
            source = next(iter(candidates)) if len(candidates) == 1 else ""
            remaining[f.path] = Counter(_signature(s) for s in by_path.get(source, []))
        counts = remaining[f.path]
        signature = _signature(f) if counts else ()
        if counts[signature] > 0:
            counts[signature] -= 1
        else:
            kept.append(f)
    return kept, len(findings) - len(kept)

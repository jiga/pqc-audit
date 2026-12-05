"""Repository scan orchestration: one walk, every scanner applied per file."""
from __future__ import annotations

import os
from collections import Counter
from typing import Any, Dict, List, Sequence, Set

from ..model import Finding, envelope, target_label
from ..rules.code_rules import EXT_LANGS
from .artifacts import dedupe_compiled_code
from .code import scan_code
from .common import BINARY_CRYPTO_SUFFIXES, XKEY_PREFIXES, WalkOptions, read_bytes, read_text, walk
from .configs import is_config_file, scan_config
from .deps import manifest_kind, scan_manifest
from .material import scan_binary_material, scan_material
from .sealed import SEALED_HINTS, scan_sealed, scan_sealed_binary
from .storage import Declaration, declarations, resolve

MATERIAL_HINTS = ("-----BEGIN", "ssh-rsa", "ssh-ed25519", "ssh-dss", "ssh-mldsa", "ecdsa-sha2-", '"kty"',
                  "tls.crt") + XKEY_PREFIXES


def scan_repo(root: str, excludes: Sequence[str] = (), include_vendored: bool = False,
              max_file_mb: float = 2.0) -> Dict[str, Any]:
    opts = WalkOptions(excludes=excludes, include_vendored=include_vendored, max_file_mb=max_file_mb)
    findings: List[Finding] = []
    errors: List[Dict[str, str]] = []
    stats: Counter = Counter()
    languages: Counter = Counter()
    storage: List[Declaration] = []
    scanned_paths: Set[str] = set()
    for ap, rel in walk(root, opts):
        stats["files_seen"] += 1
        try:
            findings.extend(_scan_file(ap, rel, stats, languages, storage))
            scanned_paths.add(rel)
        except Exception as e:  # noqa: BLE001 - one malformed file must not abort the audit; it is reported instead
            stats["scan_errors"] += 1
            errors.append({"command": f"scan {rel}", "error": f"{type(e).__name__}: {e}"[:300]})
    # key and signature columns: migrations are history, so the schema as it stands is decided across files
    findings.extend(resolve(storage))
    # stable ids (occurrence index disambiguates identical snippets in one file)
    occ: Counter = Counter()
    for f in findings:
        key = (f.rule_id, f.path, f.snippet)
        f.finalize(occ[key])
        occ[key] += 1
    # Assign IDs before reconciliation: an extra occurrence retained in the output must keep its original ID.
    findings, duplicates = dedupe_compiled_code(findings, scanned_paths)
    if duplicates:
        stats["compiled_js_duplicates"] = duplicates
    return envelope("inventory", target_label(root), {
        "stats": dict(stats), "languages": dict(languages.most_common()),
        "findings": [f.to_dict() for f in findings], "errors": errors[:50],
    })


def _scan_file(ap: str, rel: str, stats: Counter, languages: Counter,
               storage: List[Declaration]) -> List[Finding]:
    found: List[Finding] = []
    name = rel.rsplit("/", 1)[-1]
    ext = os.path.splitext(name)[1].lower()
    if ext in BINARY_CRYPTO_SUFFIXES:
        data = read_bytes(ap)
        if data:
            stats["crypto_material_files"] += 1
            found += scan_binary_material(data, rel)
            found += scan_sealed_binary(data, rel)
        return found
    text = read_text(ap)
    if text is None:
        stats["binary_skipped"] += 1
        return found
    stats["files_scanned"] += 1
    langs = EXT_LANGS.get(ext)
    if langs:
        languages[langs[0]] += 1
        found += scan_code(text, rel, langs)
    kind = manifest_kind(rel)
    if kind:
        stats["manifests"] += 1
        found += scan_manifest(kind, text, rel)
    if is_config_file(rel):
        stats["config_files"] += 1
        found += scan_config(text, rel)
    storage += declarations(text, rel)
    material = scan_material(text, rel) if any(h in text for h in MATERIAL_HINTS) else []
    if any(h in text for h in SEALED_HINTS):
        material += scan_sealed(text, rel)
    if material:
        stats["crypto_material_files"] += 1
    return found + material

"""Apply source-code rules to one file."""
from __future__ import annotations

import bisect
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..model import CLASSICALLY_BROKEN, PQ_SAFE, UNKNOWN, Finding
from ..rules.algorithms import CLASSICAL_GROUPS, classify_group_list, norm_curve
from ..rules.code_rules import (HANDWRITTEN_PQ, HANDWRITTEN_PQ_BIGRAMS, HANDWRITTEN_PQ_KINDS, HANDWRITTEN_PQ_MIN_KINDS,
                                HANDWRITTEN_PQ_PREFIXES, HANDWRITTEN_PQ_RULE, HANDWRITTEN_PQ_VECTORS,
                                HANDWRITTEN_PQ_VENDORED, HANDWRITTEN_PQ_WORDS, HASH_COMMENT, SLASH_COMMENT, CodeRule,
                                rules_for)
from ..rules.infer import infer, infer_protocol
from .common import is_test_path, line_of, make_finding

_GROUP_KEYS = ("alg", "alg2", "curve")
# a modulus size on the line; digest sizes are not key sizes (hash: "SHA-512", sha3-512, RSA-OAEP-512 is SHA-512 OAEP)
_KEYSIZE_RE = re.compile(r"(?<!sha-)(?<!sha[23]-)(?<!oaep-)\b(512|768|1024|1536|2048|3072|4096|7680|8192|15360)\b", re.I)
# curve named elsewhere on the matched line (createECDH('prime256v1'), GenerateKey(elliptic.P256()), JWT ES256 ...)
_LINE_CURVE_RE = re.compile(r"(?<![A-Za-z0-9])(prime256v1|secp256r1|secp384r1|secp521r1|secp256k1|nistP(?:256|384|521)|"
                            r"P-?(?:256|384|521)|brainpoolP\d+r1|Curve25519|ES256K|ES256|ES384|ES512|prime192v1|secp192r1)"
                            r"(?![A-Za-z0-9])", re.I)
# A combined name whose digest is broken makes the scheme classically broken, as the certificate reader and the config
# scanner already say: x509.MD5WithRSA / MD5withRSA signatures, SSH diffie-hellman-group1-sha1 / group14-sha1 /
# group-exchange-sha1 key exchange. (SHA1withRSA-style signature names keep their quantum-vulnerable verdict.)
_BROKEN_DIGEST = re.compile(r"(?i)\bmd[245]with|^diffie-hellman-group[\w-]*-sha1$")
_JWS_CURVE = {"es256": "P-256", "es384": "P-384", "es512": "P-521", "es256k": "secp256k1"}


def _curve_on_line(line: str) -> Optional[str]:
    m = _LINE_CURVE_RE.search(line)
    if not m:
        return None
    tok = m.group(1)
    return _JWS_CURVE.get(tok.lower()) or norm_curve(tok.replace("-", "").lower()) or tok


def _is_comment(stripped: str, lang: str) -> bool:
    if not stripped:
        return True
    if lang in HASH_COMMENT and stripped.startswith("#"):
        return True
    if lang in SLASH_COMMENT and stripped.startswith(("//", "/*", "* ", "*/")):
        return True
    if lang == "php" and stripped.startswith("#"):
        return True
    return False


# Comments are blanked out of the text the line rules see: block comments and their continuation lines, trailing
# `// ...` / `# ...` comments, Python docstrings, Elixir @doc heredocs, Ruby =begin/=end. String literals are matched
# only so that a "#", "//" or "/*" inside one is not taken for a comment; they are never blanked. Every token can end
# at a line end or the end of input (an unterminated quote stops at the line end), so one scan is linear in the text.
# Line tokens stop at \r as well as \n: in a CR-only file a trailing comment must not swallow the rest of the file.
_DQ = r'"(?:[^"\\\n\r]|\\.)*"?'
_SQ = r"'(?:[^'\\\n\r]|\\.)*'?"
_RUST_CHAR = r"'(?:[^'\\\n\r]|\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.))'"    # a lone ' is a lifetime: code
_TRIPLE = r'"""[\s\S]*?(?:"""|\Z)|' + r"'''[\s\S]*?(?:'''|\Z)"
_BLOCK = r"/\*[\s\S]*?(?:\*/|\Z)"
# a JS regex literal after an operator or keyword (/\/*$/ must not open a block comment); it ends at the line end
_JS_REGEX = (r"(?:[(,=:\[!&|?{};+\-*%~^<>]|\b(?:return|typeof|case|yield|void|throw|delete|in|of|else|do|await))"
             r"[ \t]*/(?![/*])(?:\\.|[^/\\\n\r])+/")
_TRIPLE_LANGS = {"python", "java", "csharp", "swift", "dart", "elixir"}
_COMMENT_SYNTAX: Dict[str, Tuple[List[str], List[str]]] = {}   # lang -> (comment patterns, skipped patterns)
for _lang in HASH_COMMENT | SLASH_COMMENT:
    _c: List[str] = []
    _s: List[str] = [_TRIPLE] if _lang in _TRIPLE_LANGS else []
    if _lang == "python":
        _c.append(r"^[ \t]*[rRuUbBfF]{0,2}(?:" + _TRIPLE + ")")        # a statement that is only a string: docstring
    if _lang == "elixir":
        _c.append(r"@(?:module|type)?doc[ \t]+(?:~[sS])?(?:" + _TRIPLE + ")")
    if _lang == "ruby":
        _c.append(r"^=begin\b[\s\S]*?(?:^=end\b|\Z)")
    if _lang in HASH_COMMENT:
        _c.append(r"#[^\n\r]*")
    if _lang == "php":
        _c.append(r"#(?!\[)[^\n\r]*")                                  # #[...] is a PHP 8 attribute
    if _lang in SLASH_COMMENT:
        _c += [r"//[^\n\r]*", _BLOCK]
    _s += [_DQ, _RUST_CHAR if _lang == "rust" else _SQ]
    if _lang in ("javascript", "go"):
        _s.append(r"`[^`]*`?")                                         # template literal / Go raw string
    if _lang == "javascript":
        _s.append(_JS_REGEX)
    _COMMENT_SYNTAX[_lang] = (_c, _s)
_TOKENIZERS = {lang: re.compile("(?P<c>" + "|".join(c) + ")|" + "|".join(s), re.M)
               for lang, (c, s) in _COMMENT_SYNTAX.items()}
_NOT_LINEBREAK = re.compile("[^\n\r\x0b\x0c\x1c\x1d\x1e\x85  ]")   # what str.splitlines() splits on


def _blank_comments(text: str, lang: str) -> str:
    """text with every comment replaced by spaces; line breaks and columns are kept, so lines and offsets line up."""
    rx = _TOKENIZERS.get(lang)
    if rx is None:
        return text
    parts: List[str] = []
    last = 0
    for m in rx.finditer(text):
        if m.group("c") is not None:
            parts += (text[last:m.start()], _NOT_LINEBREAK.sub(" ", m.group()))
            last = m.end()
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def _label(m) -> str:
    gd = m.groupdict()
    parts = [gd[k] for k in _GROUP_KEYS if gd.get(k)]
    return " ".join(parts) if parts else m.group(0)


def _build(rule: CodeRule, m, rel: str, lineno: int, line: str, lang: str) -> Optional[Finding]:
    gd = m.groupdict()
    snippet = line.strip()
    common: Dict[str, Any] = dict(rule_id=rule.id, category="code", title=rule.title, path=rel, line=lineno, snippet=snippet,
                  fix_type=rule.fix_type, confidence=rule.confidence, language=lang, remediation=rule.remediation,
                  nsa_action=rule.nsa_action)
    if rule.kind == "protocol":
        token = gd.get("alg") or gd.get("alg2") or ""
        proto = rule.algorithm if rule.algorithm not in ("@", "") else infer_protocol(token)
        if not proto:
            return None
        return make_finding(algorithm=proto, primitive="protocol", function=rule.function or "transport",
                            evidence=m.group(0), **common)
    if rule.kind == "groups":
        groups = gd.get("groups") or ""
        cls = classify_group_list(groups)
        label = ", ".join(cls["groups"]) if cls["groups"] else CLASSICAL_GROUPS  # type: ignore[arg-type]
        f = make_finding(algorithm=label, primitive="key-agreement", function="key-establishment",
                         evidence=f"groups: {' '.join(groups.split())[:160]}", status_override=cls, **common)
        f.extra["groups"] = cls["groups"]
        return f

    curve = norm_curve(gd.get("curve") or rule.curve)
    override = None
    if rule.algorithm == "@":
        label = _label(m)
        weak = _BROKEN_DIGEST.search(label)
        if weak:
            note = ("MD2, MD4 or MD5 signature digest. Collisions are practical" if weak.group(0)[:2].lower() == "md"
                    else "SHA-1-based or small-group DH")
            override = {"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note}
        t = infer(label) or infer(m.group(0))
        if not t:
            return None
        alg, prim, func = t
    else:
        alg = rule.algorithm
        t = infer(alg) or (alg, rule.primitive or "signature", rule.function or "authentication")
        prim, func = t[1], t[2]
    prim = rule.primitive or prim
    func = rule.function or func
    if curve is None and alg in ("ECDH", "ECDSA"):
        # the match's own curve first: a list line names several ("curve25519-sha256", "ecdh-sha2-nistp256")
        curve = _curve_on_line(m.group(0)) or _curve_on_line(line)
    if alg == "ECDH" and curve == "Curve25519":
        alg = "X25519"
    if rule.kind == "positive":
        common["remediation"] = None
    key_size = None
    if alg in ("RSA", "DH", "DSA"):
        ks = _KEYSIZE_RE.search(line)
        key_size = int(ks.group(1)) if ks else None
    f = make_finding(algorithm=alg, primitive=prim, function=func, curve=curve, key_size=key_size,
                     evidence=m.group(0)[:160], status_override=override,
                     extra={"hndl_also_needs": rule.hndl_also_needs} if rule.hndl_also_needs else None, **common)
    if rule.kind == "positive" and f.status == PQ_SAFE:
        f.remediation = "none"
    return f


# OpenSSL EC key set-up (EC_KEY_*, NID_*) serves ECDH and ECDSA alike. In a file that derives ECDH secrets and never
# signs, it is key agreement: harvest-now-decrypt-later exposed, unlike a signature.
_ECDH_OP = re.compile(r"\bECDH_compute_key\s*\(|\bEVP_PKEY_derive\s*\(")
_ECDSA_OP = re.compile(r"\bECDSA_(?:do_)?(?:sign|verify)\w*\s*\(|\bEVP_(?:DigestSign|DigestVerify|PKEY_sign|PKEY_verify)\w*\s*\(")
_EC_AS_ECDH = {"C-EC": "OpenSSL EC key for ECDH", "C-EC-NID": "OpenSSL named curve for ECDH"}
# A C header declares the API it wraps (`int crypto_sign_ed25519(...);`): a return type before the name means a
# prototype, not a call. Export and attribute macros in capitals may come first, as in libsecp256k1's own headers
# (`SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_ecdsa_verify(`). The rules still fire on calls and
# macros in headers. `extern` declares in any C file.
_HEADER = (".h", ".hh", ".hpp", ".hxx")
_EXTERN = re.compile(r"\s*extern\s")
_PROTOTYPE = re.compile(r"\s*(?:(?:extern|static|inline|const|unsigned|signed|struct|enum|[A-Z][A-Z0-9_]*)\s+)*"
                        r"(?!(?:return|else|case|goto|sizeof)\b)[A-Za-z_]\w*[\s*]+")
# Rust unit tests: a `#[cfg(test)] mod tests { ... }` block, usually at the end of the file but not always
_RUST_TEST_MOD = re.compile(r"(?m)^[ \t]*#\[cfg\(test\)\]\s*\n[ \t]*(?:pub(?:\([\w:]+\))?\s+)?mod\s+\w+\s*\{")
_RUST_BRACES = re.compile(_TOKENIZERS["rust"].pattern + r"|(?P<b>[{}])", re.M)   # braces outside comments/strings


def _rust_test_lines(text: str) -> List[Tuple[int, int]]:
    """Sorted, merged (first, last) line ranges of the `#[cfg(test)] mod` bodies; code after a module is production."""
    heads = list(_RUST_TEST_MOD.finditer(text))
    if not heads:
        return []
    close: Dict[int, int] = {}
    stack: List[int] = []
    for t in _RUST_BRACES.finditer(text):
        if t.group("b") == "{":
            stack.append(t.start())
        elif t.group("b") == "}" and stack:
            close[stack.pop()] = t.start()
    newlines = [m.start() for m in re.finditer("\n", text)]
    spans = sorted((bisect.bisect_left(newlines, m.start()) + 1,
                    bisect.bisect_left(newlines, close.get(m.end() - 1, len(text))) + 1) for m in heads)
    merged: List[Tuple[int, int]] = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return merged


def _as_ecdh(f: Finding) -> Finding:
    return make_finding(rule_id=f.rule_id, category=f.category, title=_EC_AS_ECDH[f.rule_id], algorithm="ECDH",
                        primitive="key-agreement", function="key-establishment", path=f.path, line=f.line,
                        snippet=f.snippet, evidence=f.evidence, curve=f.curve, fix_type=f.fix_type,
                        remediation="kex-code", confidence=f.confidence, language=f.language, nsa_action=f.nsa_action)


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+")    # invNTT -> inv NTT, RejNTTPoly -> Rej NTT Poly


def _arith_kinds(code: str) -> List[str]:
    """Kinds of lattice arithmetic the identifiers in `code` name (rules/code_rules.py HANDWRITTEN_PQ_WORDS)."""
    found: Set[str] = set()
    for ident in dict.fromkeys(_IDENT.findall(code)):
        words = [w.lower() for w in _WORD.findall(ident)]
        if len(words) > 1 and words[0] in HANDWRITTEN_PQ_PREFIXES:
            found.add(HANDWRITTEN_PQ_PREFIXES[words[0]])
        for i, w in enumerate(words):
            kind = HANDWRITTEN_PQ_WORDS.get(w) or HANDWRITTEN_PQ_WORDS.get(w.rstrip("0123456789"))
            if kind:
                found.add(kind)
            if i and (words[i - 1], w) in HANDWRITTEN_PQ_BIGRAMS:
                found.add(HANDWRITTEN_PQ_BIGRAMS[(words[i - 1], w)])
        if len(found) == len(HANDWRITTEN_PQ_KINDS):
            break
    return [k for k in HANDWRITTEN_PQ_KINDS if k in found]


def _handwritten_pq(text: str, rel: str, lang: str) -> List[Finding]:
    """ML-KEM / ML-DSA arithmetic implemented in this file instead of called from a vetted library: one finding per
    algorithm, at the first line that names its modulus. Test paths, test vectors and vendored libraries never fire."""
    if (not any(spec["modulus"].search(text) for spec in HANDWRITTEN_PQ.values()) or is_test_path(rel)
            or HANDWRITTEN_PQ_VENDORED.search(rel) or HANDWRITTEN_PQ_VECTORS.search(rel)):
        return []
    code = _blank_comments(text, lang)
    kinds = _arith_kinds(code)
    if len(kinds) < HANDWRITTEN_PQ_MIN_KINDS:
        return []
    lines = text.splitlines()
    out: List[Finding] = []
    for alg, spec in HANDWRITTEN_PQ.items():
        hit = next(((i, m) for i, ln in enumerate(code.splitlines(), 1) for m in [spec["modulus"].search(ln)] if m),
                   None)
        if not hit:
            continue
        idx, m = hit
        named = "" if re.sub(r"[_']", "", m.group(0)).startswith(spec["q"]) else f" ({m.group(0)})"   # KYBER_Q, 0xD01
        note = (f"This code implements {alg} itself and does not call a vetted library. It has no review for side "
                "channels. The algorithm is fixed in application code (no cryptographic agility)")
        out.append(make_finding(
            rule_id=HANDWRITTEN_PQ_RULE, category="code", title=f"Hand-written {alg} arithmetic (not a vetted library)",
            algorithm=alg, primitive=spec["primitive"], function=spec["function"], path=rel, line=idx,
            snippet=lines[idx - 1] if idx - 1 < len(lines) else "",
            evidence=f"q = {spec['q']}{named} with {', '.join(kinds)}",
            status_override={"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note},
            remediation="hand-written-pq", confidence="medium", language=lang, nsa_action=5))
    return out


def scan_code(text: str, rel: str, langs: Sequence[str]) -> List[Finding]:
    lines = text.splitlines()
    out: List[Finding] = []
    seen: Set[Tuple[str, int, int]] = set()
    header = rel.lower().endswith(_HEADER)
    for lang in langs:
        rules = [r for r in rules_for(lang) if not r.guard or r.guard.search(text)]
        line_rules = [r for r in rules if not r.whole_file]
        file_rules = [r for r in rules if r.whole_file]
        # rules match the code with comments blanked out (same columns); snippets keep the original line
        blanked = _blank_comments(text, lang)
        code_lines = lines if blanked is text else blanked.splitlines()
        for idx, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            code = code_lines[idx - 1]
            if _is_comment(line.lstrip(), lang) or not code.strip():
                continue
            for r in line_rules:
                if r.line_guard and not r.line_guard.search(line):
                    continue
                for m in r.rx.finditer(code):
                    key = (r.id, idx, m.start())
                    if key in seen:
                        continue
                    if lang == "c" and (_EXTERN.match(code) or header and _PROTOTYPE.fullmatch(code[:m.start()])):
                        continue
                    seen.add(key)
                    f = _build(r, m, rel, idx, line, lang)
                    if f:
                        out.append(f)
        for r in file_rules:
            for m in r.rx.finditer(text):
                idx = line_of(text, m.start())
                key = (r.id, idx, 0)
                if key in seen:
                    continue
                seen.add(key)
                f = _build(r, m, rel, idx, lines[idx - 1] if idx - 1 < len(lines) else "", lang)
                if f:
                    out.append(f)
    # A TLS-groups rule already classifies PQ group names on its line; drop the generic duplicate.
    group_lines = {(f.line, g) for f in out if f.rule_id.endswith(("GROUPS", "CURVE-PREFS"))
                   for g in f.extra.get("groups", [])}
    grouped = {ln for ln, _ in group_lines}
    out = [f for f in out if not (f.rule_id == "ANY-PQ-SIGNAL" and f.line in grouped)]
    if "c" in langs and _ECDH_OP.search(text) and not _ECDSA_OP.search(text):
        out = [_as_ecdh(f) if f.rule_id in _EC_AS_ECDH and f.algorithm == "ECDSA" else f for f in out]
    out += _handwritten_pq(text, rel, langs[0])
    if "rust" in langs:
        spans = _rust_test_lines(text)
        starts = [a for a, _ in spans]
        for f in out:
            i = bisect.bisect_right(starts, f.line) - 1
            if i >= 0 and f.line <= spans[i][1]:
                f.in_test = True
    return out

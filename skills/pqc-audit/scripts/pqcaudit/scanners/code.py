"""Apply source-code rules to one file."""
from __future__ import annotations

import bisect
import re
from array import array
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


# EC key set-up (OpenSSL EC_KEY_* and NID_*, mbed TLS ecp_gen_key) serves ECDH and ECDSA alike. In a file that derives
# ECDH secrets and never signs, it is key agreement: harvest-now-decrypt-later exposed, unlike a signature.
_ECDH_OP = re.compile(r"\bECDH_compute_key\s*\(|\bEVP_PKEY_derive\s*\(|"
                      r"\bmbedtls_ecdh_(?:calc_secret|compute_shared)\s*\(")
_ECDSA_OP = re.compile(r"\bECDSA_(?:do_)?(?:sign|verify)\w*\s*\(|"
                       r"\bEVP_(?:DigestSign|DigestVerify|PKEY_sign|PKEY_verify)\w*\s*\(|"
                       r"\bmbedtls_(?:ecdsa_(?:sign|verify|write_signature|read_signature)|pk_(?:sign|verify))\w*\s*\(")
_EC_AS_ECDH = {"C-EC": "OpenSSL EC key for ECDH", "C-EC-NID": "OpenSSL named curve for ECDH",
               "C-MBEDTLS-ECP": "mbed TLS EC key for ECDH"}
# mbed TLS pk_sign / pk_verify: the key context holds the algorithm. A function body that names one key family (the
# type, or the mbedtls_pk_rsa / mbedtls_pk_ec accessor) shows the key; MBEDTLS_PK_ECKEY_DH cannot sign.
_PK_RULE = "C-MBEDTLS-PK"
_PK_KEY_FAMILY = (("RSA", re.compile(r"\bMBEDTLS_PK_(?:RSA|RSA_ALT|RSASSA_PSS)\b|\bmbedtls_pk_rsa\s*\(")),
                  ("ECDSA", re.compile(r"\bMBEDTLS_PK_(?:ECKEY|ECDSA)\b|\bmbedtls_pk_ec\s*\(")))
_PK_TITLE = {"RSA": "mbed TLS public-key signature (RSA key)", "ECDSA": "mbed TLS public-key signature (EC key)"}
_HEADER = (".h", ".hh", ".hpp", ".hxx")
# Comments have already been blanked. Strings and preprocessor directives are single tokens, so braces and
# parentheses in them cannot change a declaration's extent. A continued #define stays a directive.
_C_TOKENS = re.compile(r"(?P<directive>(?:^|(?<=\r))[ \t]*#(?:\\(?:\r\n|[\r\n])|[^\r\n])*)|"
                       + _DQ + "|" + _SQ + r"|[A-Za-z_]\w*|::|[^\s]", re.M)
_C_WORD = re.compile(r"[A-Za-z_]\w*\Z")
_C_ATTRIBUTE = re.compile(r"(?:__attribute__?|__declspec|alignas|_Alignas|[A-Z][A-Z0-9_]*)\Z")
_C_EXPR_WORDS = {"return", "co_return", "co_await", "co_yield", "__extension__", "throw", "new", "delete",
                 "else", "case", "goto", "sizeof", "alignof",
                 "_Alignof", "typeof", "__typeof__", "decltype", "typeid", "if", "for", "while", "switch", "do",
                 "and", "or", "not", "xor", "bitand", "bitor", "compl", "and_eq", "or_eq", "xor_eq", "not_eq"}
_C_TYPE_WORDS = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool", "_Bool",
                 "struct", "union", "enum", "const", "volatile", "restrict", "_Atomic", "_Complex", "_Imaginary",
                 "extern", "static", "inline", "typedef", "auto", "constexpr", "consteval", "constinit", "virtual"}
_C_DECL_SUFFIX = {"const", "volatile", "noexcept", "override", "final"}
_C_BRACES = re.compile(r"(?P<directive>(?:^|(?<=\r))[ \t]*#(?:\\(?:\r\n|[\r\n])|[^\r\n])*)|"
                       + _DQ + "|" + _SQ + r"|(?P<b>[{}])", re.M)
_C_BODY_HEAD = re.compile(r"\)(?:\s*(?:const|noexcept|override|final))*\s*\Z")


def _c_declaration_names(text: str, header: bool = False) -> Set[int]:
    """Offsets of declared function names, never their arguments or bodies. Ambiguous syntax remains a finding.

    A type prefix, balanced parameters and a declaration/body terminator must agree. This small lexical pass
    handles split signatures and API attributes without treating calls in initializers, macros or bodies as
    declarations. It does not expand macros or try to parse the full C++ grammar.
    """
    # Compact offsets and bracket pairs keep a punctuation-heavy file from retaining millions of regex matches.
    tokens: List[str] = []
    offsets, close = array("Q"), array("i")
    for tok in _C_TOKENS.finditer(text):
        tokens.append("" if tok.group("directive") is not None else tok.group())
        offsets.append(tok.start())
        close.append(-1)
    stack: List[int] = []
    for i, val in enumerate(tokens):
        if val in ("(", "["):
            stack.append(i)
        elif val in (")", "]") and stack:
            expected = "(" if val == ")" else "["
            if tokens[stack[-1]] == expected:
                close[stack.pop()] = i
            else:
                stack.clear()

    def tail(i: int) -> str:
        while i < len(tokens):
            val = tokens[i]
            if val in (";", "{"):
                return val
            if val == "[" and i + 1 < len(tokens) and tokens[i + 1] == "[" and close[i] >= 0:
                i = close[i] + 1
                continue
            if val not in _C_DECL_SUFFIX and not _C_ATTRIBUTE.fullmatch(val):
                return ""
            i += 1
            if i < len(tokens) and tokens[i] == "(":
                if close[i] < 0:
                    return ""
                i = close[i] + 1
        return ""

    names: Set[int] = set()
    prefix_ok, words = True, 0
    typed_prefix, extern = False, False
    i = 0
    while i < len(tokens):
        val = tokens[i]
        if val in ("", ";", "{", "}"):
            prefix_ok, words = True, 0
            typed_prefix, extern = False, False
        elif prefix_ok and val == "[" and i + 1 < len(tokens) and tokens[i + 1] == "[" and close[i] >= 0:
            i = close[i] + 1
            continue
        elif _C_WORD.fullmatch(val):
            if val in _C_EXPR_WORDS:
                prefix_ok = False
            elif i + 1 < len(tokens) and tokens[i + 1] == "(":
                end = close[i + 1]
                qualified = i > 0 and tokens[i - 1] == "::"
                terminator = tail(end + 1) if prefix_ok and words and end >= 0 else ""
                typed_params = (i + 2 < len(tokens) and tokens[i + 2] in _C_TYPE_WORDS
                                and (i + 3 >= len(tokens) or tokens[i + 3] not in ("(", "{")))
                # A body proves a definition. A semicolon alone is also consistent with `factor * RSA_new()`
                # or `RETURN RSA_new()`, where RETURN is a macro. Require explicit type evidence for prototypes.
                declared = (terminator == "{" or terminator == ";" and (typed_prefix or typed_params)
                            or end < 0 and typed_prefix and (header or extern))
                if prefix_ok and words and not qualified and declared:
                    names.add(offsets[i])
                elif prefix_ok and _C_ATTRIBUTE.fullmatch(val) and end >= 0:
                    # An export/attribute macro can precede the return type. Its arguments are not a type.
                    i = end + 1
                    continue
                prefix_ok = False
            else:
                words += 1
                typed_prefix |= val in _C_TYPE_WORDS
                extern |= val == "extern"
        elif val in ("*", "::") and words:
            pass
        elif val in ('"C"', '"C++"') and i and tokens[i - 1] == "extern":
            pass
        else:
            prefix_ok = False
        i += 1
    return names


def _c_function_bodies(code: str) -> List[Tuple[int, int]]:
    """Sorted (open, close) offsets of function bodies: the outermost blocks that follow a parameter list. The blocks of
    extern "C", namespaces, structs and initializers are not bodies. Comments are already blanked."""
    bodies: List[Tuple[int, int]] = []
    stack: List[Tuple[int, bool]] = []
    inside = 0                                   # open bodies on the stack (0 or 1)
    for t in _C_BRACES.finditer(code):
        if t.group("b") == "{":
            body = not inside and bool(_C_BODY_HEAD.search(code, max(0, t.start() - 64), t.start()))
            stack.append((t.start(), body))
            inside += body
        elif t.group("b") == "}" and stack:
            start, body = stack.pop()
            if body:
                bodies.append((start, t.start()))
                inside -= 1
    bodies += [(start, len(code)) for start, body in stack if body]
    return sorted(bodies)


class _PkKeys:
    """The pk key family of the function around each pk call: read once per function body."""

    def __init__(self, code: str):
        self.code, self.bodies = code, _c_function_bodies(code)
        self.found: Dict[int, Optional[Tuple[str, str]]] = {}

    def at(self, pos: int) -> Optional[Tuple[str, str]]:
        """(algorithm, evidence) when the body around offset `pos` names exactly one key family."""
        i = bisect.bisect_right(self.bodies, (pos, len(self.code))) - 1
        if i < 0 or pos > self.bodies[i][1]:
            return None
        if i not in self.found:
            start, end = self.bodies[i]
            hits = [(alg, m.group(0)) for alg, rx in _PK_KEY_FAMILY for m in [rx.search(self.code, start, end)] if m]
            self.found[i] = hits[0] if len(hits) == 1 else None
        return self.found[i]


def _with_pk_key(f: Finding, alg: str, token: str) -> Finding:
    return make_finding(rule_id=f.rule_id, category=f.category, title=_PK_TITLE[alg], algorithm=alg,
                        primitive=f.primitive, function=f.function, path=f.path, line=f.line, snippet=f.snippet,
                        evidence=f"{f.evidence} (the function names {token.rstrip(' (')})", fix_type=f.fix_type,
                        remediation=f.remediation, confidence=f.confidence, language=f.language,
                        nsa_action=f.nsa_action)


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
    c_derives, c_signs = False, False
    pk_keys: Optional[_PkKeys] = None
    offsets: List[int] = []
    offset = 0
    if "c" in langs:
        for line in text.splitlines(keepends=True):
            offsets.append(offset)
            offset += len(line)
    for lang in langs:
        rules = [r for r in rules_for(lang) if not r.guard or r.guard.search(text)]
        line_rules = [r for r in rules if not r.whole_file]
        file_rules = [r for r in rules if r.whole_file]
        # rules match the code with comments blanked out (same columns); snippets keep the original line
        blanked = _blank_comments(text, lang)
        code_lines = lines if blanked is text else blanked.splitlines()
        declarations = _c_declaration_names(blanked, header) if lang == "c" else set()
        if lang == "c":
            c_derives = any(m.start() not in declarations for m in _ECDH_OP.finditer(blanked))
            c_signs = any(m.start() not in declarations for m in _ECDSA_OP.finditer(blanked))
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
                    if lang == "c" and offsets[idx - 1] + m.start() in declarations:
                        continue
                    seen.add(key)
                    f = _build(r, m, rel, idx, line, lang)
                    if f and r.id == _PK_RULE:
                        pk_keys = pk_keys or _PkKeys(blanked)
                        key_family = pk_keys.at(offsets[idx - 1] + m.start())
                        if key_family:
                            f = _with_pk_key(f, *key_family)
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
    if c_derives and not c_signs:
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

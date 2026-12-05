"""Storage sized for classical keys and signatures (rule ANY-PQ-STORAGE).

Post-quantum public keys and signatures are tens of times larger than classical ones: an ML-DSA-65 public key is
1,952 bytes and its signature 3,309, against 32 and 64 for Ed25519. A database column or a fixed-size wire field
declared for the classical size rejects or truncates the new value, so the migration fails at the database rather
than in the crypto code. This module finds declarations of columns and fields that hold a public key or a signature
and cannot hold an ML-DSA-65 one in their encoding (bytes for binary types, base64 characters for text, hex where the
name says so).

Scope: persisted and wire formats. SQL schemas and migrations, Liquibase changelogs, ORM models and migrations (Rails,
Django, SQLAlchemy/Alembic, Prisma, Laravel, knex, Sequelize, Ecto, GORM, JPA, TypeORM, EF Core) and nanopb field
options. Fixed arrays in code (`uint8_t pk[32]`) are typed to their algorithm and correct by construction.

Migrations are history. `declarations()` returns every declaration of a key or signature column in one file, sized or
not, and every drop; `resolve()` keeps the schema as it stands. A current-state source (schema.rb, structure.sql,
models, entities, schema.prisma, .proto) decides for its column name; otherwise the last migration that declares or
drops the column does, in natural path order (V2 before V10, 1.9.1 before 10.0.0). Down migrations and Liquibase
rollback blocks are skipped. The resolution key is the column name, so same-named columns in different tables share
it; test paths resolve among themselves.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Pattern, Sequence, Tuple, Union

from ..model import INFO, Finding
from ..rules.code_rules import STORAGE_RULE
from .common import is_test_path, make_finding

TITLE = "Storage sized for classical keys or signatures"
ALGORITHM = "key/signature storage"
# what the column must hold (ML-DSA-65, bytes), and ML-DSA-87 (CNSA 2.0) for the evidence
NEED: Dict[str, Tuple[str, int, int]] = {
    "public key": ("an ML-DSA-65 public key", 1952, 2592),
    "signature": ("an ML-DSA-65 signature", 3309, 4627),
}

EXT_LANG = {".sql": "sql", ".ddl": "sql", ".rb": "ruby", ".py": "python", ".java": "java", ".kt": "java",
            ".scala": "java", ".groovy": "java", ".ts": "javascript", ".mts": "javascript", ".cts": "javascript",
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".go": "go", ".cs": "csharp",
            ".php": "php", ".ex": "elixir", ".exs": "elixir", ".prisma": "prisma", ".proto": "protobuf",
            ".options": "protobuf", ".xml": "xml"}

# a file worth reading: it names a key or signature column, or carries an annotation whose field may
_HINT = re.compile(r"(?i)pub(?:lic)?_?key|sig(?:nature)?s?\b|verif\w{0,8}?_?key|@Column\b|\[(?:MaxLength|StringLength|"
                   r"Column)\b|HasMaxLength")
# migration history (the schema as it was), as opposed to a current-state source
HISTORY = re.compile(r"(?i)(?:^|/)(?:migrate|migrations?|versions|changelogs?|changesets?|evolutions|flyway|liquibase)/"
                     r"|(?:^|/)V\d+(?:[._]\d+)*__[^/]*\.sql$|changelog[^/]*\.(?:xml|sql)$|\.(?:up|down)\.sql$")
# the "down" half of a migration file, until the next "up"; Liquibase rollback blocks
_DOWN = re.compile(r"^\s*(?:def\s+(?:down|downgrade)\b|(?:public\s+)?(?:async\s+)?function\s+down\b|(?:public\s+)?async"
                   r"\s+down\s*\(|exports\.down\b|down\s*:\s*(?:async\s*)?(?:function|\()|protected\s+override\s+void"
                   r"\s+Down\s*\(|override\s+fun\s+down\b)|<rollback\b")
_UP = re.compile(r"^\s*(?:def\s+(?:up|upgrade|change)\b|(?:public\s+)?(?:async\s+)?function\s+up\b|(?:public\s+)?async"
                 r"\s+up\s*\(|exports\.up\b|up\s*:\s*(?:async\s*)?(?:function|\()|protected\s+override\s+void\s+Up\s*"
                 r"\(|override\s+fun\s+up\b)|</rollback>")
# an asymmetric hint near a signature column: without one, a webhook HMAC or a forum signature is not a finding
_ASYM = re.compile(r"(?i)ed25519|ed448|ecdsa|eddsa|secp\d|p-?256|p-?384|\brsa|ml[-_]?dsa|slh[-_]?dsa|x\.?509|"
                   r"certificate|\bjws\b|\bjwk|\bcose\b|webauthn|attestation|pub(?:lic)?_?key|verif\w{0,8}?_?key")
_CONTEXT_LINES = 12
# SQL DDL inside another language's file: the line must look like DDL (or give a size), so prose such as "returns the
# signature JSON" is not a declaration
_DDL_WORDS = re.compile(r"(?i)\b(?:create|alter|add|column|table|modify)\b")

_ENCODING_WORDS = {"pem", "der", "b64", "base64", "hex", "raw", "bytes", "bin", "data", "value", "encoded", "jwk",
                   "blob", "str", "string", "text"}
_KEY_PREFIX = {"public", "pub", "verify", "verifying", "verification"}
_BYTE_TYPES = {"binary", "varbinary", "raw", "tinyblob", "largebinary", "binaryfield", "bytes", "blob", "bytea",
               "longblob", "mediumblob", "byte[]", "bytearray", "buffer", "uint8array", "[]byte"}
_UNBOUNDED = {"text", "mediumtext", "longtext", "clob", "nclob", "bytea", "blob", "longblob", "mediumblob", "json",
              "jsonb", "unicodetext", "textfield", "largebinary", "ntext", "image"}
_TINY = {"tinyblob", "tinytext"}

_SQL_TYPES = (r"\[?(?P<type>n?varchar2?|n?char(?:acter)?(?:\s+varying)?|(?:var)?binary|raw|tinyblob|tinytext|text|"
              r"mediumtext|longtext|bytea|blob|longblob|mediumblob|clob|jsonb?)\]?")
_SIZE = r"(?:\s*\(\s*(?P<n>\d{1,7})\s*(?:byte|char)?\s*\))?"
_SA_TYPES = (r"(?P<type>String|Unicode|UnicodeText|Text|LargeBinary|Binary|VARCHAR|NVARCHAR|CHAR|NCHAR|BINARY|"
             r"VARBINARY|BLOB|TEXT|CLOB)")
_SA_SIZE = r"(?:\s*\(\s*(?:length\s*=\s*)?(?P<n>\d{1,7}))?"
_DJ_SIZE = r"\s*\((?:[^)\n]{0,200}?\bmax_length\s*=\s*(?P<n>\d{1,7}))?"
_Q = r"[`\"'\[]?"
_QC = r"[`\"'\]]?"

_ANY = tuple(EXT_LANG)
_CODE = tuple(e for e in EXT_LANG if e not in (".prisma", ".proto", ".options"))
_JS = (".ts", ".mts", ".cts", ".js", ".mjs", ".cjs")
_JVM = (".java", ".kt", ".scala", ".groovy")


@dataclass(frozen=True)
class _Form:
    exts: Tuple[str, ...]
    rx: Pattern
    platform: str                        # picks the playbook snippet
    default: Optional[int] = None        # capacity when no size is given (Laravel / knex / Sequelize strings: 255)
    note: str = ""                       # why that default


def _f(exts: Sequence[str], platform: str, pattern: str, default: Optional[int] = None, note: str = "") -> _Form:
    return _Form(tuple(exts), re.compile(pattern), platform, default, note)


# each pattern names the column (group `name`, or `attr` with an optional explicit `cname`), the type (`type`) and the
# size (`n`); a missing size means the type's own limit (_capacity)
_FORMS: List[_Form] = [
    # SQL DDL, also inside migration strings: public_key VARCHAR(255), ALTER COLUMN x TYPE bytea, MODIFY x BINARY(64)
    _f(_CODE, "sql", rf"(?i)(?<![\w.$]){_Q}(?P<name>[A-Za-z_]\w{{0,63}}){_QC}\s+(?:(?:set\s+data\s+)?type\s+)?"
              rf"{_SQL_TYPES}(?!\w){_SIZE}"),
    # Liquibase: <column name="PUBLIC_KEY" type="VARCHAR(2048)"/>, <modifyDataType columnName=... newDataType=...>
    _f((".xml",), "liquibase", r'(?i)<column\b(?=[^>]{0,400}?\bname\s*=\s*"(?P<name>\w+)")(?=[^>]{0,400}?\btype\s*=\s*"\s*'
                  rf'{_SQL_TYPES}{_SIZE})'),
    _f((".xml",), "liquibase", r'(?i)<modifyDataType\b(?=[^>]{0,400}?\bcolumnName\s*=\s*"(?P<name>\w+)")(?=[^>]{0,400}?'
                  rf'\bnewDataType\s*=\s*"\s*{_SQL_TYPES}{_SIZE})'),
    # Rails: t.string "public_key", limit: 64 / add_column :devices, :public_key, :string, limit: 64
    _f((".rb",), "rails", r"""\bt\.(?P<type>string|binary|text)\s*\(?\s*[:"'](?P<name>\w+)["']?(?:[^#\n]{0,200}?\blimit:\s*"""
                 r"""(?P<n>\d{1,7}))?"""),
    _f((".rb",), "rails", r"""\b(?:add|change)_column\s*\(?\s*[:"']?\w+["']?\s*,\s*[:"'](?P<name>\w+)["']?\s*,\s*[:"']"""
                 r"""(?P<type>string|binary|text)["']?(?:[^#\n]{0,200}?\blimit:\s*(?P<n>\d{1,7}))?"""),
    # Django models and migrations: public_key = models.CharField(max_length=88) / ("public_key", models.CharField(...))
    _f((".py",), "django", rf"(?P<name>\w+)\s*=\s*(?:models\.)?(?P<type>CharField|BinaryField|TextField|SlugField){_DJ_SIZE}"),
    _f((".py",), "django", rf"""\(\s*["'](?P<name>\w+)["']\s*,\s*(?:models\.)?(?P<type>CharField|BinaryField|TextField)"""
                 rf"""{_DJ_SIZE}"""),
    # SQLAlchemy: public_key = Column(String(64)), name: Mapped[bytes] = mapped_column(LargeBinary(64)),
    # pk = sa.Column("public_key", sa.String(64)); Alembic sa.Column("public_key", ...) and alter_column(type_=...)
    _f((".py",), "sqlalchemy", r"(?P<attr>\w+)\s*(?::\s*Mapped\[[^\]\n]{0,80}\]\s*)?=\s*(?:\w+\.)?(?:Column|mapped_column)\s*\(\s*"
                 rf"""(?:["'](?P<cname>\w+)["']\s*,\s*)?(?:\w+\.)?{_SA_TYPES}\b{_SA_SIZE}"""),
    _f((".py",), "sqlalchemy", rf"""(?:^|[\s(,])(?:\w+\.)?Column\s*\(\s*["'](?P<name>\w+)["']\s*,\s*(?:\w+\.)?{_SA_TYPES}\b"""
                 rf"""{_SA_SIZE}"""),
    _f((".py",), "sqlalchemy", r"""\balter_column\s*\(\s*["']\w+["']\s*,\s*["'](?P<name>\w+)["'][^)\n]{0,200}?\btype_\s*=\s*"""
                 rf"""(?:\w+\.)?{_SA_TYPES}\b{_SA_SIZE}"""),
    # Laravel: $table->string('public_key', 88) (string() defaults to 255); knex: table.string('public_key', 88)
    _f((".php",), "laravel", r"""\$\w+->(?P<type>string|char|binary|text|mediumText|longText)\s*\(\s*["'](?P<name>\w+)["']"""
                  r"""(?:\s*,\s*(?:length\s*:\s*)?(?P<n>\d{1,7}))?""", 255, "Laravel's default string length"),
    _f(_JS, "knex", r"""\b\w+\.(?P<type>string|binary|text)\s*\(\s*["'](?P<name>\w+)["'](?:\s*,\s*(?P<n>\d{1,7}))?""", 255,
       "knex's default string length"),
    # Sequelize: publicKey: DataTypes.STRING(88) / { type: Sequelize.STRING } (STRING defaults to 255)
    _f(_JS, "sequelize", r"""["']?(?P<name>\w+)["']?\s*:\s*(?:\{[^}\n]{0,200}?\btype\s*:\s*)?(?:DataTypes|Sequelize|DataType)\."""
            r"""(?P<type>STRING|CHAR|TEXT|BLOB)\b(?:\s*\(\s*(?P<n>\d{1,7}))?""", 255,
       "Sequelize's default STRING length"),
    # Ecto migrations: add :public_key, :string, size: 88 (:string defaults to 255)
    _f((".ex", ".exs"), "ecto", r"""\b(?:add|modify)\s*\(?\s*:(?P<name>\w+)\s*,\s*:(?P<type>string|binary|text)"""
                        r"""(?:[^#\n]{0,200}?\bsize:\s*(?P<n>\d{1,7}))?""", 255, "Ecto's default :string size"),
    # Prisma: publicKey String @db.VarChar(88) (MySQL String without @db is VARCHAR(191): handled in declarations())
    _f((".prisma",), "prisma", r"^\s*(?P<name>\w+)\s+(?P<ptype>String|Bytes)\??(?:[^\n]{0,300}?@db\.(?P<type>\w+)"
                     r"(?:\(\s*(?P<n>\d{1,7})\s*\))?)?"),
    # GORM: PublicKey []byte `gorm:"size:64"` / `gorm:"type:varchar(88)"`
    _f((".go",), "gorm", r"""^\s*(?P<name>\w+)\s+(?P<gtype>\[\]byte|\*?string)\s+`[^`\n]{0,200}?gorm:"[^"\n]{0,200}?"""
                 r"""(?:\btype:(?P<type>\w+)(?:\((?P<n2>\d{1,7})\))?|\bsize:(?P<n>\d{1,7}))"""),
    # EF Core fluent: .Property(d => d.PublicKey).HasMaxLength(88) / .HasColumnType("varbinary(64)")
    _f((".cs",), "efcore", r"""\.Property\s*\(\s*\w+\s*=>\s*\w+\.(?P<name>\w+)\s*\)[^;\n]{0,300}?(?:\.HasMaxLength\s*\(\s*"""
                 r"""(?P<n>\d{1,7})|\.HasColumnType\s*\(\s*"\s*(?P<type>\w+)\s*(?:\(\s*(?P<n2>\d{1,7}))?)"""),
    # nanopb: bytes public_key = 1 [(nanopb).max_size = 64]; .options: Device.public_key max_size:64
    _f((".proto",), "nanopb", r"\b(?P<ptype>bytes|string)\s+(?P<name>\w+)\s*=\s*\d+\s*\[[^\]\n]{0,300}?\(nanopb\)\."
                    r"(?P<opt>max_size|max_length)\s*=\s*(?P<n>\d{1,7})"),
    _f((".options",), "nanopb", r"^\s*[\w.*]+?\.(?P<name>\w+)\s+[^\n]{0,300}?\b(?P<opt>max_size|max_length):\s*(?P<n>\d{1,7})"),
]

_DROPS: List[Tuple[Tuple[str, ...], Pattern]] = [
    (_ANY, re.compile(rf"(?i)\bdrop\s+(?:column\s+)?(?:if\s+exists\s+)?{_Q}(?P<name>\w+)")),
    ((".xml",), re.compile(r'(?i)<dropColumn\b(?=[^>]{0,400}?\bcolumnName\s*=\s*"(?P<name>\w+)")')),
    ((".rb",), re.compile(r"""\bremove_column\s*\(?\s*[:"']?\w+["']?\s*,\s*[:"'](?P<name>\w+)""")),
    ((".php",) + _JS, re.compile(r"""\.?dropColumn\s*\(\s*\[?\s*["'](?P<name>\w+)""")),
    ((".py",), re.compile(r"""\bdrop_column\s*\(\s*["']\w+["']\s*,\s*["'](?P<name>\w+)""")),
    ((".ex", ".exs"), re.compile(r"""\bremove\s*\(?\s*:(?P<name>\w+)""")),
]

# annotation on the line, field on the same line or one of the next few: JPA / TypeORM @Column, EF Core attributes
_ANNOTATION = re.compile(r"@Column\s*\((?P<args>[^)\n]{0,300})\)|\[(?:MaxLength|StringLength)\s*\(\s*(?P<n>\d{1,7})"
                         r"|\[Column\s*\((?P<cargs>[^\]\n]{0,300})\]")
_FIELD = re.compile(
    r"(?:^|[\s;)])(?:(?:private|protected|public|internal|final|static|lateinit|open|override|readonly|virtual|"
    r"required)\s+)*(?:(?P<jtype>[\w.]+(?:<[\w.,\s]+>)?(?:\[\])?)\??\s+(?P<jname>\w+)\s*(?:[;={]|$)|"
    r"(?:va[lr]\s+)?(?P<kname>\w+)[!?]?\s*:\s*(?P<ktype>[\w.]+(?:\[\])?)\??)")
_ANN_LENGTH = re.compile(r"\blength\s*[=:]\s*(?P<n>\d{1,7})")
_ANN_NAME = re.compile(r"""\bname\s*[=:]\s*["'](?P<name>\w+)["']""")
_ANN_TYPE = re.compile(r"""(?:columnDefinition|TypeName|type)\s*[=:]\s*["']\s*(?P<type>\w+)\s*(?:\(\s*(?P<n>\d{1,7}))?"""
                       r"""|^\s*["'](?P<ptype>\w+)["']""")
_ANNOTATED_EXTS = _JVM + _JS + (".cs",)
_FIELD_SPAN = 400
_NOT_FIELD = {"return", "class", "interface", "import", "package", "new", "throw", "case", "else", "this"}

# Django AddField / AlterField / RemoveField span lines: the column name sits in a nearby name= argument
_DJ_FIELD = re.compile(rf"\bfield\s*=\s*(?:models\.)?(?P<type>CharField|BinaryField|TextField){_DJ_SIZE}")
_DJ_REMOVE = re.compile(r"\bRemoveField\s*\(")
_DJ_NAME = re.compile(r"""\bname\s*=\s*["'](?P<name>\w+)["']""")


@dataclass
class Declaration:
    """A column or field that holds a public key or a signature, as one file declares it (or drops it)."""
    path: str
    line: int
    snippet: str
    column: str                      # as written
    key: str                         # normalised name: the resolution key
    kind: Optional[str]              # "public key" | "signature"; None for a drop
    capacity: Optional[int] = None   # None: unbounded (TEXT, bytea, no size given)
    unit: str = "characters"
    hexed: bool = False
    declared: str = ""
    history: bool = False
    context: bool = False            # an asymmetric hint nearby (needed for signature columns)
    language: str = ""
    platform: str = ""               # sql, rails, django, ... (picks the playbook snippet)
    in_test: bool = False            # test schemas resolve among themselves, never against the application's

    @property
    def drop(self) -> bool:
        return self.kind is None


def words(name: str) -> List[str]:
    """publicKey, PUBLIC_KEY, SSHPublicKey -> ['public', 'key'] / ['ssh', 'public', 'key']."""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name))
    return [w for w in re.split(r"[^a-z0-9]+", s.lower()) if w]


def column_kind(name: str) -> Tuple[Optional[str], bool]:
    """('public key' | 'signature' | None, whether the name says hex). Encoding words at the end are ignored:
    public_key_pem is a public key, public_key_hash and signature_algorithm are not."""
    ws = words(name)
    hexed = False
    while ws and ws[-1] in _ENCODING_WORDS:
        hexed = hexed or ws[-1] == "hex"
        ws.pop()
    if not ws:
        return None, hexed
    last, prev = ws[-1], ws[-2] if len(ws) > 1 else ""
    if last in ("pubkey", "publickey") or (last == "key" and prev in _KEY_PREFIX):
        return "public key", hexed
    if last in ("signature", "sig", "signatures", "sigs"):
        return "signature", hexed
    return None, hexed


def need(kind: str, unit: str, hexed: bool, size: Optional[int] = None) -> int:
    """Characters or bytes the column must hold for `size` bytes (default: the ML-DSA-65 target)."""
    raw = size if size is not None else NEED[kind][1]
    if unit == "bytes":
        return raw
    return 2 * raw if hexed else 4 * ((raw + 2) // 3)


def _capacity(type_tok: str, n: Optional[str], default: Optional[int]) -> Tuple[Optional[int], str]:
    t = re.sub(r"\s+", "", type_tok).lower()
    unit = "bytes" if t in _BYTE_TYPES else "characters"
    if t in _TINY:
        return 255, unit
    if t in _UNBOUNDED:
        return None, unit
    if n:
        return int(n), unit
    # a default length applies to strings (Laravel, knex, Sequelize, Ecto: 255); unsized binary is a BLOB / bytea
    return (None if unit == "bytes" else default), unit


def _comment_mask(lines: Sequence[str], ext: str) -> List[bool]:
    """True for lines that are comments, or inside a down migration / Liquibase rollback in a history file."""
    mask = []
    block: Optional[str] = None
    for ln in lines:
        s = ln.strip()
        if block:
            mask.append(True)
            if block in s:
                block = None
            continue
        if s.startswith("/*") and "*/" not in s[2:]:
            block = "*/"
        elif s.startswith("<!--") and "-->" not in s[4:]:
            block = "-->"
        elif s.startswith("=begin") and ext == ".rb":
            block = "=end"
        mask.append(s.startswith(("--", "#", "//", "/*", "*", "<!--", "=begin")) and not s.startswith("#["))
    return mask


def _down_mask(lines: Sequence[str]) -> List[bool]:
    mask: List[bool] = []
    down = False
    for ln in lines:
        if _DOWN.search(ln):
            down = "</rollback>" not in ln            # a one-line <rollback>...</rollback> closes itself
            mask.append(True)
        elif _UP.search(ln):
            mask.append("</rollback>" in ln)
            down = False
        else:
            mask.append(down)
    return mask


def _group(m: "re.Match[str]", *names: str) -> Optional[str]:
    for n in names:
        if n in m.re.groupindex and m.group(n):
            return m.group(n)
    return None


def declarations(text: str, rel: str) -> List[Declaration]:
    """Declarations and drops of key and signature columns in one file."""
    ext = os.path.splitext(rel)[1].lower()
    if ext not in EXT_LANG or not _HINT.search(text):
        return []
    lines = text.splitlines()
    history = bool(HISTORY.search(rel))
    in_test = is_test_path(rel)
    sql_file = ext in (".sql", ".ddl")
    skip = _comment_mask(lines, ext)
    if history:
        skip = [a or b for a, b in zip(skip, _down_mask(lines))]
    mysql = ext == ".prisma" and re.search(r"""provider\s*=\s*["']mysql["']""", text) is not None
    out: List[Declaration] = []
    seen = set()

    def context(i: int) -> bool:
        return any(_ASYM.search(lines[j]) for j in range(max(0, i - _CONTEXT_LINES),
                                                         min(len(lines), i + _CONTEXT_LINES + 1)))

    def add(i: int, name: str, kind: Optional[str], cap: Optional[int] = None, unit: str = "characters",
            hexed: bool = False, declared: str = "", platform: str = "") -> None:
        key = "_".join(words(name))
        if (i, key) in seen:
            return
        seen.add((i, key))
        out.append(Declaration(path=rel, line=i + 1, snippet=lines[i].strip()[:300], column=name, key=key, kind=kind,
                               capacity=cap, unit=unit, hexed=hexed, declared=declared, history=history,
                               context=context(i), language=EXT_LANG[ext], platform=platform, in_test=in_test))

    def declare(i: int, name: str, type_tok: str, n: Optional[str], platform: str, default: Optional[int] = None,
                note: str = "", unit: Optional[str] = None, declared: Optional[str] = None) -> None:
        kind, hexed = column_kind(name)
        if not kind:
            return
        cap, u = _capacity(type_tok, n, default)
        label = declared or (f"{type_tok}({n})" if n else f"{type_tok} ({note}: {default})" if cap and note
                             else type_tok)
        add(i, name, kind, cap, unit or u, hexed, label, platform)

    for i, line in enumerate(lines):
        if skip[i] or len(line) > 2000:
            continue
        if sql_file:
            line = line.split("--", 1)[0]           # a trailing comment: "id int, -- was public_key varchar(64)"
        if _HINT.search(line):
            for form in _FORMS:
                if ext not in form.exts:
                    continue
                for m in form.rx.finditer(line):
                    if form.platform == "sql" and not sql_file and not (m.group("n") or _DDL_WORDS.search(line)):
                        continue
                    _declare_match(m, form, i, ext, mysql, declare)
            for exts, rx in _DROPS:
                if ext in exts and history:
                    for m in rx.finditer(line):
                        if column_kind(m.group("name"))[0]:
                            add(i, m.group("name"), None)
        if ext == ".py" and history:
            _django_operation(lines, i, declare, add)
        if ext in _ANNOTATED_EXTS:
            _annotated(lines, skip, i, rel, declare)
    return out


def _declare_match(m: "re.Match[str]", form: _Form, i: int, ext: str, mysql: bool,
                   declare: Callable[..., None]) -> None:
    name = _group(m, "cname", "name", "attr")
    if not name:
        return
    n = _group(m, "n", "n2")
    if ext == ".prisma":
        ptype = m.group("ptype")
        tok = m.group("type") or ""
        if tok:
            declare(i, name, tok, n, form.platform, declared=f"@db.{tok}" + (f"({n})" if n else ""))
        elif ptype == "String" and mysql:
            declare(i, name, "varchar", "191", form.platform, declared="String (MySQL default VARCHAR(191))")
        return
    if ext == ".go":
        unit = "bytes" if m.group("gtype") == "[]byte" else "characters"
        tok = m.group("type") or "size"
        declare(i, name, tok, n, form.platform, unit=unit if not m.group("type") else None,
                declared=f"gorm {tok}" + (f"({n})" if n else ""))
        return
    if ext in (".proto", ".options"):
        string = ext == ".proto" and m.group("ptype") == "string"
        size = int(n or 0) - (1 if string and m.group("opt") == "max_size" else 0)   # max_size counts the NUL
        declare(i, name, "string" if string else "bytes", str(size), form.platform,
                declared=f"nanopb {m.group('opt')}:{n}")
        return
    tok = _group(m, "type") or "size"
    declare(i, name, tok, n, form.platform, form.default, form.note)


def _django_operation(lines: Sequence[str], i: int, declare: Callable[..., None], add: Callable[..., None]) -> None:
    """AddField / AlterField (field=... with name= nearby) and RemoveField (a drop) in Django migrations."""
    line = lines[i]
    m = _DJ_FIELD.search(line)
    if m:
        name = _nearby(lines, i, -3, 0)
        if name:
            declare(i, name, m.group("type"), m.group("n"), "django")
    elif _DJ_REMOVE.search(line):
        name = _nearby(lines, i, 0, 3)
        if name and column_kind(name)[0]:
            add(i, name, None)


def _nearby(lines: Sequence[str], i: int, back: int, fwd: int) -> Optional[str]:
    for j in range(max(0, i + back), min(len(lines), i + fwd + 1)):
        m = _DJ_NAME.search(lines[j])
        if m:
            return m.group("name")
    return None


def _annotated(lines: Sequence[str], skip: Sequence[bool], i: int, path: str, declare: Callable[..., None]) -> None:
    """JPA / TypeORM @Column(length=...) and EF Core [MaxLength] / [Column(TypeName=...)] on the field that follows."""
    if skip[i]:
        return
    a = _ANNOTATION.search(lines[i])
    if not a:
        return
    args = a.group("args") or a.group("cargs") or ""
    length = _ANN_LENGTH.search(args)
    n = a.group("n") or (length.group("n") if length else None)
    t = _ANN_TYPE.search(args)
    type_tok = (t.group("type") or t.group("ptype")) if t else None
    n = n or (t.group("n") if t and t.group("n") else None)
    if not n and not (type_tok and type_tok.lower() in _UNBOUNDED):
        return
    named = _ANN_NAME.search(args)
    field: Optional[Tuple[str, str]] = None
    # the field: on the rest of this line, else the first line below that is not another annotation
    below = [lines[j][:_FIELD_SPAN] for j in range(i + 1, min(len(lines), i + 5))]   # a field line is short
    for k, text in enumerate([lines[i][a.end():]] + below):
        s = text.strip()
        if not s or s.startswith(("@", "[")):
            continue
        f = _FIELD.search(text)
        fname = f.group("jname") or f.group("kname") if f else None
        if f and fname and fname not in _NOT_FIELD:
            field = (fname, (f.group("jtype") or f.group("ktype") or "").lower())
            break
        if k:                    # the rest of the annotation line may be just ")]"; a line below that is no field ends it
            break
    if not field and not named:
        return
    name = named.group("name") if named else field[0] if field else ""
    ftype = field[1] if field else ""
    ext = os.path.splitext(path)[1].lower()
    platform = "efcore" if ext == ".cs" else "typeorm" if ext in _JS else "jpa"
    if type_tok:
        declare(i, name, type_tok, n, platform, declared=f"{type_tok}({n})" if n else type_tok)
    else:
        unit = "bytes" if ftype.replace("?", "") in _BYTE_TYPES else "characters"
        declare(i, name, "length", n, platform, unit=unit, declared=f"length {n}")


def _natural(path: str) -> List[Union[str, int]]:
    return [int(p) if k % 2 else p.lower() for k, p in enumerate(re.split(r"(\d+)", path))]


def resolve(decls: Sequence[Declaration]) -> List[Finding]:
    """Findings for the columns that, as the schema stands, cannot hold an ML-DSA-65 key or signature."""
    by_key: Dict[Tuple[bool, str], List[Declaration]] = defaultdict(list)
    for d in decls:
        by_key[(d.in_test, d.key)].append(d)
    out: List[Finding] = []
    for key in sorted(by_key):
        ds = by_key[key]
        current = [d for d in ds if not d.history]
        if current:
            final = [d for d in current if not d.drop]
        else:
            last = max(ds, key=lambda d: (_natural(d.path), d.line))
            final = [] if last.drop else [last]
        ctx = any(d.context for d in ds)
        for d in final:
            if d.kind is None or d.capacity is None or (d.kind == "signature" and not ctx):
                continue
            if d.capacity < need(d.kind, d.unit, d.hexed):
                out.append(_finding(d))
    return out


def _finding(d: Declaration) -> Finding:
    assert d.kind is not None and d.capacity is not None
    what, _, raw87 = NEED[d.kind]
    req = need(d.kind, d.unit, d.hexed)
    enc = "" if d.unit == "bytes" else " in hex" if d.hexed else " in base64"
    evidence = (f"{d.column} {d.declared} holds {d.capacity:,} {d.unit}. {what[0].upper() + what[1:]} needs "
                f"{req:,}{enc} (ML-DSA-87, for CNSA 2.0: {need(d.kind, d.unit, d.hexed, raw87):,})")
    note = (f"This is not cryptography in use. It is a column or field too small for post-quantum {d.kind}s. "
            "Widen it before the post-quantum change that needs it.")
    return make_finding(
        rule_id=STORAGE_RULE, category="code", title=TITLE, algorithm=ALGORITHM, primitive="other",
        function="storage", path=d.path, line=d.line, snippet=d.snippet, evidence=evidence,
        status_override={"status": INFO, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note},
        remediation="pq-storage", confidence="high" if d.kind == "public key" else "medium", language=d.language,
        nsa_action=5, extra={"column": d.column, "holds": d.kind, "declared": d.declared, "capacity": d.capacity,
                             "unit": d.unit, "needs": req, "schema_source": "migration" if d.history else "schema",
                             **({"platform": d.platform} if d.platform else {})})


__all__ = ["Declaration", "declarations", "resolve", "column_kind", "need", "words", "HISTORY", "TITLE", "NEED"]

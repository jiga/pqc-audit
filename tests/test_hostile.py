"""Hostile input: the tool reads untrusted repositories, so nothing in one may inject into a report, crash or hang
the scan, leave the repository, or leak key material. (Material is generated at test time, never committed.)"""
import base64
import csv
import io
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import AS_OF, HAS_OPENSSL, SCRIPTS, TempRepo, cli, openssl
from test_hd_wallet import xkey

from pqcaudit.model import read_json
from pqcaudit.reports import exports, html
from pqcaudit.rules.code_rules import CODE_RULES, EXT_LANGS
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.configs import LINE_RULES, scan_config
from pqcaudit.scanners.deps import MANIFESTS, scan_manifest
from pqcaudit.scanners.material import scan_binary_material, scan_material
from pqcaudit.scanners.sealed import SEALED_HINTS, scan_sealed, scan_sealed_binary
from pqcaudit.infra.probe import HOST_PATTERNS

PQC = os.path.join(SCRIPTS, "pqc.py")
POSIX = sys.platform != "win32"
FORMULA = ("=", "+", "-", "@", "\t", "\r")
RAW_MARKUP = ("<script>PWN", "<img src=x onerror", "<svg onload")
CODE_SPAN = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
UNESCAPED_PIPE = re.compile(r"(?<!\\)\|")


def _write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(content, bytes):
        with open(path, "wb") as fh:
            fh.write(content)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def _outputs(out):
    """{relative path: text} for every report file (PDFs are rendered from the print-mode HTML checked separately)."""
    got = {}
    for dp, _, fns in os.walk(out):
        for fn in fns:
            if not fn.endswith(".pdf"):
                p = os.path.join(dp, fn)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    got[os.path.relpath(p, out)] = fh.read()
    return got


# ----------------------------------------------------------------------------------------- report injection

class ReportInjection(unittest.TestCase):
    """Paths, snippets, component names, owners, notes and narratives come from the repo: every output escapes them."""

    @classmethod
    def setUpClass(cls):
        cls.repo = TempRepo()
        r = cls.repo.path
        md5 = "import hashlib\nh = hashlib.md5(b'x')\n"
        _write(os.path.join(r, "web<img src=x onerror=PWN1>", "app.py"), md5)
        _write(os.path.join(r, "py", "formula.py"), '=HYPERLINK("https://evil.invalid/x","PWN2") + hashlib.md5(b"")\n')
        _write(os.path.join(r, "py", "tick`pipe|name.py"), md5)
        if POSIX:
            _write(os.path.join(r, "py", "nl\n## INJECTED HEADING\n- [x] fake done.py"), md5)
            _write(os.path.join(r, "=cmd|calc!A0.py"), md5)
        _write(os.path.join(r, ".pqc", "context.json"), json.dumps({
            "profile": "nist", "components": [{"name": "</svg><svg onload=PWN3>", "paths": ["py"],
                                               "owner": "@SUM(1+1)*cmd|' /C calc'!A0", "exposure": "internet"}]}))
        rc, out = cli("all", r, "--as-of", AS_OF, "--out", cls.repo.out())
        assert rc == 0, out
        scored = read_json(os.path.join(cls.repo.out(), "scored.json"), {})
        iid = next(i["id"] for i in scored["issues"] if i["component"].startswith("</svg>"))
        for argv in (("--issue", iid, "--step", "check\n## INJECTED STEP\n- [x] fake step <script>PWN4</script>",
                      "--note", "=1+1 <img src=x onerror=PWN5>"),
                     ("--narrative", "executive", "--text", "**Bold** text <script>PWN6</script>"),
                     ("--narrative", "engineering", "--text", "Notes <svg onload=PWN7>")):
            rc, out = cli("annotate", r, "--out", cls.repo.out(), *argv)
            assert rc == 0, out
        rc, out = cli("all", r, "--as-of", AS_OF, "--out", cls.repo.out())
        assert rc == 0, out
        cls.files = _outputs(cls.repo.out())
        cls.scored = read_json(os.path.join(cls.repo.out(), "scored.json"), {})

    @classmethod
    def tearDownClass(cls):
        cls.repo.cleanup()

    def test_html_and_svg_escape_everything(self):
        pages = {k: v for k, v in self.files.items() if k.endswith((".html", ".svg"))}
        plan = read_json(os.path.join(self.repo.out(), "plan.json"), {})
        ch = html.build_charts(self.scored, plan)
        pages["print/executive.html"] = html.render_executive(self.scored, plan, ch, print_mode=True)   # the PDF input
        pages["print/engineering.html"] = html.render_engineering(self.scored, plan, ch, print_mode=True)
        self.assertGreater(len(pages), 4)
        for name, text in pages.items():
            for raw in RAW_MARKUP:
                self.assertNotIn(raw, text, f"{raw!r} unescaped in {name}")
        eng = self.files["engineering.html"]
        for marker in ("onerror=PWN1", "PWN3", "PWN7"):
            self.assertIn(marker, eng, f"{marker} should be present, escaped (else this test proves nothing)")

    def test_markdown_cannot_add_structure_or_markup(self):
        docs = {k: v for k, v in self.files.items() if k.endswith(".md")}
        self.assertEqual(set(docs), {"PQC_REMEDIATION_PLAN.md", "checklist.md", "EXECUTIVE_SUMMARY.md"})
        for name, text in docs.items():
            prose = CODE_SPAN.sub("", text)          # a code span renders its content literally: markup there is inert
            for raw in RAW_MARKUP + ("<img", "<svg"):
                self.assertNotIn(raw, prose, f"{raw!r} raw in {name}")
            table = []
            for line in text.splitlines() + [""]:
                self.assertFalse(line.lstrip().startswith(("## INJECTED", "- [x] fake")), f"injected line in {name}: {line}")
                if line.startswith("|"):
                    table.append(len(UNESCAPED_PIPE.findall(line)))
                elif table:                             # GFM splits cells on every unescaped pipe, code spans included
                    self.assertEqual(len(set(table)), 1, f"a table row in {name} gained or lost cells: {table}")
                    table = []
        self.assertIn("PWN6", docs["EXECUTIVE_SUMMARY.md"])
        self.assertIn("INJECTED STEP", docs["checklist.md"], "the step is kept, as text")

    def test_csv_cells_cannot_be_formulas(self):
        rows = 0
        for name in ("findings.csv", "issues.csv"):
            for row in csv.reader(io.StringIO(self.files[name])):
                rows += 1
                for cell in row:
                    self.assertFalse(cell.startswith(FORMULA), f"formula-like cell in {name}: {cell[:60]!r}")
        self.assertGreater(rows, 20)
        self.assertIn("'=HYPERLINK", self.files["findings.csv"])
        self.assertIn("'@SUM", self.files["issues.csv"])

    def test_machine_outputs_stay_valid(self):
        for name in ("findings.sarif", "cbom.cdx.json", "scored.json", "plan.json", "inventory.json"):
            json.loads(self.files[name])


class CsvNeutralisation(unittest.TestCase):
    def test_cells(self):
        got = exports._cells(["=1+1", "+x", "-y", "@z", "\tt", "\rr", "safe", 3, -1, None, ""])
        self.assertEqual(got, ["'=1+1", "'+x", "'-y", "'@z", "'\tt", "'\rr", "safe", 3, -1, None, ""])


# ----------------------------------------------------------------------------------------- key material

@unittest.skipUnless(HAS_OPENSSL, "openssl not installed")
class NoKeyMaterialInOutputs(unittest.TestCase):
    def test_private_keys_never_reach_a_report(self):
        repo = TempRepo(material=True)          # certs/server.key (RSA) + certificate
        try:
            d = os.path.join(repo.path, "keys")
            os.makedirs(d)
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ec.key", cwd=d)
            leaked = list(repo.secrets)
            with open(os.path.join(d, "ec.key"), encoding="utf-8") as fh:
                ec = fh.read()
            leaked += [ln for ln in ec.splitlines() if ln and not ln.startswith("-----")][:2]
            if shutil.which("ssh-keygen"):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", os.path.join(d, "id")],
                               check=True, capture_output=True, timeout=30)
                with open(os.path.join(d, "id"), encoding="utf-8") as fh:
                    leaked += [ln for ln in fh.read().splitlines() if ln and not ln.startswith("-----")][:2]
            b64 = base64.b64encode(ec.encode()).decode()
            _write(os.path.join(repo.path, "k8s", "tls.yaml"),
                   f"apiVersion: v1\nkind: Secret\ndata:\n  tls.key: {b64}\n")
            leaked.append(b64[60:100])
            jwk_d = secrets.token_urlsafe(32)
            _write(os.path.join(repo.path, "keys", "jwk.json"),
                   json.dumps({"kty": "EC", "crv": "P-256", "x": "f83O", "y": "x_FE", "d": jwk_d}))
            leaked.append(jwk_d)
            # BIP-32 extended keys: in a text file, and on a code line that a code rule quotes as its snippet
            xprv, xpub = xkey("xprv", tag="hostile"), xkey("xpub", tag="hostile")
            _write(os.path.join(repo.path, "wallet", "hd.ts"),
                   'import { HDKey } from "@scure/bip32";\n'
                   f'export const root = HDKey.fromExtendedKey("{xprv}").derive("m/84\'/0\'/0\'");\n')
            _write(os.path.join(repo.path, "wallet", "watch-only.txt"), f"account: {xpub}\n")
            leaked += [xprv[8:], xprv[20:60], xpub[8:], xpub[20:60]]
            rc, out = cli("all", repo.path, "--as-of", AS_OF, "--out", repo.out())
            self.assertEqual(rc, 0, out)
            files = _outputs(repo.out())
            scored = read_json(os.path.join(repo.out(), "scored.json"), {})
            plan = read_json(os.path.join(repo.out(), "plan.json"), {})
            ch = html.build_charts(scored, plan)
            files["print/engineering.html"] = html.render_engineering(scored, plan, ch, print_mode=True)
            files["print/executive.html"] = html.render_executive(scored, plan, ch, print_mode=True)
            self.assertGreaterEqual(len(leaked), 6)
            for name, text in files.items():
                for secret in leaked:
                    self.assertNotIn(secret, text, f"key material in {name}")
            rules = {f["rule_id"] for f in scored["findings"]}
            self.assertIn("KEY-PRIVATE-IN-REPO", rules, "the keys are still reported, by path")
            self.assertLessEqual({"KEY-XPRV-IN-REPO", "KEY-XPUB", "ANY-BIP32-LIB", "ANY-BIP32-PATH"}, rules)
            quoted = [f["snippet"] for f in scored["findings"] if f["rule_id"] == "ANY-BIP32-LIB"]
            self.assertEqual(len(quoted), 1)
            self.assertIn(xprv[:8] + "...", quoted[0], "the line is quoted with the key cut short")
        finally:
            repo.cleanup()


# ----------------------------------------------------------------------------------------- parser fuzzing

class ParserFuzzing(unittest.TestCase):
    """Truncated, bit-flipped and random input: scanners never raise and never hang (seeded, deterministic)."""
    ROUNDS = 250

    @classmethod
    def setUpClass(cls):
        cls.rng = random.Random(20261203)
        cls.seeds = [b"\x30\x82\x01\x0a\x02\x82\x01\x01\x00" + bytes(range(256)),   # RSA-ish SEQUENCE
                     b"\x99\x01\x0d\x04" + bytes(64),                                # OpenPGP public-key packet header
                     b"age-encryption.org/v1\n-> X25519 abc\n--- xyz\n"]
        cls.tmp = tempfile.mkdtemp(prefix="pqc-fuzz-")
        if HAS_OPENSSL:
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "k.pem",
                    "-out", "c.pem", "-days", "2", "-subj", "/CN=fuzz", cwd=cls.tmp)
            openssl("x509", "-in", "c.pem", "-outform", "der", "-out", "c.der", cwd=cls.tmp)
            for name in ("c.der", "k.pem"):
                with open(os.path.join(cls.tmp, name), "rb") as fh:
                    data = fh.read()
                cls.seeds.append(data if name.endswith(".der") else base64.b64decode(b"".join(
                    ln for ln in data.splitlines() if not ln.startswith(b"-----"))))
        if shutil.which("ssh-keygen"):
            key = os.path.join(cls.tmp, "id")
            subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "", "-f", key],
                           check=True, capture_output=True, timeout=30)
            with open(key + ".pub", encoding="utf-8") as fh:
                cls.seeds.append(base64.b64decode(fh.read().split()[1]))
            with open(key, encoding="utf-8") as fh:
                cls.seeds.append(base64.b64decode("".join(ln for ln in fh.read().splitlines() if "-----" not in ln)))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def mutate(self, data):
        b = bytearray(data)
        op = self.rng.randrange(5)
        if op == 0 and b:
            del b[self.rng.randrange(len(b)):]                                    # truncate
        elif op == 1 and b:
            for _ in range(self.rng.randint(1, 8)):
                b[self.rng.randrange(len(b))] ^= 1 << self.rng.randrange(8)      # bit flips
        elif op == 2 and b:
            b[self.rng.randrange(len(b))] = self.rng.choice((0x00, 0x7F, 0x80, 0x84, 0xFF))   # corrupt a length
        elif op == 3:
            pos = self.rng.randrange(len(b) + 1)
            b[pos:pos] = bytes(self.rng.randrange(256) for _ in range(self.rng.randint(1, 16)))
        else:
            b = bytearray(self.rng.randrange(256) for _ in range(self.rng.randint(0, 300)))
        return bytes(b)

    def test_scanners_survive_mutations(self):
        calls = [
            lambda d: scan_binary_material(d, "certs/x.der"),
            lambda d: scan_binary_material(d, "certs/x.crt"),
            lambda d: scan_sealed_binary(d, "secrets/x.gpg"),
            lambda d: scan_sealed_binary(d, "secrets/x.age"),
            lambda d: scan_material("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(d).decode()
                                    + "-----END CERTIFICATE-----\n", "c.pem"),
            lambda d: scan_material("-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(d).decode()
                                    + "-----END PRIVATE KEY-----\n", "k.pem"),
            lambda d: scan_material("-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.encodebytes(d).decode()
                                    + "-----END OPENSSH PRIVATE KEY-----\n", "id"),
            lambda d: scan_material("ssh-ed25519 AAAA" + base64.b64encode(d).decode() + " x\n", "authorized_keys"),
            lambda d: scan_sealed("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.encodebytes(d).decode()
                                  + "-----END PGP PUBLIC KEY BLOCK-----\n", "key.asc"),
        ]
        start, slowest = time.perf_counter(), 0.0
        for _ in range(self.ROUNDS):
            data = self.mutate(self.rng.choice(self.seeds))
            for call in calls:
                t = time.perf_counter()
                try:
                    call(data)
                except Exception as e:  # noqa: BLE001
                    self.fail(f"{type(e).__name__}: {e} on input {data[:48].hex()}...")
                slowest = max(slowest, time.perf_counter() - t)
        self.assertLess(slowest, 0.5, "one parse took too long")
        self.assertLess(time.perf_counter() - start, 20)


# ----------------------------------------------------------------------------------------- ReDoS

ADVERSARIAL_LINES = [" " * 2000, "\t" * 2000, "a" * 2000, '"' + "a" * 1999, "'" + "a" * 1999, "(" * 2000,
                     "a(" * 1000, "a." * 1000, "-" * 2000, "=" * 2000, "a," * 1000, "1" * 2000, "a " * 1000,
                     "A" * 2000, "<" + "a" * 1999, "a:" * 1000, "_" * 2000, "$" * 2000, "a/" * 1000]


class RegexBudget(unittest.TestCase):
    """Super-linear regexes on attacker-shaped input would hang an audit (or a CI gate)."""

    def lines_for(self, pattern):
        words = re.findall(r"[A-Za-z_]{3,}", pattern)[:3] or ["x"]
        out = list(ADVERSARIAL_LINES)
        for w in words:
            out += [(w + " ") * (2000 // (len(w) + 1)), (w + "(") * (2000 // (len(w) + 1)),
                    (w + "=") * (2000 // (len(w) + 1)), w + " " * (2000 - len(w))]
        return out

    def test_every_line_rule(self):
        regexes = []
        for r in CODE_RULES:
            regexes += [("code " + r.id, r.rx)] + [(f"guard {r.id}", g) for g in (r.guard, r.line_guard) if g]
        regexes += [("config " + rid, rx) for rid, _k, rx, _fn, _a in LINE_RULES]
        regexes += [("probe host", rx) for rx in HOST_PATTERNS]
        self.assertGreater(len(regexes), 150)
        for name, rx in regexes:
            for line in self.lines_for(rx.pattern):
                t = time.perf_counter()
                rx.search(line)
                self.assertLess(time.perf_counter() - t, 0.05, f"{name} on {line[:20]!r}...")

    def test_whole_file_entry_points(self):
        n = 20_000
        bodies = {"newlines": "\n" * n, "spaces": " " * n, "tabs": "\t" * n, "space-nl": " \n" * (n // 2),
                  "dq-word": '"' + "a" * n, "sq-word": "'" + "a" * n, "digits": "1" * n,
                  "indent": "    x\n" * (n // 6), "dash-space": "- " * (n // 2), "yaml-list": "ecdh_curves:\n" + " - a\n" * (n // 5),
                  "begin": "-----BEGIN CERTIFICATE-----\n" + " " * n, "begins": "-----BEGIN CERTIFICATE-----\nMIIB\n" * (n // 33),
                  "pk-bodies": "f() {\nmbedtls_pk_sign(k);\n}\n" * (n // 28), "open-bodies": ") {\nmbedtls_pk_verify(k);\n" * (n // 25)}
        prefix = ("ssl_protocols TLSv1.2;\nSSLProtocol all\nKexAlgorithms x\napiVersion: v1\nType: AWS::S3::Bucket\n"
                  "-----BEGIN PUBLIC KEY-----\nssh-rsa AAAA\n\"kty\": \"RSA\"\ntls.crt: x\n" + " ".join(SEALED_HINTS) + "\n"
                  "from Crypto.PublicKey import RSA\n#include <openssl/evp.h>\n")
        langs = {tuple(v): k for k, v in EXT_LANGS.items()}
        entries = [(f"code{ext}", lambda t, e=ext, lg=lg: scan_code(t, f"src/x{e}", list(lg))) for lg, ext in langs.items()]
        entries += [(f"manifest {n_}", lambda t, k=k, n_=n_: scan_manifest(k, t, n_)) for n_, k in MANIFESTS.items()]
        entries += [("manifest docker", lambda t: scan_manifest("docker", t, "Dockerfile"))]
        entries += [(f"config {c}", lambda t, c=c: scan_config(t, f"deploy/{c}"))
                    for c in ("nginx.conf", "sshd_config", "main.tf", "k8s.yaml", "swanctl.conf", "openssl.cnf",
                              "haproxy.cfg", "java.security", "server.xml", "envoy.yaml")]
        entries += [("material", lambda t: scan_material(t, "k.pem")), ("sealed", lambda t: scan_sealed(t, "s.yaml")),
                    ("probe hosts", lambda t: [list(rx.finditer(t)) for rx in HOST_PATTERNS])]
        slow = []
        for name, fn in entries:
            for bname, body in bodies.items():
                for text in (body, prefix + body):
                    t = time.perf_counter()
                    try:
                        fn(text)
                    except Exception as e:  # noqa: BLE001
                        self.fail(f"{name} raised {type(e).__name__} on {bname}: {e}")
                    if time.perf_counter() - t > 0.25:
                        slow.append(f"{name} on {bname} ({len(text)} chars): {time.perf_counter() - t:.2f}s")
        self.assertEqual(slow, [], "super-linear on adversarial input")


# ----------------------------------------------------------------------------------------- walker and files

@unittest.skipUnless(POSIX, "symlinks, FIFOs and permissions")
class HostileFilesystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-fs-")
        self.repo = os.path.join(self.tmp, "repo")
        outside = os.path.join(self.tmp, "outside")
        _write(os.path.join(outside, "secret_svc.py"), "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                                       "rsa.generate_private_key(65537, 2048)  # OUTSIDE-MARKER\n")
        _write(os.path.join(self.repo, "src", "ok.py"), "import hashlib\nhashlib.md5(b'')\n")
        os.symlink(os.path.join(outside, "secret_svc.py"), os.path.join(self.repo, "src", "linked.py"))
        os.symlink(outside, os.path.join(self.repo, "linked_dir"))
        os.symlink(self.repo, os.path.join(self.repo, "src", "loop"))
        os.symlink("/dev/zero", os.path.join(self.repo, "zero.yaml"))
        os.mkfifo(os.path.join(self.repo, "pipe.py"))
        os.mkfifo(os.path.join(self.repo, "deploy.yaml"))
        _write(os.path.join(self.repo, "legacy", "latin1.py"),
               "# caf\xe9\nimport hashlib\nhashlib.md5(b'')\n".encode("latin-1"))
        _write(os.path.join(self.repo, "blob.py"), b"\x00\x01hashlib.md5(b'')\x00")
        _write(os.path.join(self.repo, "big", "huge.py"), "import hashlib\nhashlib.md5(b'')\n" + "#" * 40_000 + "\n")
        self.locked = os.path.join(self.repo, "locked", "secret.py")
        _write(self.locked, "import hashlib\nhashlib.md5(b'')\n")
        os.chmod(self.locked, 0)

    def tearDown(self):
        os.chmod(self.locked, 0o600)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_pqc(self, *argv):
        # a subprocess with a timeout: a FIFO or device read would otherwise hang the test forever
        return subprocess.run([sys.executable, PQC, *argv], capture_output=True, text=True, timeout=120)

    def test_scan_stays_inside_and_never_blocks(self):
        r = self.run_pqc("scan", self.repo, "--max-file-mb", "0.02", "--out", os.path.join(self.tmp, "out"))
        self.assertEqual(r.returncode, 0, r.stderr)
        inv = read_json(os.path.join(self.tmp, "out", "inventory.json"), {})
        paths = {f["path"] for f in inv["findings"]}
        self.assertIn("src/ok.py", paths)
        self.assertIn("legacy/latin1.py", paths, "non-UTF-8 text is still scanned")
        for p in paths:
            self.assertFalse(p.startswith(("/", "..")) or "/../" in p, p)
            self.assertFalse(p.startswith(("linked_dir/", "src/loop/")), f"followed a symlink: {p}")
        self.assertNotIn("src/linked.py", paths, "a symlinked file may point outside the repository")
        self.assertNotIn("OUTSIDE-MARKER", json.dumps(inv))
        for skipped in ("pipe.py", "deploy.yaml", "zero.yaml", "blob.py", "big/huge.py"):
            self.assertNotIn(skipped, paths)
        if os.geteuid() != 0:
            self.assertNotIn("locked/secret.py", paths, "an unreadable file is skipped, not fatal")
        self.assertEqual(inv["errors"], [])

    def test_init_context_walk_is_just_as_safe(self):
        r = self.run_pqc("init-context", self.repo, "--out", os.path.join(self.tmp, "out"))
        self.assertEqual(r.returncode, 0, r.stderr)


class MalformedManifests(unittest.TestCase):
    def test_wrong_json_shapes_and_values(self):
        cases = [("package.json", "[]"), ("package.json", '{"engines": {"node": 18}}'),
                 ("package.json", '{"engines": []}'), ("package.json", '{"dependencies": ["jose"]}'),
                 ("package-lock.json", '{"packages": [1, 2]}'), ("composer.json", "[1]"),
                 ("composer.json", '{"require": "x"}'), (".nvmrc", "v"), (".nvmrc", "v" + "9" * 50_000),
                 (".java-version", "\n\n"), ("global.json", '{"sdk": {"version": "x"}}'), ("go.mod", "go \n"),
                 ("Cargo.toml", "[dependencies]\n= \"1\"\n"), ("pom.xml", "<dependency><groupId></dependency>")]
        for name, text in cases:
            kind = MANIFESTS[name]
            self.assertIsInstance(scan_manifest(kind, text, name), list, f"{name}: {text[:30]}")
        self.assertEqual(scan_manifest("npm", '{"engines": {"node": 18}}', "package.json")[0].extra["version"], "18")

    def test_one_bad_file_does_not_abort_the_scan(self):
        repo = TempRepo()
        try:
            with mock.patch("pqcaudit.scanners.scan_config", side_effect=RuntimeError("boom")):
                inv = scan_repo(repo.path)
            self.assertTrue(inv["errors"])
            self.assertEqual(inv["stats"]["scan_errors"], len(inv["errors"]))
            self.assertIn("RuntimeError: boom", inv["errors"][0]["error"])
            self.assertTrue(any(f["path"] == "py/crypto_util.py" for f in inv["findings"]), "other files still scanned")
            self.assertEqual(scan_repo(repo.path)["errors"], [], "the fixture itself scans cleanly")
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()

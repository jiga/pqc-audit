"""HTML -> PDF: engine selection, stale output, the Chrome sandbox and report wiring (stub browsers, no Chrome needed)."""
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from helpers import AS_OF, TempRepo, cli

from pqcaudit.reports import pdf

STUB = r"""#!/bin/sh
echo "$@" >> "$PQC_STUB_LOG"
out=""
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
case "$PQC_STUB_MODE" in
  ok) printf '%2048s' '' > "$out"; exit 0;;
  fail) echo "renderer crashed" >&2; exit 1;;
  sandbox) case " $* " in *" --no-sandbox "*) printf '%2048s' '' > "$out"; exit 0;;
           *) echo "No usable sandbox!" >&2; exit 1;; esac;;
esac
"""
AS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@unittest.skipIf(sys.platform == "win32", "POSIX shell stub")
class PdfEngines(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-pdf-test-")
        self.stub = os.path.join(self.tmp, "fake-chrome")
        with open(self.stub, "w", encoding="utf-8") as fh:
            fh.write(STUB)
        os.chmod(self.stub, os.stat(self.stub).st_mode | stat.S_IXUSR)
        self.log = os.path.join(self.tmp, "calls.log")
        self.html = os.path.join(self.tmp, "r.html")
        with open(self.html, "w", encoding="utf-8") as fh:
            fh.write("<html><body>report</body></html>")
        self.out = os.path.join(self.tmp, "r.pdf")
        # only the stub browser: no system Chrome, WeasyPrint or wkhtmltopdf may answer instead
        self.patches = [mock.patch.dict(os.environ, {"PQC_CHROME": self.stub, "PQC_STUB_LOG": self.log}),
                        mock.patch.object(pdf.shutil, "which", return_value=None),
                        mock.patch.dict(sys.modules, {"weasyprint": None})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def calls(self):
        with open(self.log, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_browser_success(self):
        os.environ["PQC_STUB_MODE"] = "ok"
        self.assertEqual(pdf.html_to_pdf(self.html, self.out), (True, "fake-chrome"))
        call = self.calls()[0]
        self.assertIn("--headless=new", call)
        self.assertIn("file://", call)
        self.assertEqual("--no-sandbox" in call, AS_ROOT, "the sandbox stays on unless running as root")

    def test_stale_pdf_is_not_reported_as_new(self):
        os.environ["PQC_STUB_MODE"] = "fail"
        with open(self.out, "wb") as fh:
            fh.write(b"%PDF-old" + b" " * 5000)
        ok, info = pdf.html_to_pdf(self.html, self.out)
        self.assertFalse(ok)
        self.assertIn("renderer crashed", info)
        self.assertFalse(os.path.exists(self.out), "the previous run's PDF is removed, not passed off as new")
        self.assertEqual(len(self.calls()), 1, "no sandbox retry for an unrelated failure")

    @unittest.skipIf(AS_ROOT, "as root the first attempt already has --no-sandbox")
    def test_sandbox_failure_falls_back(self):
        os.environ["PQC_STUB_MODE"] = "sandbox"
        self.assertEqual(pdf.html_to_pdf(self.html, self.out), (True, "fake-chrome"))
        calls = self.calls()
        self.assertEqual(["--no-sandbox" in c for c in calls], [False, True])

    def test_fallback_engines(self):
        """No browser: the weasyprint CLI, the weasyprint package, then wkhtmltopdf (without local file access)."""
        writer = os.path.join(self.tmp, "writer")
        with open(writer, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\necho "$@" >> "$PQC_STUB_LOG"\nfor a in "$@"; do out="$a"; done\n'
                     "printf '%2048s' '' > \"$out\"\n")
        os.chmod(writer, 0o755)

        class FakeWeasy:  # the python package's API: HTML(filename=...).write_pdf(path)
            def __init__(self, filename):
                self.filename = filename

            def write_pdf(self, path):
                with open(path, "wb") as out:
                    out.write(b" " * 2048)

        no_browser = [mock.patch.dict(os.environ, {"PQC_CHROME": ""}), mock.patch.object(pdf, "BROWSER_PATHS", [])]
        for p in no_browser:
            p.start()
        try:
            for engine in ("weasyprint", "wkhtmltopdf"):
                with mock.patch.object(pdf.shutil, "which", side_effect=lambda n, e=engine: writer if n == e else None):
                    self.assertEqual(pdf.html_to_pdf(self.html, self.out), (True, engine))
            self.assertNotIn("--enable-local-file-access", " ".join(self.calls()))
            with mock.patch.dict(sys.modules, {"weasyprint": mock.Mock(HTML=FakeWeasy)}):
                self.assertEqual(pdf.html_to_pdf(self.html, self.out), (True, "weasyprint (python)"))
        finally:
            for p in reversed(no_browser):
                p.stop()

    def test_every_engine_failing_is_reported(self):
        """Each engine that was tried and failed is named in the error, so the user knows what to fix."""
        failer = os.path.join(self.tmp, "failer")
        with open(failer, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\necho "engine broke" >&2\nexit 3\n')
        os.chmod(failer, 0o755)

        class EmptyWeasy:  # writes nothing
            def __init__(self, filename):
                pass

            def write_pdf(self, path):
                pass

        class BrokenWeasy(EmptyWeasy):
            def write_pdf(self, path):
                raise RuntimeError("cairo missing")

        os.environ["PQC_STUB_MODE"] = "fail"
        which = mock.patch.object(pdf.shutil, "which", side_effect=lambda n: failer if n in ("weasyprint", "wkhtmltopdf") else None)
        for fake, expected in ((EmptyWeasy, "weasyprint (python): no output"), (BrokenWeasy, "weasyprint (python): cairo missing")):
            with which, mock.patch.dict(sys.modules, {"weasyprint": mock.Mock(HTML=fake)}):
                ok, info = pdf.html_to_pdf(self.html, self.out)
            self.assertFalse(ok)
            for part in ("fake-chrome: exit 1 renderer crashed", "weasyprint: engine broke", expected,
                         "wkhtmltopdf: exit 3 engine broke"):
                self.assertIn(part, info)

    def test_hung_or_missing_engine_never_raises(self):
        with mock.patch.object(pdf.subprocess, "run", side_effect=pdf.subprocess.TimeoutExpired("x", 5)):
            self.assertEqual(pdf._run(["x"], 5), (-1, "timed out after 5s"))
        self.assertEqual(pdf._run([os.path.join(self.tmp, "no-such-engine")], 5)[0], -1)

    def test_browser_discovery(self):
        with mock.patch.dict(os.environ, {"PQC_CHROME": ""}):
            with mock.patch.object(pdf.shutil, "which", side_effect=lambda n: "/bin/" + n if n == "chromium" else None):
                self.assertEqual(pdf.find_browser(), "/bin/chromium")
            with mock.patch.object(pdf, "BROWSER_PATHS", ["/no/such/browser", self.stub]):
                self.assertEqual(pdf.find_browser(), self.stub)

    def test_no_engine(self):
        with mock.patch.dict(os.environ, {"PQC_CHROME": ""}), mock.patch.object(pdf, "BROWSER_PATHS", []):
            ok, info = pdf.html_to_pdf(self.html, self.out)
        self.assertFalse(ok)
        self.assertIn("no PDF engine found", info)

    def test_reports_wire_pdfs_and_notes(self):
        repo = TempRepo()
        try:
            os.environ["PQC_STUB_MODE"] = "ok"
            rc, out = cli("all", repo.path, "--as-of", AS_OF, "--out", repo.out(), "--pdf")
            self.assertEqual(rc, 0, out)
            self.assertTrue(os.path.exists(os.path.join(repo.out(), "executive.pdf")))
            self.assertTrue(os.path.exists(os.path.join(repo.out(), "engineering.pdf")))
            self.assertFalse(os.path.exists(os.path.join(repo.out(), ".print")), "print-mode HTML is cleaned up")
            os.environ["PQC_STUB_MODE"] = "fail"
            rc, out = cli("report", repo.path, "--out", repo.out(), "--pdf")
            self.assertEqual(rc, 0, out)
            self.assertIn("executive.pdf not generated", out)
            self.assertFalse(os.path.exists(os.path.join(repo.out(), "executive.pdf")))
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()

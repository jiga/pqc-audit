"""HTML -> PDF using whatever is installed: Chrome/Chromium/Edge headless, then WeasyPrint, then wkhtmltopdf."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

BROWSER_NAMES = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge",
                 "microsoft-edge", "brave-browser"]
BROWSER_PATHS = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def find_browser() -> Optional[str]:
    env = os.environ.get("PQC_CHROME")
    if env and os.path.exists(env):
        return env
    for n in BROWSER_NAMES:
        p = shutil.which(n)
        if p:
            return p
    for p in BROWSER_PATHS:
        if os.path.exists(p):
            return p
    return None


def _clear(pdf_path: str) -> None:
    """Remove a PDF left by an earlier run, so success is judged on this run's output only."""
    try:
        os.remove(pdf_path)
    except FileNotFoundError:
        pass


def _written(pdf_path: str) -> bool:
    return os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 1000


def _run(argv: List[str], timeout: int) -> Tuple[int, str]:
    """(exit code, stderr); never raises for a missing, failing or hung engine."""
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, f"timed out after {timeout}s"
    except OSError as e:
        return -1, str(e)


def _browser_pdf(browser: str, html_path: str, pdf_path: str, timeout: int) -> Tuple[bool, str]:
    # Chrome's sandbox stays on: it is only dropped as root (containers), where Chrome refuses to start with it,
    # or when the sandbox itself cannot start (some AppArmor / user-namespace setups). The page is our own
    # self-contained report (escaped content, no external resources).
    as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    attempts = [["--no-sandbox"]] if as_root else [[], ["--no-sandbox"]]
    code, err = -1, ""
    for extra in attempts:
        _clear(pdf_path)
        with tempfile.TemporaryDirectory(prefix="pqc-pdf-") as prof:
            cmd = [browser, "--headless=new", "--disable-gpu", *extra, "--hide-scrollbars",
                   "--no-pdf-header-footer", "--print-to-pdf-no-header", f"--user-data-dir={prof}",
                   "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                   f"--print-to-pdf={pdf_path}", Path(html_path).as_uri()]
            code, err = _run(cmd, timeout)
        if _written(pdf_path):
            return True, os.path.basename(browser)
        if "sandbox" not in err.lower():
            break
    return False, f"{os.path.basename(browser)}: exit {code} {err[:200]}"


def html_to_pdf(html_path: str, pdf_path: str, timeout: int = 120) -> Tuple[bool, str]:
    """Returns (ok, engine-or-error). A PDF already at `pdf_path` is replaced, never reported as new."""
    html_path = os.path.abspath(html_path)
    pdf_path = os.path.abspath(pdf_path)
    errors: List[str] = []
    browser = find_browser()
    if browser:
        ok, info = _browser_pdf(browser, html_path, pdf_path, timeout)
        if ok:
            return True, info
        errors.append(info)
    weasy = shutil.which("weasyprint")
    if weasy:
        _clear(pdf_path)
        code, err = _run([weasy, html_path, pdf_path], timeout)
        if code == 0 and _written(pdf_path):
            return True, "weasyprint"
        errors.append("weasyprint: " + err[:200])
    try:  # python weasyprint package
        import weasyprint  # type: ignore
        _clear(pdf_path)
        weasyprint.HTML(filename=html_path).write_pdf(pdf_path)
        if _written(pdf_path):
            return True, "weasyprint (python)"
        errors.append("weasyprint (python): no output")
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        errors.append(f"weasyprint (python): {e}")
    wkhtml = shutil.which("wkhtmltopdf")
    if wkhtml:
        # no --enable-local-file-access: the report is self-contained and needs no file:// resources
        _clear(pdf_path)
        code, err = _run([wkhtml, "-q", html_path, pdf_path], timeout)
        if _written(pdf_path):
            return True, "wkhtmltopdf"
        errors.append(f"wkhtmltopdf: exit {code} {err[:200]}")
    if not errors:
        errors.append("no PDF engine found (install Chrome/Chromium/Edge, WeasyPrint or wkhtmltopdf, "
                      "or open the HTML and print to PDF; set PQC_CHROME to a browser binary)")
    return False, "; ".join(errors)


if __name__ == "__main__":
    converted, detail = html_to_pdf(sys.argv[1], sys.argv[2])
    print(("ok: " if converted else "failed: ") + detail)
    sys.exit(0 if converted else 1)

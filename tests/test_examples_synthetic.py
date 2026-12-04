"""The fictional cloud examples (examples/acme-*): their inputs hold only reserved, made-up identifiers, they say they
are fictional, and replaying their inputs rebuilds the committed reports exactly."""
from __future__ import annotations

import base64
import binascii
import importlib.util
import ipaddress
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator, List

from helpers import ROOT

NAMES = ("acme-payments", "acme-health", "acme-logistics")
EXAMPLES = Path(ROOT) / "examples"
BUILD = EXAMPLES / "synthetic" / "build.py"

# RFC 5737 documentation ranges for public addresses, RFC 1918 for internal ones
NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                          "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
# reserved example domains, plus API-group and asset-type names that look like hostnames but name no host
NAME_SUFFIXES = ("example.com", "example.net", "example.org", "kubernetes.io", "k8s.io", "cert-manager.io",
                 "cloudkms.googleapis.com")
HOST = re.compile(r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
                  r"(?:com|net|org|io|gov|mil|edu|dev|app|cloud|ai|us|uk)(?![\w-])", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
UUID = re.compile(r"\b[0-9a-f]{8}-([0-9a-f]{4})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
AWS_ACCOUNT = re.compile(r"(?:arn:aws:[\w-]*:[\w-]*:|\"Account\": \"|\baws:)(\d{12})\b")
GCP_PROJECT = re.compile(r"\bprojects/([a-z][a-z0-9-]{4,28}[a-z0-9])\b")
PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
B64 = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def _der_strings(der: bytes) -> Iterator[str]:
    """The readable runs in a DER certificate: subject, issuer and SAN names."""
    for run in re.findall(rb"[ -~]{4,}", der):
        yield run.decode("ascii")


def _hidden(s: str) -> Iterator[str]:
    """Text inside certificates and base64 blobs: PEM bodies, Kubernetes secret data, Key Vault DER."""
    for m in PEM.finditer(s):
        yield from _der_strings(base64.b64decode("".join(m.group(1).replace("\\n", "").split())))
    for m in B64.finditer(s):
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if b"-----BEGIN" in raw:
            text = raw.decode("ascii", "replace")
            yield text
            yield from _hidden(text)
        elif raw[:1] == b"\x30":
            yield from _der_strings(raw)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
        yield from _hidden(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def problems(s: str) -> List[str]:
    out = []
    for h in HOST.findall(s):
        h = h.lower()
        if not any(h == x or h.endswith("." + x) for x in NAME_SUFFIXES):
            out.append(f"host {h}")
    for ip in IPV4.findall(s):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not any(addr in n for n in NETS):
            out.append(f"address {ip}")
    out += [f"UUID {m.group(0)}" for m in UUID.finditer(s) if m.group(1) != "0000"]
    out += [f"AWS account {a}" for a in AWS_ACCOUNT.findall(s) if a != "111122223333"]
    out += [f"GCP project {p}" for p in GCP_PROJECT.findall(s) if "example" not in p]
    return out


def _input_files(name: str) -> List[Path]:
    return [EXAMPLES / name / "README.md"] + sorted(p for p in (EXAMPLES / name / "inputs").rglob("*") if p.is_file())


class FakeDataOnly(unittest.TestCase):
    def test_the_guard_catches_real_looking_values(self):
        for s in ("api.realbank.com", "8.8.8.8", "arn:aws:iam::123456789012:role/x",
                  "3f2a9c1e-7b4d-4e2a-9f1c-2b3c4d5e6f70", "projects/prod-billing-7731"):
            with self.subTest(s):
                self.assertTrue(problems(s))
        self.assertEqual(problems("checkout.payments.example.com 192.0.2.10 nginx.ingress.kubernetes.io "
                                  "cloudkms.googleapis.com/CryptoKey arn:aws:kms:us-east-1:111122223333:key/x"), [])

    def test_inputs_use_only_reserved_or_placeholder_identifiers(self):
        for name in NAMES:
            for path in _input_files(name):
                text = path.read_text(encoding="utf-8")
                strings = _strings(json.loads(text)) if path.suffix == ".json" else iter([text])
                found = sorted({p for s in strings for p in problems(s)})
                with self.subTest(str(path.relative_to(EXAMPLES))):
                    self.assertEqual(found, [])

    def test_the_hidden_certificate_names_were_checked(self):
        # the probe replay's certificates carry the endpoint names: prove the scan reaches inside them
        replay = (EXAMPLES / "acme-payments" / "inputs" / "replay" / "probe.json").read_text(encoding="utf-8")
        inside = " ".join(s for s in _strings(json.loads(replay)) if "BEGIN" not in s)
        self.assertIn("Example Public RSA CA 2", inside)
        azure = (EXAMPLES / "acme-logistics" / "inputs" / "replay" / "azure.json").read_text(encoding="utf-8")
        self.assertIn("edi.logistics.example.net", " ".join(_strings(json.loads(azure))))

    def test_no_private_key_anywhere(self):
        for name in NAMES:
            for path in sorted(p for p in (EXAMPLES / name).rglob("*") if p.is_file()):
                with self.subTest(str(path.relative_to(EXAMPLES))):
                    self.assertNotIn(b"PRIVATE KEY", path.read_bytes())

    def test_every_example_says_it_is_fictional(self):
        for name in NAMES:
            with self.subTest(name):
                readme = (EXAMPLES / name / "README.md").read_text(encoding="utf-8")
                self.assertIn("does not exist", readme)
                self.assertIn("not affiliated", readme)
                ctx = json.loads((EXAMPLES / name / "inputs" / "context.json").read_text(encoding="utf-8"))
                self.assertIn("(fictional example)", ctx["organization"]["name"])
                ann = json.loads((EXAMPLES / name / "inputs" / "annotations.json").read_text(encoding="utf-8"))
                for part in ("executive", "engineering"):
                    self.assertTrue(ann["narrative"][part].startswith("**Fictional example.**"), part)
                for report in ("executive.html", "engineering.html"):
                    self.assertIn("Fictional example.", (EXAMPLES / name / report).read_text(encoding="utf-8"))


class ReplayRebuildsReports(unittest.TestCase):
    """build.py runs the documented infra / probe / all commands on the committed inputs; every report they write
    must match the committed one byte for byte (PDFs aside: they come from the same HTML)."""

    def test_each_example(self):
        spec = importlib.util.spec_from_file_location("synthetic_build", BUILD)
        assert spec is not None and spec.loader is not None
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        for name in NAMES:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / name
                build.render(name, dest, pdf=False)
                fresh = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
                committed = sorted(str(p.relative_to(EXAMPLES / name)) for p in (EXAMPLES / name).rglob("*")
                                   if p.is_file() and p.suffix != ".pdf" and p.name != "README.md"
                                   and "inputs" not in p.relative_to(EXAMPLES / name).parts)
                self.assertEqual(fresh, committed)
                for rel in fresh:
                    self.assertEqual((dest / rel).read_bytes(), (EXAMPLES / name / rel).read_bytes(),
                                     f"{name}/{rel} differs from a fresh replay: run examples/synthetic/build.py")


if __name__ == "__main__":
    unittest.main()

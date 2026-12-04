"""Docs are a contract: the shipped references, manifests and license must match the engine."""
import json
import os
import re
import struct
import unittest

from helpers import ROOT, must

from pqcaudit import playbooks

SKILL = os.path.join(ROOT, "skills", "pqc-audit")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class Docs(unittest.TestCase):
    def test_playbook_reference_is_generated_from_the_engine(self):
        self.assertEqual(read("skills", "pqc-audit", "references", "remediation-playbooks.md").rstrip("\n"),
                         playbooks.to_markdown().rstrip("\n"),
                         "regenerate: pqc.py playbooks --md > skills/pqc-audit/references/remediation-playbooks.md")

    def test_skill_frontmatter_and_size(self):
        text = read("skills", "pqc-audit", "SKILL.md")
        fm = text.split("---")[1]
        self.assertRegex(fm, r"(?m)^name: pqc-audit$")
        desc = must(re.search(r"(?m)^description: (.+)$", fm)).group(1)
        self.assertLessEqual(len(desc), 1024)
        self.assertLess(text.count("\n"), 500)
        n = len(re.findall(r"(?m)^## `", read("skills", "pqc-audit", "references", "remediation-playbooks.md")))
        self.assertIn(f"all {n} remediation types", text)

    def test_skill_section_pointers_resolve(self):
        text = read("skills", "pqc-audit", "SKILL.md")
        heads = set(re.findall(r"(?m)^## (\d+)\. ", read("skills", "pqc-audit", "references", "nsa-cnsa2-baseline.md")))
        pointers = re.findall(r"`references/nsa-cnsa2-baseline\.md` sections? (\d+)(?: (?:to|and) (\d+))?", text)
        self.assertTrue(pointers)
        for lo, hi in pointers:
            for n in range(int(lo), int(hi or lo) + 1):
                self.assertIn(str(n), heads, f"SKILL.md points at baseline section {n}, which has no heading")

    def test_documented_floors_match_the_engine(self):
        risk = read("skills", "pqc-audit", "references", "risk-model.md")
        for needle in ("at least **82** (P0)", "at least **60** (P1)", "at least **40** (P2)", "RSA CA key under 3072"):
            self.assertIn(needle, risk)


PLUGIN_MANIFESTS = (".claude-plugin/plugin.json", ".cursor-plugin/plugin.json")   # plus the root plugin.json
MARKETPLACES = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json", ".cursor-plugin/marketplace.json")


def _shipped_text_files():
    """Every file an agent or reader follows paths from: skill, references, commands, integrations, manifests."""
    out = ["README.md", "AGENTS.md", "install.sh", "plugin.json", "package.json", *PLUGIN_MANIFESTS,
           *MARKETPLACES, "skills/pqc-audit/SKILL.md"]
    for top in ("skills/pqc-audit/references", "commands", "integrations", "examples"):
        for dp, _dirs, fns in os.walk(os.path.join(ROOT, top)):
            out += [os.path.relpath(os.path.join(dp, fn), ROOT) for fn in fns
                    if fn.endswith((".md", ".toml", ".json")) and "/inputs/" not in dp + "/" and not fn.endswith(
                        (".cdx.json", ".sarif")) and fn not in ("scored.json", "plan.json", "inventory.json")]
    return sorted(set(out))


class Paths(unittest.TestCase):
    """A renamed file must not leave a dangling path in the instructions an agent follows."""
    PATH = re.compile(r"(?<![\w/.$-])((?:skills|references|scripts|commands|integrations|examples|tests)/[\w./-]*[\w/])")
    LINK = re.compile(r"\]\(([^)\s#]+)(?:#[^)]*)?\)")

    def resolves(self, rel_file, target):
        target = target.rstrip("/")
        bases = (ROOT, SKILL, os.path.dirname(os.path.join(ROOT, rel_file)))
        return any(os.path.exists(os.path.join(b, target)) for b in bases)

    def test_referenced_paths_exist(self):
        checked, missing = 0, []
        for rel in _shipped_text_files():
            text = read(rel)
            targets = [m for m in self.PATH.findall(text) if not m.endswith(".")]
            targets += [m for m in self.LINK.findall(text) if not re.match(r"^[a-z][a-z0-9+.-]*:", m)]
            for t in targets:
                checked += 1
                if not self.resolves(rel, t):
                    missing.append(f"{rel}: {t}")
        self.assertGreater(checked, 50)
        self.assertEqual(missing, [])

    def test_one_version_everywhere(self):
        from pqcaudit.model import TOOL_VERSION
        found = {m: json.loads(read(m))["version"] for m in ("plugin.json", *PLUGIN_MANIFESTS, "package.json")}
        found["SKILL.md"] = must(re.search(r'(?m)^  version: "([^"]+)"', read("skills", "pqc-audit", "SKILL.md"))).group(1)
        self.assertEqual(set(found.values()), {TOOL_VERSION}, found)

class InstallDocs(unittest.TestCase):
    """An agent given only the repo URL installs from the README (or AGENTS.md): what they show must work."""
    RECIPE = re.compile(r'(?m)^\s*(tmp="\$\(mktemp -d\)".*)$')

    def install_section(self):
        readme = read("README.md")
        return readme[readme.index("## Install\n"):readme.index("\n## ", readme.index("## Install\n") + 1)]

    def test_every_installer_agent_is_in_the_readme_table(self):
        known = must(re.search(r'(?m)^KNOWN="([^"]+)"', read("install.sh"))).group(1).split()
        table = self.install_section()
        for agent in known + ["auto"]:
            self.assertIn(f"| `{agent}` |", table, agent)

    def test_documented_flags_exist(self):
        sh = read("install.sh")
        parser = sh[sh.index("while [ $# -gt 0 ]"):sh.index("done", sh.index("while [ $# -gt 0 ]"))]
        accepted = set(re.findall(r"(--[a-z][a-z-]*)(?=[|)])", parser))
        agents_install = read("AGENTS.md").split("## Working on this repo")[0]
        shown = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", self.install_section() + agents_install))
        self.assertIn("--copy", shown)
        # --depth belongs to git clone, --trust to `grok plugin install`
        self.assertEqual(shown - accepted - {"--depth", "--trust"}, set())

    def test_one_install_recipe_and_it_copies(self):
        recipes = {f: must(self.RECIPE.search(read(f))).group(1).strip() for f in ("README.md", "AGENTS.md")}
        self.assertEqual(len(set(recipes.values())), 1, recipes)
        self.assertIn("--copy", recipes["README.md"])                    # links into a deleted temp clone dangle
        # contributor context lives in .claude/: a CLAUDE.md at the plugin root fails `claude plugin validate --strict`
        # (it is not loaded for plugin users), and @-imports resolve relative to the importing file
        self.assertEqual(read(".claude", "CLAUDE.md").strip(), "@../AGENTS.md")
        self.assertFalse(os.path.exists(os.path.join(ROOT, "CLAUDE.md")))

    def test_doctor_is_how_an_install_is_verified(self):
        self.assertIn("PQC doctor", read("skills", "pqc-audit", "SKILL.md"))
        self.assertIn("pqc.py doctor", self.install_section())
        self.assertIn("doctor", read("AGENTS.md"))
        self.assertIn("pqc.py\\\" doctor", read("install.sh"))


class PluginRoutes(unittest.TestCase):
    """Each agent's marketplace lists this repo as the pqc-audit plugin, and the root holds the manifest it reads:
    Claude Code (and the Grok Build terminal) .claude-plugin/, Codex .agents/plugins/ + plugin.json, Grok Build
    desktop .cursor-plugin/."""
    ROUTES = {".claude-plugin/marketplace.json": ".claude-plugin/plugin.json",
              ".agents/plugins/marketplace.json": "plugin.json",
              ".cursor-plugin/marketplace.json": ".cursor-plugin/plugin.json"}
    KEBAB = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

    def test_every_marketplace_points_at_this_repo(self):
        self.assertEqual(set(self.ROUTES), set(MARKETPLACES))
        for market, manifest in self.ROUTES.items():
            with self.subTest(market):
                m = json.loads(read(market))
                self.assertEqual(m["name"], "pqc-audit-marketplace")
                (entry,) = m["plugins"]
                self.assertEqual(entry["name"], "pqc-audit")
                src = entry["source"]
                path = src["path"] if isinstance(src, dict) else src
                if isinstance(src, dict):
                    self.assertEqual(src["source"], "local")
                self.assertEqual(os.path.normpath(os.path.join(ROOT, path)), os.path.normpath(ROOT))
                self.assertEqual(json.loads(read(manifest))["name"], "pqc-audit")

    def test_codex_entry_has_a_valid_policy(self):
        (entry,) = json.loads(read(".agents/plugins/marketplace.json"))["plugins"]
        self.assertTrue(entry["source"]["path"].startswith("./"))        # Codex requires the ./ prefix
        self.assertIn(entry["policy"]["installation"], {"AVAILABLE", "INSTALLED_BY_DEFAULT", "NOT_AVAILABLE"})
        self.assertEqual(entry["policy"]["authentication"], "ON_INSTALL")
        self.assertTrue(entry["category"])

    def test_plugin_manifests_agree(self):
        docs = {m: json.loads(read(m)) for m in (*PLUGIN_MANIFESTS, "plugin.json")}
        for key in ("name", "version", "license", "homepage", "repository"):
            self.assertEqual(len({json.dumps(d[key]) for d in docs.values()}), 1, key)
        self.assertRegex(docs["plugin.json"]["name"], self.KEBAB)
        self.assertEqual(docs[".cursor-plugin/plugin.json"]["description"],
                         docs[".claude-plugin/plugin.json"]["description"])
        self.assertIn("agent-plugins.org", docs["plugin.json"]["$schema"])

    def test_logos_exist(self):
        grok = json.loads(read(".cursor-plugin/plugin.json"))["logo"]
        self.assertEqual(read(grok), read("assets", "logo.svg"))
        codex = json.loads(read("plugin.json"))["extensions"]["com.openai"]["interface"]["logo"]
        with open(os.path.join(ROOT, codex), "rb") as fh:
            head = fh.read(24)
        self.assertEqual(head[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(struct.unpack(">II", head[16:24]), (512, 512))


class License(unittest.TestCase):
    def test_one_license_everywhere(self):
        lic = read("LICENSE")
        self.assertIn("US$10,000,000", lic)
        self.assertEqual(lic, read("skills", "pqc-audit", "LICENSE"), "copy LICENSE into skills/pqc-audit/")
        for manifest in (*PLUGIN_MANIFESTS, "plugin.json"):
            self.assertEqual(json.loads(read(manifest))["license"], "LicenseRef-PQC-Audit-Community-1.0", manifest)
        self.assertEqual(json.loads(read("package.json"))["license"], "SEE LICENSE IN LICENSE")
        self.assertIn("PQC Audit Community License 1.0", read("skills", "pqc-audit", "SKILL.md").split("---")[1])
        self.assertNotRegex(read("README.md"), r"(?m)^MIT$")


if __name__ == "__main__":
    unittest.main()

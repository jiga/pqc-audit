"""The editorial report layer: cover, brand mark, print CSS and the explainer diagrams."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import date

from helpers import AS_OF

from pqcaudit.planner import plan_all
from pqcaudit.reports import brand, charts, infographics, style
from pqcaudit.reports.exports import summary_md
from pqcaudit.reports.html import build_charts, mosca_values, render_engineering, render_executive
from pqcaudit.risk import MIGRATION_YEARS, NSA_ACTIONS, score_all
from pqcaudit.scanners.common import make_finding

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "openssh")
ACCEPTED_EXAMPLE = os.path.join(ROOT, "examples", "tailscale")   # accepted risks at P0 and P1


def scored_for(findings, profile="nist"):
    inv = {"kind": "inventory", "target": "x", "findings": [f.to_dict() for f in findings]}
    with tempfile.TemporaryDirectory() as d:
        s = score_all(d, [inv], profile=profile, as_of=AS_OF)
    return s, plan_all(s)


def kex(n, alg="ECDH", path="src/kex.c"):
    f = make_finding(rule_id="T", category="code", title=f"{alg} use", algorithm=alg, curve="P-256",
                     primitive="key-agreement", function="key-establishment", path=path, line=n)
    f.id = f"F-{n:010d}"
    return f


def example(path=EXAMPLE):
    with open(os.path.join(path, "scored.json"), encoding="utf-8") as fh:
        s = json.load(fh)
    with open(os.path.join(path, "plan.json"), encoding="utf-8") as fh:
        return s, json.load(fh)


def svg_box(svg):
    root = ET.fromstring(charts.standalone(svg))
    _, _, w, h = (float(v) for v in (root.get("viewBox") or "").split())
    return root, w, h


class Pages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s, cls.plan = scored_for([kex(1), kex(2, "RSA"), kex(3, "ECDSA", "src/sign.c")])
        cls.ch = build_charts(cls.s, cls.plan)
        cls.pages = {(k, pm): fn(cls.s, cls.plan, cls.ch, print_mode=pm)
                     for k, fn in (("executive", render_executive), ("engineering", render_engineering))
                     for pm in (False, True)}

    def test_cover_mark_and_favicon_on_every_page(self):
        for key, page in self.pages.items():
            self.assertEqual(page.count('<header class="cover">'), 1, key)
            self.assertIn('aria-label="pqc-audit"', page, key)
            self.assertIn('<link rel="icon" href="data:image/svg+xml,', page, key)

    def test_print_css_has_full_bleed_cover_and_running_footer(self):
        for (kind, _), page in self.pages.items():
            self.assertIn("@page cover { margin: 0;", page)
            self.assertIn("page: cover;", page)
            title = "Executive summary" if kind == "executive" else "Engineering report"
            self.assertRegex(page, r'@bottom-left \{ content: "pqc-audit · [^"<>{}]+ · ' + title + '"')

    def test_nothing_is_fetched(self):
        for key, page in self.pages.items():
            self.assertIsNone(re.search(r"""(?:src|href)=["']?(?!data:|#)[a-z]+:""", page, re.I), key)
            self.assertIsNone(re.search(r"""url\((?!["']?(?:data:|#))""", page), key)

    def test_rendering_is_deterministic(self):
        ch = build_charts(self.s, self.plan)
        self.assertEqual(render_executive(self.s, self.plan, ch), self.pages[("executive", False)])
        self.assertEqual(render_engineering(self.s, self.plan, ch, print_mode=True),
                         self.pages[("engineering", True)])

    def test_every_chart_is_well_formed_and_written_standalone(self):
        for name, svg in self.ch.items():
            with self.subTest(name):
                svg_box(svg)

    def test_executive_sections_in_reading_order(self):
        page = self.pages[("executive", True)]
        heads = ["The bottom line", "Decisions needed", "Where we stand", "Why now", "Risk profile", "Roadmap",
                 "Method and assumptions"]
        pos = [page.index(f"</span>{h}</div>") for h in heads]
        self.assertEqual(pos, sorted(pos))


class CssStrings(unittest.TestCase):
    def test_a_target_name_cannot_leave_the_css_string(self):
        out = style.css_string('evil" } </style><script>x</script> \\ \n')
        self.assertTrue(out.startswith('"') and out.endswith('"'))
        inner = out[1:-1]
        for ch in '"<>{}\n':
            self.assertNotIn(ch, inner)
        self.assertNotIn("\\\\", inner)


class Diagrams(unittest.TestCase):
    def test_pipeline_reports_each_actions_readiness(self):
        s, plan = example()
        ch = build_charts(s, plan)
        for a in NSA_ACTIONS:
            r = s["summary"]["readiness_by_action"][str(a)]
            want = f"{r['readiness']:.0f}% ready" if r["readiness"] is not None else "no usages in scope"
            self.assertIn(f"Action {a}: ", ch["pipeline"])
            self.assertRegex(ch["pipeline"], rf"Action {a}: [^<]* - {re.escape(want)}, {r['issues']} open issues")

    def test_migration_map_conserves_issues(self):
        s, plan = example()
        active = [i for i in s["issues"] if i.get("triage") not in ("false_positive", "fixed", "accepted_risk")]
        planned = {iid for w in plan["workstreams"] for iid in w["issues"]}
        left, right, links = infographics.migration_flows(active, plan["workstreams"])
        n = sum(1 for i in active if i["id"] in planned)
        self.assertGreater(n, 0)
        self.assertEqual(sum(links.values()), n)
        self.assertEqual(sum(v for _, v in left), n)
        self.assertEqual(sum(v for _, v in right), n)
        self.assertLessEqual(len(left), 9)
        self.assertLessEqual(len(right), 9)

    def test_mosca_uses_the_top_harvest_now_issue(self):
        s, _ = example()
        m = mosca_values(s)
        hit = m["issue"]
        self.assertIsNotNone(hit)
        self.assertTrue(hit["context"]["hndl"])
        self.assertEqual(m["x"], hit["context"]["data_secrecy_years"])
        self.assertEqual(m["y"], MIGRATION_YEARS[hit["fix_type"]])
        as_of = date.fromisoformat(s["as_of"])
        self.assertAlmostEqual(m["z"], (date(m["crqc"], 1, 1) - as_of).days / 365.25, places=1)

    def test_mosca_without_harvest_now_issues_says_illustrative(self):
        s, plan = scored_for([])
        self.assertIsNone(mosca_values(s)["issue"])
        self.assertIn("illustrative values", build_charts(s, plan)["mosca"])

    def test_mosca_axis_puts_the_crqc_line_on_its_year(self):
        z = (date(2030, 1, 1) - date(2026, 12, 3)).days / 365.25
        root, _, _ = svg_box(infographics.mosca(5, 1, z, crqc_year=2030, as_of="2026-12-03", illustrative=False))
        ns = "{http://www.w3.org/2000/svg}"
        line = next(e for e in root.iter(ns + "line") if e.get("class") == "crqc")
        tick = next(t for t in root.iter(ns + "text") if t.text == "2030")
        self.assertAlmostEqual(float(line.get("x1") or 0), float(tick.get("x") or 0), delta=0.2)
        self.assertNotIn(">2026</text>", charts.standalone(infographics.mosca(
            5, 1, z, crqc_year=2030, as_of="2026-12-03", illustrative=False)))

    def test_ribbon_today_replaces_the_year_label_it_sits_on(self):
        svg = infographics.milestone_ribbon([{"date": "2030-12-31", "label": "x"}], today="2026-12-03")
        self.assertIn(">today</text>", svg)
        self.assertNotIn(">2027</text>", svg)
        self.assertIn(">2028</text>", svg)

    def test_empty_inputs_give_valid_svgs(self):
        for name, svg in {
            "pipeline": infographics.action_pipeline({}),
            "ribbon": infographics.milestone_ribbon([], today="2026-12-03"),
            "migration": infographics.migration_map([], []),
            "mosca": infographics.mosca(0, 0, 0.5, crqc_year=2027, as_of="2026-12-03", illustrative=True),
            "ring0": infographics.readiness_ring(0),
            "ring100": infographics.readiness_ring(100),
            "quantum": infographics.quantum_impact("cnsa2"),
            "quantum_nist": infographics.quantum_impact("nist"),
        }.items():
            with self.subTest(name):
                svg_box(svg)

    def test_hostile_and_long_labels_stay_escaped_and_inside(self):
        bad = "</svg><svg onload=alert(1)>" + "x" * 80
        issues = [{"id": f"I{n}", "algorithm": f"{bad}{n}"} for n in range(12)]
        wss = [{"key": "k", "short": bad, "issues": [f"I{n}" for n in range(12)]}]
        ms = [{"date": f"20{27 + n}-01-01", "label": bad} for n in range(5)]
        for svg in (infographics.migration_map(issues, wss), infographics.milestone_ribbon(ms, today="2026-12-03"),
                    infographics.action_pipeline({1: {"name": bad, "readiness": 50.0, "issues": 3}})):
            self.assertNotIn("<svg onload", svg)
            root, w, h = svg_box(svg)
            for t in root.iter("{http://www.w3.org/2000/svg}text"):
                x, y = float(t.get("x", 0)), float(t.get("y", 0))
                self.assertTrue(0 <= x <= w and 0 <= y <= h, (x, y, w, h))
                self.assertLessEqual(len("".join(t.itertext())), 70)

    def test_wrap(self):
        self.assertEqual(infographics.wrap("aa bb cc", 5, 3), ["aa bb", "cc"])
        lines = infographics.wrap("one two three four five six", 9, 2)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[-1].endswith("…"))
        self.assertTrue(all(len(x) <= 9 for x in lines))


class AcceptedRisk(unittest.TestCase):
    """An accepted risk is tracked in the POA&M. It is not work to do, so the executive top risks, the Mosca issue,
    the migration map and workstream tiers leave it out, as the tier counts and summary.top_issues already do."""

    @classmethod
    def setUpClass(cls):
        cls.s, _ = example(ACCEPTED_EXAMPLE)
        cls.plan = plan_all(cls.s)
        cls.accepted = {i["id"] for i in cls.s["issues"] if i.get("triage") == "accepted_risk"}
        cls.by_id = {i["id"]: i for i in cls.s["issues"]}
        cls.top = [cls.by_id[i] for i in cls.s["summary"]["top_issues"]]

    def test_example_has_accepted_risks_that_outrank_open_issues(self):
        self.assertTrue(any(self.by_id[i]["tier"] == "P0" for i in self.accepted))
        self.assertTrue(self.accepted.isdisjoint(self.s["summary"]["top_issues"]))

    def test_top_risks_match_the_summary(self):
        md = summary_md(self.s, self.plan)
        section = md.split("## Top risks", 1)[1].split("## ", 1)[0]
        self.assertEqual(re.findall(r"^- \*\*(P\d)\*\*", section, re.M), [i["tier"] for i in self.top])
        html = render_executive(self.s, self.plan, build_charts(self.s, self.plan))
        table = html.split('<table class="top">', 1)[1].split("</table>", 1)[0]
        self.assertEqual(re.findall(r'<tr class="t(P\d)">', table), [i["tier"] for i in self.top])
        self.assertEqual(table.count("<tr class="), len(self.top))

    def test_mosca_and_migration_map_skip_accepted_risks(self):
        hit = mosca_values(self.s)["issue"]
        self.assertIsNotNone(hit)
        self.assertNotIn(hit["id"], self.accepted)
        to_do = [i for i in self.s["issues"] if i.get("triage") not in ("false_positive", "fixed", "accepted_risk")]
        planned = {iid for w in self.plan["workstreams"] for iid in w["issues"]} - self.accepted
        _, _, links = infographics.migration_flows(to_do, self.plan["workstreams"])
        self.assertEqual(sum(links.values()), sum(1 for i in to_do if i["id"] in planned))

    def test_timeline_schedules_no_accepted_only_workstream(self):
        only_accepted = [w for w in self.plan["workstreams"] if w["issues"] and set(w["issues"]) <= self.accepted]
        self.assertTrue(only_accepted)
        timeline = build_charts(self.s, self.plan)["timeline"]
        for w in only_accepted:
            self.assertNotIn(f">{w['short']}<", timeline, w["key"])

    def test_workstream_tier_comes_from_work_still_to_do(self):
        tiers = ("P0", "P1", "P2", "P3")
        lowered = 0
        for w in self.plan["workstreams"]:
            to_do = [self.by_id[i]["tier"] for i in w["issues"] if i not in self.accepted]
            all_tiers = [self.by_id[i]["tier"] for i in w["issues"]]
            self.assertEqual(w["tier"], min(to_do or all_tiers, key=tiers.index), w["key"])
            lowered += w["tier"] != min(all_tiers, key=tiers.index)
        self.assertGreater(lowered, 0, "the example should have a workstream whose accepted risk outranks its work")


class BrandAssets(unittest.TestCase):
    def test_logo_is_the_engine_mark(self):
        with open(os.path.join(ROOT, "assets", "logo.svg"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), brand.logo_svg())
        ET.fromstring(brand.logo_svg())

    def test_committed_assets_are_current(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "assets", "make_assets.py"), "--check"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

"""install.sh, run against a throwaway checkout with a temporary HOME (never the real ~)."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT

BASH = shutil.which("bash") or ""


@unittest.skipUnless(BASH, "needs bash")
class Install(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-install-")
        self.home = os.path.join(self.tmp, "home")
        self.src = os.path.join(self.tmp, "checkout")
        os.makedirs(self.home)
        os.makedirs(os.path.join(self.src, "skills", "pqc-audit"))
        shutil.copy(os.path.join(ROOT, "install.sh"), self.src)
        shutil.copy(os.path.join(ROOT, "skills", "pqc-audit", "SKILL.md"), os.path.join(self.src, "skills", "pqc-audit"))
        shutil.copytree(os.path.join(ROOT, "integrations"), os.path.join(self.src, "integrations"))
        self.shared = os.path.join(self.home, ".agents", "skills", "pqc-audit")
        self.opencode = os.path.join(self.home, ".config", "opencode", "commands")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sh(self, *args, rc=0, path=None):
        # only PATH and the temp HOME: no XDG_CONFIG_HOME / PI_CODING_AGENT_DIR / real home leaks in
        env = {"PATH": path or os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home,
               "TMPDIR": tempfile.gettempdir()}
        p = subprocess.run([BASH, os.path.join(self.src, "install.sh"), *args], env=env, cwd=self.tmp,
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def fake_path(self, stubs, python=True):
        """A PATH holding only the given CLI stubs (name -> sh body), this python3 and the system tools."""
        d = os.path.join(self.tmp, "bin")
        os.makedirs(d, exist_ok=True)
        if python:
            os.symlink(sys.executable, os.path.join(d, "python3"))
        for name, body in stubs.items():
            f = os.path.join(d, name)
            with open(f, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n" + body + "\n")
            os.chmod(f, os.stat(f).st_mode | stat.S_IXUSR)
        return d + os.pathsep + "/usr/bin:/bin"

    def wrapper(self, name="pqc-audit.md"):
        return os.path.join(self.src, "integrations", "opencode", "commands", name)

    def exists(self, p):
        return os.path.lexists(p)

    def test_codex_name_of_a_symlinked_install_is_explained(self):
        # Codex resolves the link into this checkout, finds .claude-plugin/plugin.json and namespaces the skill
        self.assertIn("pqc-audit:pqc-audit", self.sh("--agent", "codex"))

    def test_uninstalling_one_agent_keeps_the_shared_skill_for_others(self):
        self.sh("--agent", "codex,opencode")
        out = self.sh("--uninstall", "--agent", "codex")
        self.assertTrue(self.exists(self.shared), out)
        self.assertIn("still used by: opencode", out)
        self.sh("--agent", "codex")
        out = self.sh("--uninstall", "--agent", "opencode")      # codex has no files of its own: the registry knows
        self.assertTrue(self.exists(self.shared), out)
        self.assertIn("still used by: codex", out)
        self.sh("--uninstall", "--agent", "codex")
        self.assertFalse(self.exists(self.shared))
        self.assertEqual(os.listdir(os.path.dirname(self.shared)), [])

    def test_install_made_before_the_registry(self):
        self.sh("--agent", "opencode,pi")
        os.remove(os.path.join(self.home, ".agents", "skills", ".pqc-audit-agents"))
        out = self.sh("--uninstall", "--agent", "codex")
        self.assertTrue(self.exists(self.shared), out)
        self.assertIn("still used by: opencode pi", out)

    def test_copy_install_recognises_its_wrappers_after_an_upgrade(self):
        self.sh("--copy", "--agent", "opencode")
        with open(self.wrapper(), "a", encoding="utf-8") as fh:
            fh.write("\nchanged upstream\n")                       # a `git pull` changed the wrapper
        out = self.sh("--copy", "--agent", "opencode")
        self.assertNotIn("SKIP", out)
        with open(self.wrapper(), encoding="utf-8") as a, open(os.path.join(self.opencode, "pqc-audit.md"),
                                                                 encoding="utf-8") as b:
            self.assertEqual(a.read(), b.read())
        with open(self.wrapper(), "a", encoding="utf-8") as fh:
            fh.write("changed again\n")
        out = self.sh("--uninstall", "--agent", "opencode")
        self.assertNotIn("SKIP", out)
        self.assertEqual(os.listdir(self.opencode), [])

    def test_copy_install_keeps_a_wrapper_the_user_edited(self):
        self.sh("--copy", "--agent", "opencode")
        mine = os.path.join(self.opencode, "pqc-infra.md")
        with open(mine, "a", encoding="utf-8") as fh:
            fh.write("my local tweak\n")
        with open(self.wrapper("pqc-infra.md"), "a", encoding="utf-8") as fh:
            fh.write("changed upstream\n")
        self.assertIn("SKIP", self.sh("--copy", "--agent", "opencode"))
        self.assertIn("SKIP", self.sh("--uninstall", "--agent", "opencode"))
        with open(mine, encoding="utf-8") as fh:
            self.assertIn("my local tweak", fh.read())

    def test_dry_run_uninstall_removes_nothing(self):
        self.sh("--agent", "claude")
        skill = os.path.join(self.home, ".claude", "skills", "pqc-audit")
        out = self.sh("--uninstall", "--agent", "claude", "--dry-run")
        self.assertIn("would remove", out)
        self.assertNotIn("removed", out)
        self.assertTrue(self.exists(skill))

    def test_unknown_agent_is_refused_before_anything_is_installed(self):
        out = self.sh("--agent", "codex,opencod", rc=2)
        self.assertIn("opencod", out)
        self.assertEqual(os.listdir(self.home), [])

    def test_auto_installs_only_for_the_agents_on_path(self):
        out = self.sh(path=self.fake_path({"codex": "exit 0", "cursor-agent": "exit 0"}))
        cursor = os.path.join(self.home, ".cursor", "skills", "pqc-audit")
        self.assertTrue(self.exists(self.shared), out)
        self.assertTrue(os.path.isdir(cursor) and not os.path.islink(cursor), out)   # Cursor skips symlinked skills
        self.assertFalse(self.exists(os.path.join(self.home, ".claude")), out)
        self.assertFalse(self.exists(os.path.join(self.home, ".gemini")), out)
        self.assertIn("Codex", out)
        self.assertIn("cursor-agent /pqc-audit", out)
        self.assertNotIn("Claude Code", out)
        self.assertIn('Verify:  python3 "%s/scripts/pqc.py" doctor' % self.shared, out)

    def test_grok_is_detected_and_gets_a_real_copy_of_the_shared_skill(self):
        # Grok Build's desktop app comes from Cursor, which skips symlinked skill folders, so even a link-mode run copies
        out = self.sh(path=self.fake_path({"grok": "exit 0", "codex": "exit 0"}))
        self.assertTrue(os.path.isdir(self.shared) and not os.path.islink(self.shared), out)
        self.assertTrue(os.path.isfile(os.path.join(self.shared, ".pqc-audit-install")), out)
        self.assertIn("Grok Build   /pqc-audit", out)
        self.assertNotIn("pqc-audit:pqc-audit", out)                   # codex's symlink note: there is no link
        self.assertFalse(self.exists(os.path.join(self.home, ".cursor")), out)

    def test_a_link_run_keeps_the_shared_copy_while_grok_uses_it(self):
        self.sh("--agent", "grok")
        out = self.sh("--agent", "codex")                               # link mode, but grok is registered
        self.assertTrue(os.path.isdir(self.shared) and not os.path.islink(self.shared), out)
        out = self.sh("--uninstall", "--agent", "grok")
        self.assertIn("still used by: codex", out)
        self.assertTrue(self.exists(self.shared), out)
        self.sh("--agent", "codex")                                     # grok gone: back to a link
        self.assertTrue(os.path.islink(self.shared))
        self.sh("--uninstall", "--agent", "codex")
        self.assertFalse(self.exists(self.shared))

    def test_grok_project_scope_uses_the_projects_agents_skills(self):
        proj = os.path.join(self.tmp, "proj")
        os.makedirs(proj)
        out = self.sh("--agent", "grok", "--scope", "project", "--project-dir", proj)
        skill = os.path.join(proj, ".agents", "skills", "pqc-audit")
        self.assertTrue(os.path.isfile(os.path.join(skill, "SKILL.md")) and not os.path.islink(skill), out)
        self.assertEqual(os.listdir(self.home), [])
        self.sh("--uninstall", "--agent", "grok", "--scope", "project", "--project-dir", proj)
        self.assertFalse(self.exists(skill))

    def test_no_agent_on_path_names_the_manual_route(self):
        out = self.sh(path=self.fake_path({}), rc=2)
        self.assertIn("--agent", out)
        self.assertEqual(os.listdir(self.home), [])

    def test_cursor_project_scope_is_a_marked_copy(self):
        proj = os.path.join(self.tmp, "proj")
        os.makedirs(proj)
        out = self.sh("--agent", "cursor", "--scope", "project", "--project-dir", proj)
        skill = os.path.join(proj, ".cursor", "skills", "pqc-audit")
        self.assertTrue(os.path.isfile(os.path.join(skill, "SKILL.md")) and not os.path.islink(skill), out)
        self.assertTrue(os.path.isfile(os.path.join(skill, ".pqc-audit-install")))
        self.assertEqual(os.listdir(self.home), [])                     # project scope leaves ~ alone
        self.assertIn("removed", self.sh("--uninstall", "--agent", "cursor", "--scope", "project",
                                         "--project-dir", proj))
        self.assertFalse(self.exists(skill))

    def test_links_into_a_temporary_checkout_are_warned_about(self):
        # the fixture checkout is under $TMPDIR (macOS: /var/folders/..., which `cd -P` turns into /private/var/...)
        self.assertIn("WARNING", self.sh("--agent", "claude"))
        self.assertNotIn("WARNING", self.sh("--copy", "--agent", "claude"))

    def test_a_copy_outlives_the_checkout_and_passes_doctor(self):
        # the agent recipe: clone to a temp dir, install --copy, delete the clone, verify with doctor
        full = os.path.join(self.src, "skills", "pqc-audit")
        shutil.rmtree(full)
        shutil.copytree(os.path.join(ROOT, "skills", "pqc-audit"), full,
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.sh("--copy", "--agent", "claude,codex")
        shutil.rmtree(self.src)
        for skill in (os.path.join(self.home, ".claude", "skills", "pqc-audit"), self.shared):
            self.assertFalse(os.path.islink(skill))
            p = subprocess.run([sys.executable, os.path.join(skill, "scripts", "pqc.py"), "doctor"],
                               cwd=self.tmp, capture_output=True, text=True, timeout=120, check=False,
                               env={"PATH": os.environ.get("PATH", ""), "HOME": self.home})
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("skill files in " + skill, p.stdout)

    def test_a_python_older_than_3_9_is_refused(self):
        old = self.fake_path({"python3": 'if [ "$1" = -V ]; then echo "Python 3.8.10"; exit 0; fi; exit 1'},
                             python=False)
        out = self.sh("--agent", "claude", path=old, rc=1)
        self.assertIn("3.8.10", out)
        self.assertEqual(os.listdir(self.home), [])


if __name__ == "__main__":
    unittest.main()

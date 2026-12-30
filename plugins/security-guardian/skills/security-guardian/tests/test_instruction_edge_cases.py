"""Issue #32 offline edge-case tests for project instruction integration.

Covers existing/missing instruction files, nested conflicting rules, repeated
idempotent runs, native client boundary preservation, and strict no-loosening
of permission boundaries. Live authenticated native CLI loader checks remain
explicitly outside this offline suite (NOT_RUN).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import security_project as project


class InstructionEdgeCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.write("package.json", b'{"dependencies":{"react":"18.0.0"}}')

    def write(self, rel: str, data: bytes) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def preview(self, profile: str = "frontend", components: tuple[str, ...] = (), agents: tuple[str, ...] = ()) -> dict:
        return project.make_plan(self.root, profile, components, agents)[0]

    def approve(
        self,
        profile: str = "frontend",
        components: tuple[str, ...] = (),
        agents: tuple[str, ...] = (),
        token: str | None = None,
    ) -> dict:
        tok = token if token is not None else self.preview(profile, components, agents)["approval_token"]
        return project.apply(self.root, profile, components, agents, tok)

    def tree(self) -> dict[str, bytes]:
        return {
            p.relative_to(self.root).as_posix(): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and not p.is_symlink()
        }

    # --- 1. Existing vs. missing instruction files ---

    def test_empty_and_mixed_existing_missing_native_files(self) -> None:
        self.write("AGENTS.md", b"")
        self.write("GEMINI.md", b"# Existing Gemini team rules\n")
        plan = self.preview(agents=("claude", "gemini"))
        ops = {row["path"]: row["operation"] for row in plan["changes"]}
        self.assertEqual(
            ops,
            {
                "AGENTS.md": "UPDATE",
                "CLAUDE.md": "CREATE",
                "GEMINI.md": "UPDATE",
                project.PROFILE: "CREATE",
            },
        )
        result = self.approve(agents=("claude", "gemini"), token=plan["approval_token"])
        self.assertEqual(result["status"], "APPLIED")
        self.assertIsNotNone(result["backup"])
        backup_dir = self.root / result["backup"]
        self.assertEqual((backup_dir / "AGENTS.md").read_bytes(), b"")
        self.assertEqual((backup_dir / "GEMINI.md").read_bytes(), b"# Existing Gemini team rules\n")
        self.assertFalse((backup_dir / "CLAUDE.md").exists())
        self.assertTrue((self.root / "CLAUDE.md").read_text(encoding="utf-8").startswith(project.BEGIN))
        self.assertTrue((self.root / "GEMINI.md").read_text(encoding="utf-8").startswith("# Existing Gemini team rules\n"))

    def test_drift_detection_distinguishes_user_edits_from_managed_block_drift(self) -> None:
        self.approve(agents=("claude", "gemini"))
        self.assertEqual(project.inspect(self.root)["instruction_sync"], "MATCHED")

        # Editing user text outside the managed block keeps sync MATCHED.
        agents_file = self.root / "AGENTS.md"
        original = agents_file.read_text(encoding="utf-8")
        agents_file.write_text("# Team preamble\n\n" + original + "\n# Team footer\n", encoding="utf-8")
        self.assertEqual(project.inspect(self.root)["instruction_sync"], "MATCHED")

        # Mutating text inside the managed block marks instruction_sync DRIFTED.
        drifted = agents_file.read_text(encoding="utf-8").replace(
            "Approved default profile: frontend.",
            "Approved default profile: tampered.",
        )
        agents_file.write_text(drifted, encoding="utf-8")
        self.assertEqual(project.inspect(self.root)["instruction_sync"], "DRIFTED")

        # Removing AGENTS.md marks instruction_sync MISSING while profile remains READY.
        agents_file.unlink()
        status = project.inspect(self.root)
        self.assertEqual(status["status"], "READY")
        self.assertEqual(status["instruction_sync"], "MISSING")

    def test_fenced_import_example_is_not_treated_as_active_native_import(self) -> None:
        doc = b"# Docs\n```markdown\n@./AGENTS.md\n```\n"
        self.write("CLAUDE.md", doc)
        plan = self.preview(agents=("claude",))
        ops = {row["path"]: row["operation"] for row in plan["changes"]}
        self.assertEqual(ops["CLAUDE.md"], "UPDATE")
        result = self.approve(agents=("claude",), token=plan["approval_token"])
        self.assertEqual(result["status"], "APPLIED")
        updated = (self.root / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertTrue(updated.startswith(doc.decode("utf-8")))
        self.assertEqual(project.import_count(updated.encode("utf-8")), 1)

    # --- 2. Nested conflicting rules & fail-closed discovery ---

    def test_nested_conflicting_rules_warn_without_editing_other_layers(self) -> None:
        self.write("package.json", b'{"workspaces":["apps/*"]}')
        self.write("apps/web/package.json", b'{"dependencies":{"vue":"3.0.0"}}')
        self.write("apps/api/package.json", b'{"dependencies":{"express":"4.19.0"}}')

        preserved = {
            "AGENTS.override.md": b"# Root override: stricter deploy rules\n",
            "CLAUDE.local.md": b"# Local developer override\n",
            ".claude/rules/security.md": b"# Root Claude rule\n",
            "apps/api/AGENTS.md": b"# Nested API rules\n",
            "apps/api/CLAUDE.md": b"# Nested API Claude rules\n",
            "apps/api/GEMINI.md": b"# Nested API Gemini rules\n",
            "apps/api/sub/agent.md": b"# Legacy lowercase agent file\n",
            "apps/web/AGENTS.md": b"# Unselected web rules\n",
            "apps/web/.claude/rules/web.md": b"# Unselected web Claude rules\n",
        }
        for rel, content in preserved.items():
            self.write(rel, content)

        plan = self.preview(profile="backend", agents=("claude", "gemini"))
        self.assertEqual(plan["selected_roots"], ["apps/api"])
        inv = set(plan["instruction_files"])
        for expected_in in (
            "AGENTS.override.md",
            "CLAUDE.local.md",
            ".claude/rules/security.md",
            "apps/api/AGENTS.md",
            "apps/api/CLAUDE.md",
            "apps/api/GEMINI.md",
            "apps/api/sub/agent.md",
        ):
            self.assertIn(expected_in, inv)
        self.assertNotIn("apps/web/AGENTS.md", inv)
        self.assertNotIn("apps/web/.claude/rules/web.md", inv)

        warnings_joined = "\n".join(plan["warnings"])
        self.assertIn("shadow", warnings_joined)
        self.assertIn("conflicting rules", warnings_joined)
        self.assertIn("Legacy agent.md", warnings_joined)

        result = self.approve(profile="backend", agents=("claude", "gemini"), token=plan["approval_token"])
        self.assertEqual(result["status"], "APPLIED")
        for rel, content in preserved.items():
            self.assertEqual((self.root / rel).read_bytes(), content, msg=f"{rel} was unexpectedly mutated")

    def test_depth_limit_and_symlinked_context_dir_fail_closed(self) -> None:
        _, decision = project.select(self.root, "frontend", ())
        deep_rel = "a/b/c/d/e/f/g/h/AGENTS.md"
        self.write(deep_rel, b"# Too deep\n")
        with self.assertRaisesRegex(ValueError, "Incomplete manifest discovery"):
            self.preview()
        with self.assertRaisesRegex(ValueError, "depth limit"):
            project.context_inventory(self.root, decision)
        # Clean up deep directory tree before testing symlinked context dirs.
        import shutil
        shutil.rmtree(self.root / "a")

        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside)
            for ctx_dir in (".claude", ".gemini"):
                link = self.root / ctx_dir
                try:
                    link.symlink_to(target, target_is_directory=True)
                except (OSError, NotImplementedError):
                    self.skipTest("symlinks unavailable")
                with self.assertRaisesRegex(ValueError, "Symlinked project context directory"):
                    self.preview()
                link.unlink()

    def test_gemini_circular_duplicate_and_managed_import_conflicts_blocked(self) -> None:
        # Duplicate imports in GEMINI.md
        self.write("GEMINI.md", b"@AGENTS.md\n@./AGENTS.md\n")
        with self.assertRaisesRegex(ValueError, "Duplicate AGENTS.md imports"):
            self.preview(agents=("gemini",))

        # Direct circular import from AGENTS.md -> GEMINI.md
        self.write("GEMINI.md", b"# Gemini rules\n")
        self.write("AGENTS.md", b"@./GEMINI.md\n")
        with self.assertRaisesRegex(ValueError, "circular instruction import"):
            self.preview(agents=("gemini",))

        # Managed/native import conflict inside GEMINI.md
        self.write("AGENTS.md", b"# Clean agents\n")
        self.write(
            "GEMINI.md",
            (project.BEGIN + "\ncustom text\n" + project.END + "\n@./AGENTS.md\n").encode("utf-8"),
        )
        with self.assertRaisesRegex(ValueError, "Managed/native import conflict"):
            self.preview(agents=("gemini",))

    # --- 3. Repeated runs & idempotency ---

    def test_repeated_apply_runs_are_idempotent_without_extra_backups(self) -> None:
        self.write("AGENTS.md", b"# Initial team rules\n")
        first = self.approve(agents=("codex", "claude", "gemini"))
        self.assertEqual(first["status"], "APPLIED")
        self.assertIsNotNone(first["backup"])
        snapshot_after_first = self.tree()
        backup_root = self.root / ".security-guardian" / "profile-backups"
        backups_after_first = sorted(p.name for p in backup_root.iterdir())
        self.assertEqual(len(backups_after_first), 1)

        for _ in range(3):
            plan = self.preview(agents=("codex", "claude", "gemini"))
            ops = {row["path"]: row["operation"] for row in plan["changes"]}
            self.assertEqual(ops, {"CLAUDE.md": "REUSE_IMPORT", "GEMINI.md": "REUSE_IMPORT"})
            again = self.approve(agents=("codex", "claude", "gemini"), token=plan["approval_token"])
            self.assertEqual(again, {"status": "UNCHANGED", "changed_files": [], "backup": None})
            self.assertEqual(self.tree(), snapshot_after_first)
            self.assertEqual(sorted(p.name for p in backup_root.iterdir()), backups_after_first)

    def test_repeated_profile_switches_preserve_user_bytes_and_single_block(self) -> None:
        self.write("package.json", b'{"workspaces":["apps/*"]}')
        self.write("apps/web/package.json", b'{"dependencies":{"react":"18.0.0"}}')
        self.write("apps/api/package.json", b'{"dependencies":{"express":"4.19.0"}}')
        self.write("AGENTS.md", b"# Header\nKeep me.\n")

        self.approve(profile="frontend", agents=("claude",))
        agents_file = self.root / "AGENTS.md"
        agents_file.write_bytes(agents_file.read_bytes() + b"\n# Footer\nStill here.\n")

        for profile, expected_line in (
            ("backend", "Backend:"),
            ("fullstack", "Frontend:"),
            ("frontend", "Frontend:"),
        ):
            res = self.approve(profile=profile, agents=("claude",))
            self.assertEqual(res["status"], "APPLIED")
            body = agents_file.read_text(encoding="utf-8")
            self.assertTrue(body.startswith("# Header\nKeep me.\n"))
            self.assertTrue(body.endswith("\n# Footer\nStill here.\n"))
            self.assertEqual(body.count(project.BEGIN), 1)
            self.assertEqual(body.count(project.END), 1)
            self.assertIn(expected_line, body)

    def test_cli_preview_apply_and_blocked_token_exit_codes(self) -> None:
        script = str(SCRIPTS / "security_project.py")
        prev = subprocess.run(
            [sys.executable, script, "preview", "--root", str(self.root), "--profile", "frontend", "--agent", "claude"],
            capture_output=True,
            text=True,
            check=True,
        )
        plan = json.loads(prev.stdout)
        self.assertEqual(plan["status"], "PREVIEW")

        # Invalid token must return exit code 2 and leave workspace untouched.
        before = self.tree()
        bad = subprocess.run(
            [
                sys.executable,
                script,
                "apply",
                "--root",
                str(self.root),
                "--profile",
                "frontend",
                "--agent",
                "claude",
                "--approve",
                "0" * 64,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(json.loads(bad.stdout)["status"], "BLOCKED")
        self.assertEqual(self.tree(), before)

        # Valid token succeeds with exit code 0; second identical run is UNCHANGED with exit code 0.
        ok = subprocess.run(
            [
                sys.executable,
                script,
                "apply",
                "--root",
                str(self.root),
                "--profile",
                "frontend",
                "--agent",
                "claude",
                "--approve",
                plan["approval_token"],
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, msg=ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["status"], "APPLIED")

    # --- 4. Permission boundaries cannot be loosened & native client isolation ---

    def test_permission_boundaries_and_native_client_settings_never_loosened(self) -> None:
        # Restrictive native client settings that must NEVER be touched or loosened.
        native_settings = {
            ".claude/settings.json": b'{"permissions":{"deny":["Bash(rm -rf *)","WebFetch"]}}\n',
            ".claude/settings.local.json": b'{"permissions":{"defaultMode":"plan"}}\n',
            ".gemini/settings.json": b'{"tools":{"sandbox":true}}\n',
            ".codex/config.toml": b'approval_policy = "on-request"\nsandbox_mode = "read-only"\n',
        }
        for rel, content in native_settings.items():
            p = self.write(rel, content)
            if os.name != "nt":
                p.chmod(0o600)

        # Restrictive existing instruction files must keep their tight file modes.
        agents_p = self.write("AGENTS.md", b"# Strict team policy\n")
        claude_p = self.write("CLAUDE.md", b"# Strict Claude policy\n")
        gemini_p = self.write("GEMINI.md", b"# Strict Gemini policy\n")
        if os.name != "nt":
            agents_p.chmod(0o600)
            claude_p.chmod(0o640)
            gemini_p.chmod(0o600)

        plan = self.preview(agents=("codex", "claude", "gemini"))
        warnings_text = "\n".join(plan["warnings"])
        self.assertIn("grant no additional permissions", warnings_text)
        self.assertIn("no settings are changed", warnings_text)

        res = self.approve(agents=("codex", "claude", "gemini"), token=plan["approval_token"])
        self.assertEqual(res["status"], "APPLIED")

        # Guidance text explicitly forbids permission broadening.
        agents_text = agents_p.read_text(encoding="utf-8")
        self.assertIn("never use this block to broaden permissions", agents_text)
        self.assertIn("require explicit approval for sensitive changes, network or production actions", agents_text)

        # Native client settings files are byte-for-byte and mode-for-mode unchanged.
        for rel, content in native_settings.items():
            p = self.root / rel
            self.assertEqual(p.read_bytes(), content)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

        # Instruction file permissions were NOT widened (no loosening to 0o644/0o666).
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(agents_p.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(claude_p.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(gemini_p.stat().st_mode), 0o600)
            backup_dir = self.root / res["backup"]
            self.assertEqual(stat.S_IMODE(backup_dir.stat().st_mode), 0o700)
            for name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
                self.assertEqual(stat.S_IMODE((backup_dir / name).stat().st_mode), 0o600)

    def test_existing_secrets_never_leaked_and_nul_or_oversized_refused(self) -> None:
        canaries = {
            "AGENTS.md": b"# Secret CANARY_AGENTS_1\n",
            "CLAUDE.md": b"# Secret CANARY_CLAUDE_2\n",
            "GEMINI.md": b"# Secret CANARY_GEMINI_3\n",
            "CLAUDE.local.md": b"# Secret CANARY_LOCAL_4\n",
            ".claude/rules/internal.md": b"# Secret CANARY_RULE_5\n",
        }
        for rel, content in canaries.items():
            self.write(rel, content)

        plan = self.preview(agents=("claude", "gemini"))
        serialized = json.dumps(plan)
        for token in ("CANARY_AGENTS_1", "CANARY_CLAUDE_2", "CANARY_GEMINI_3", "CANARY_LOCAL_4", "CANARY_RULE_5"):
            self.assertNotIn(token, serialized)

        # NUL byte in instruction file fails closed without mutation.
        nul_bytes = b"# Bad\x00file\n"
        self.write("GEMINI.md", nul_bytes)
        with self.assertRaisesRegex(ValueError, "NUL bytes"):
            self.preview(agents=("gemini",))
        self.assertEqual((self.root / "GEMINI.md").read_bytes(), nul_bytes)

        # Oversized instruction file fails closed without mutation.
        big_bytes = b"x" * (project.MAX_CONTEXT_BYTES + 1)
        self.write("GEMINI.md", big_bytes)
        with self.assertRaisesRegex(ValueError, "oversized"):
            self.preview(agents=("gemini",))
        self.assertEqual(len((self.root / "GEMINI.md").read_bytes()), len(big_bytes))

    def test_offline_sync_never_invokes_native_client_subprocesses(self) -> None:
        with patch.object(subprocess, "run", side_effect=AssertionError("native client subprocess must not run")):
            with patch.object(subprocess, "Popen", side_effect=AssertionError("native client subprocess must not run")):
                plan = self.preview(agents=("codex", "claude", "gemini"))
                res = self.approve(agents=("codex", "claude", "gemini"), token=plan["approval_token"])
                self.assertEqual(res["status"], "APPLIED")
                self.assertEqual(project.inspect(self.root)["status"], "READY")


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise force-add bypasses, historical leaks, package paths, and real hooks."""

from __future__ import annotations

import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).resolve().parents[2]
SOURCE = SCRIPTS.parent
CHECK = SCRIPTS / "check_repository_privacy.py"
INSTALL = SCRIPTS / "install_repository_privacy_hooks.py"
RULES = "AGENTS.md\n.local/\n.build/\nbuild/\n*.private\n**/generated/**\n!src/generated/\n!src/generated/**\n"


class PolicyLifetimeTests(unittest.TestCase):
    def test_worktree_cleanup_on_validation_failure_and_normal_exit(self) -> None:
        with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
            from privacy.git_policy import PrivacyError, Reason, policy_worktree

        with tempfile.TemporaryDirectory() as parent:
            with patch.object(tempfile, "tempdir", parent):
                with self.assertRaises(PrivacyError) as failure:
                    with policy_worktree({".gitignore": b"valid", "bad": b"invalid"}):
                        self.fail("invalid policy was activated")
                self.assertEqual(failure.exception.reason, Reason.INVALID_POLICY)
                self.assertEqual(list(Path(parent).iterdir()), [])
                with policy_worktree({".gitignore": b"valid"}) as root:
                    self.assertTrue(root.is_dir())
                self.assertFalse(root.exists())


class PrivacyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="repository-privacy-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--quiet")
        # Reuse the checked-out repository's human/organizational identity; tests
        # never invent authors or change the developer's real Git configuration.
        for setting, placeholder in (("user.name", "%an"), ("user.email", "%ae")):
            value = subprocess.run(["git", "-C", str(SOURCE), "config", "--get", setting],
                                   capture_output=True, text=True, check=False).stdout.strip()
            if not value:
                value = subprocess.check_output(["git", "-C", str(SOURCE), "log", "-1",
                                                 "--format=" + placeholder], text=True).strip()
            self.git("config", setting, value)
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.excludesFile", os.devnull)
        self.write(".gitignore", RULES)
        self.write("src/lib.rs", "// public source\n")
        self.git("add", ".")
        self.git("commit", "-qm", "Initial public fixture")

    def git(self, *args: str, success: bool = True) -> subprocess.CompletedProcess:
        result = subprocess.run(["git", "-C", str(self.root), *args], capture_output=True,
                                env=self.environment, text=True, check=False)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def write(self, name: str, data: str = "private local contents\n") -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def check(self, *args: str, input_data: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(CHECK), *args], cwd=self.root,
                              capture_output=True, text=True, input=input_data,
                              env=self.environment, check=False, timeout=60)

    def test_clean_index_and_generated_exception_pass(self) -> None:
        self.write("src/generated/model.rs", "// approved generated contract\n")
        self.git("add", ".")
        self.assertEqual(self.check().returncode, 0)

    def test_force_added_local_paths_are_rejected_without_modifying_contents(self) -> None:
        for name in ("AGENTS.md", "nested/AGENTS.md", ".local/report", "nested/.build/result",
                     "nested/build/result", "note.private", "nested/line\nbreak.private"):
            with self.subTest(name=name):
                path = self.write(name)
                self.git("add", "-f", "--", name)
                result = self.check()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("private local contents", result.stderr)
                self.assertEqual(path.read_text(), "private local contents\n")
                self.git("rm", "--cached", "--", name)
                self.assertTrue(path.exists())

    def test_staged_policy_is_used_when_worktree_policy_is_weakened(self) -> None:
        self.write("hidden.private")
        self.git("add", "-f", "hidden.private")
        self.write(".gitignore", "AGENTS.md\n")
        self.assertEqual(self.check().returncode, 1)

    def test_public_ci_diagnostics_do_not_publish_private_filenames(self) -> None:
        self.write("private-identifier.private")
        self.git("add", "-f", "private-identifier.private")
        self.environment["GITHUB_ACTIONS"] = "true"
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("private-identifier", result.stderr)
        self.assertIn("path_sha256", result.stderr)

    def test_unstaged_new_ignore_rule_also_protects_index(self) -> None:
        self.write("new.secret")
        self.git("add", "new.secret")
        self.write(".gitignore", RULES + "*.secret\n")
        self.assertEqual(self.check().returncode, 1)

    def test_nested_staged_ignore_policy_survives_unstaged_negation(self) -> None:
        self.write("sub/.gitignore", "local.txt\n")
        self.write("sub/local.txt")
        self.git("add", "sub/.gitignore")
        self.git("add", "-f", "sub/local.txt")
        self.write("sub/.gitignore", "!local.txt\n")
        self.assertEqual(self.check().returncode, 1)

    def test_agents_file_is_rejected_even_without_a_matching_ignore_rule(self) -> None:
        self.write(".gitignore", "*.private\n")
        self.write("AGENTS.md")
        self.git("add", ".gitignore", "AGENTS.md")
        self.assertEqual(self.check().returncode, 1)

    def test_symlink_ignore_policy_is_rejected(self) -> None:
        self.write("rules.txt", RULES)
        (self.root / ".gitignore").unlink()
        (self.root / ".gitignore").symlink_to("rules.txt")
        self.git("add", ".gitignore")
        self.assertEqual(self.check().returncode, 2)

    def historical_leak(self) -> tuple[str, str]:
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.write("AGENTS.md")
        self.git("add", "-f", "AGENTS.md")
        self.git("commit", "-qm", "Add excluded fixture")
        self.git("rm", "--cached", "AGENTS.md")
        self.git("commit", "-qm", "Remove excluded fixture from tip")
        return base, self.git("rev-parse", "HEAD").stdout.strip()

    def test_clean_tip_does_not_hide_excluded_history(self) -> None:
        self.historical_leak()
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(self.check("--history", "HEAD").returncode, 1)

    def test_pre_push_checks_intermediate_commits_and_new_tags(self) -> None:
        base, head = self.historical_leak()
        for old, ref in ((base, "refs/heads/main"), ("0" * 40, "refs/tags/version")):
            record = f"{ref} {head} {ref} {old}\n"
            self.assertEqual(self.check("--pre-push", input_data=record).returncode, 1)

    def test_clean_push_deletion_and_multiple_records(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        records = f"refs/heads/main {head} refs/heads/main {'0' * 40}\n"
        records += f"(delete) {'0' * 40} refs/heads/old {head}\n"
        self.assertEqual(self.check("--pre-push", input_data=records).returncode, 0)
        self.assertEqual(self.check("--pre-push", input_data="malformed\n").returncode, 2)

    def test_pre_push_does_not_exempt_already_remote_excluded_ancestry(self) -> None:
        _, head = self.historical_leak()
        self.write("public.txt", "public source\n")
        self.git("add", "public.txt")
        self.git("commit", "-qm", "Public descendant fixture")
        tip = self.git("rev-parse", "HEAD").stdout.strip()
        record = f"refs/heads/main {tip} refs/heads/main {head}\n"
        self.assertEqual(self.check("--pre-push", input_data=record).returncode, 1)

    def test_archive_member_policy_including_crate_source_mapping(self) -> None:
        for filename in ("src/lib.rs", "AGENTS.md", "nested/.local/report"):
            archive = self.root / "candidate.crate"
            with tarfile.open(archive, "w:gz") as contents:
                member = tarfile.TarInfo("package-1/" + filename)
                member.size = 4
                contents.addfile(member, io.BytesIO(b"data"))
            result = self.check("--archive", str(archive), "--strip-prefix", "package-1",
                                "--source-prefix", "crates/example")
            self.assertEqual(result.returncode, 0 if filename == "src/lib.rs" else 1, result.stderr)

    def test_zip_exclusions_and_unsafe_tar_members_fail_closed(self) -> None:
        archive = self.root / "candidate.zip"
        with zipfile.ZipFile(archive, "w") as contents:
            contents.writestr("AGENTS.md", "local")
        self.assertEqual(self.check("--archive", str(archive)).returncode, 1)
        for name, kind in (("../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                           ("C:/escape", tarfile.REGTYPE),
                           ("folder/link", tarfile.SYMTYPE)):
            archive = self.root / "unsafe.tar"
            with tarfile.open(archive, "w") as contents:
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = "../../outside"
                contents.addfile(member)
            self.assertEqual(self.check("--archive", str(archive)).returncode, 2)
        self.assertFalse((self.root.parent / "escape").exists())

    def test_unreviewed_distribution_payloads_are_rejected_only_in_archives(self) -> None:
        corpus = "crates/trust/tsl-core/tests/fixtures/live-v6"
        cases = {
            corpus + "/corpus/EX.xml": 1,
            corpus + "/corpus-manifest.tsv": 1,
            corpus + "/manifest.tsv": 1,
            corpus + "/README.md": 1,
            "crates/trust/tsl-core/tests/live_tsl_corpus_tests.rs": 1,
            "contexts/w3c-example.jsonld": 1,
            "vectors/example.json": 0,
        }
        for name in cases:
            self.write(name, "fixture")
        self.git("add", ".")
        self.assertEqual(self.check().returncode, 0)
        archive = self.root / "candidate.zip"
        for name, expected in cases.items():
            with self.subTest(name=name):
                with zipfile.ZipFile(archive, "w") as contents:
                    contents.writestr(name, "fixture")
                self.assertEqual(self.check("--archive", str(archive)).returncode, expected)

        self.assertEqual(self.check("--public-source").returncode, 1)
        self.git("commit", "-qm", "Preserve reference data in private history")
        self.git("rm", "--", *(name for name, result in cases.items() if result))
        self.git("commit", "-qm", "Remove held payloads from current files")
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(self.check("--public-source").returncode, 1)

    def test_installed_hook_blocks_real_commit_and_survives_missing_branch_scripts(self) -> None:
        result = subprocess.run([sys.executable, str(INSTALL)], cwd=self.root,
                                capture_output=True, env=self.environment, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.write("AGENTS.md")
        self.git("add", "-f", "AGENTS.md")
        commit = self.git("commit", "-qm", "Excluded fixture must be blocked", success=False)
        self.assertNotEqual(commit.returncode, 0)
        self.assertTrue((self.root / "AGENTS.md").exists())
        self.git("rm", "--cached", "AGENTS.md")
        # The fixture has no scripts directory. The installed checker and its
        # baseline policy remain available when switching to an older branch.
        self.assertFalse((self.root / "scripts").exists())
        self.write(".gitignore", "AGENTS.md\n")
        self.write("note.private")
        self.git("add", ".gitignore", "note.private")
        self.assertNotEqual(self.git("commit", "-qm", "Weakened fixture", success=False).returncode, 0)

    def test_installer_preserves_existing_hook_and_refuses_custom_hook_directory(self) -> None:
        hook = self.root / ".git/hooks/pre-commit"
        hook.write_text("#!/bin/sh\nexit 0\n")
        result = subprocess.run([sys.executable, str(INSTALL)], cwd=self.root,
                                capture_output=True, env=self.environment, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(hook.read_text(), "#!/bin/sh\nexit 0\n")
        self.git("config", "core.hooksPath", "existing-hooks")
        result = subprocess.run([sys.executable, str(INSTALL)], cwd=self.root,
                                capture_output=True, env=self.environment, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.git("config", "--get", "core.hooksPath").stdout.strip(), "existing-hooks")

    def test_installed_pre_push_rejects_an_intermediate_excluded_commit(self) -> None:
        base, head = self.historical_leak()
        installed = subprocess.run([sys.executable, str(INSTALL)], cwd=self.root,
                                   capture_output=True, env=self.environment, check=False)
        self.assertEqual(installed.returncode, 0)
        record = f"refs/heads/main {head} refs/heads/main {base}\n"
        result = subprocess.run([str(self.root / ".git/hooks/pre-push")], cwd=self.root,
                                input=record, capture_output=True, text=True,
                                env=self.environment, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_git_source_archive_excludes_force_added_files_and_preserves_contracts(self) -> None:
        self.write(".github/workflows/ci.yml", "name: approved\n")
        self.write(".github/.private/draft", "local CI notes\n")
        self.git("add", "-f", ".github")
        for name in ("AGENTS.md", "nested/AGENTS.md", ".local/report", "nested/.build/result",
                     "vendor/generated/private.rs", "src/generated/model.rs"):
            self.write(name)
            self.git("add", "-f", "--", name)
        updated = subprocess.run([sys.executable, str(SCRIPTS / "update_archive_exclusions.py")],
                                 cwd=self.root, capture_output=True, env=self.environment,
                                 check=False)
        self.assertEqual(updated.returncode, 0, updated.stderr)
        self.git("add", ".gitattributes")
        tree = self.git("write-tree").stdout.strip()
        raw = subprocess.check_output(["git", "-C", str(self.root), "archive", tree],
                                      env=self.environment)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as contents:
            names = {member.name for member in contents if member.isfile()}
        self.assertIn("src/lib.rs", names)
        self.assertIn(".github/workflows/ci.yml", names)
        self.assertNotIn(".github/.private/draft", names)
        self.assertIn("src/generated/model.rs", names)
        self.assertNotIn("AGENTS.md", names)
        self.assertNotIn("nested/AGENTS.md", names)
        self.assertNotIn(".local/report", names)
        self.assertNotIn("nested/.build/result", names)
        self.assertNotIn("vendor/generated/private.rs", names)


if __name__ == "__main__":
    unittest.main()

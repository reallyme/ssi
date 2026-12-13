#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Install branch-independent privacy guards without replacing existing hooks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile

from privacy.git_policy import PrivacyError, Reason, entries, git, policies, text


def install() -> None:
    root = Path(text(git(Path.cwd(), ["rev-parse", "--show-toplevel"])).strip())
    configured = git(root, ["config", "--get", "core.hooksPath"], accepted=(0, 1))
    if configured.strip():
        raise PrivacyError(Reason.INVALID_POLICY)
    common = Path(text(git(root, ["rev-parse", "--path-format=absolute", "--git-common-dir"])).strip())
    hooks = common / "hooks"
    hooks.mkdir(exist_ok=True)
    guard = hooks / "repository-privacy"
    wrappers = {}
    for name, mode in (("pre-commit", ""), ("pre-push", " --pre-push")):
        command = shlex.quote(str(guard / "check_repository_privacy.py"))
        baseline = shlex.quote(str(guard / "baseline"))
        value = ("#!/bin/sh\n# Repository privacy guard; installed independently of branch contents.\n"
                 f"exec python3 {command} --baseline-root {baseline}{mode}\n").encode()
        target = hooks / name
        if target.is_symlink() or (target.exists() and target.read_bytes() != value):
            raise PrivacyError(Reason.INVALID_POLICY)
        wrappers[name] = value
    baseline = policies(root, entries(root))
    for name in baseline:
        file = root / name
        if file.is_symlink():
            raise PrivacyError(Reason.INVALID_POLICY)
        if file.is_file():
            baseline[name] = file.read_bytes()
    sources = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="privacy-install-", dir=hooks) as staging:
        staged = Path(staging) / "guard"
        (staged / "privacy").mkdir(parents=True)
        shutil.copyfile(sources / "check_repository_privacy.py", staged / "check_repository_privacy.py")
        for name in ("git_policy.py", "archive.py"):
            shutil.copyfile(sources / "privacy" / name, staged / "privacy" / name)
        for name, value in baseline.items():
            destination = staged / "baseline" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(value)
        (staged / "baseline/manifest.json").write_text(json.dumps(sorted(baseline)) + "\n")
        if guard.is_symlink():
            raise PrivacyError(Reason.INVALID_POLICY)
        previous = Path(staging) / "previous"
        if guard.exists():
            guard.rename(previous)
        try:
            staged.rename(guard)
        except OSError:
            if previous.exists():
                previous.rename(guard)
            raise
        for name, value in wrappers.items():
            temporary = Path(staging) / name
            temporary.write_bytes(value)
            temporary.chmod(0o755)
            os.replace(temporary, hooks / name)
    print("Installed pre-commit and pre-push privacy guards; existing unrelated hooks were preserved.")


def main() -> int:
    try:
        install()
        return 0
    except PrivacyError as error:
        print("Privacy hook installation failed: " + error.reason.value, file=sys.stderr)
    except OSError:
        print("Privacy hook installation failed: local-io", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

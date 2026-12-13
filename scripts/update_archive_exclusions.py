#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep Git source-archive exclusions aligned with repository ignore policies."""

from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import sys

from privacy.git_policy import PrivacyError, Reason, git, safe_path, text

BEGIN = "# BEGIN repository privacy archive exclusions"
END = "# END repository privacy archive exclusions"
HIDDEN_ARCHIVE_RULES = (
    '".*" export-ignore',
    '"/.github" -export-ignore',
    '"/.gitattributes" -export-ignore',
    '".gitignore" -export-ignore',
    '"/.gitleaksignore" -export-ignore',
)


def archive_rules(name: str, contents: str) -> list[str]:
    base = str(PurePosixPath(name).parent)
    if base == ".":
        base = ""
    result = []
    for raw in contents.splitlines():
        # Reject unfamiliar trailing-space escapes rather than silently emitting
        # a different policy. Ordinary escaped spaces inside a pattern survive.
        line = raw.rstrip(" ")
        if line.endswith("\\") or "\0" in line:
            raise PrivacyError(Reason.INVALID_POLICY)
        if not line or line.startswith("#"):
            continue
        unignore = line.startswith("!")
        # Hidden directories already have a default archive exclusion. Keeping
        # their literal names out of the export does not weaken the ignore policy.
        if line != ".github/" and not unignore and re.fullmatch(r"\.[a-zA-Z0-9_-]+/", line):
            continue
        pattern = line[1:] if unignore else line
        pattern = pattern.removesuffix("/")
        if not pattern:
            raise PrivacyError(Reason.INVALID_POLICY)
        if pattern.startswith("/"):
            pattern = (base + "/" if base else "/") + pattern[1:]
        elif base:
            pattern = base + ("/" if "/" in pattern else "/**/") + pattern
        # Attributes do not recursively apply a directory match. Cover its
        # descendants too; explicit unignore rules restore approved sources.
        descendants = pattern + "/**" if "/" in pattern else "**/" + pattern + "/**"
        attribute = "-export-ignore" if unignore else "export-ignore"
        for candidate in dict.fromkeys((pattern, descendants)):
            result.append(json.dumps(candidate, ensure_ascii=False) + " " + attribute)
    return result


def render(root: Path) -> str:
    names = git(root, ["ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
                       ".gitignore", ":(glob)**/.gitignore"])
    rules = []
    for name in sorted({text(value) for value in names.split(b"\0") if value},
                       key=lambda value: (value.count("/"), value)):
        file = root / safe_path(name)
        if file.is_symlink() or not file.is_file():
            raise PrivacyError(Reason.INVALID_POLICY)
        rules.extend(archive_rules(name, file.read_text()))
    if not rules:
        raise PrivacyError(Reason.INVALID_POLICY)
    return BEGIN + "\n" + "\n".join((*HIDDEN_ARCHIVE_RULES, *rules)) + "\n" + END


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        root = Path(text(git(Path.cwd(), ["rev-parse", "--show-toplevel"])).strip())
        file = root / ".gitattributes"
        if file.is_symlink():
            raise PrivacyError(Reason.INVALID_POLICY)
        contents = file.read_text() if file.exists() else ""
        if contents.count(BEGIN) != contents.count(END) or contents.count(BEGIN) > 1:
            raise PrivacyError(Reason.INVALID_POLICY)
        block = render(root)
        if BEGIN in contents:
            start, tail = contents.split(BEGIN, 1)
            _, end = tail.split(END, 1)
            updated = start + block + end
        else:
            updated = contents.rstrip() + "\n\n" + block + "\n"
        if args.check:
            if updated != contents:
                print("Source archive exclusions are stale; run python3 scripts/update_archive_exclusions.py.", file=sys.stderr)
                return 1
            print("Source archive exclusions match repository ignore policies.")
        else:
            file.write_text(updated)
        return 0
    except (PrivacyError, OSError, UnicodeError):
        print("Source archive privacy failed: invalid-policy-or-io", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

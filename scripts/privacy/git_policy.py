# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Evaluate Git paths with Git's own ignore engine, including staged policies."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import enum
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

MAX_GIT_BYTES = 32 * 1024 * 1024
MAX_POLICY_BYTES = 256 * 1024
OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")


class Reason(enum.StrEnum):
    GIT_FAILED = "git-command-failed"
    INVALID_PATH = "invalid-repository-path"
    INVALID_POLICY = "invalid-ignore-policy"
    INVALID_INPUT = "invalid-input"
    RESOURCE_LIMIT = "resource-limit"
    EXCLUDED = "excluded-path"
    ARCHIVE = "invalid-archive"


class PrivacyError(Exception):
    """Fixed public reasons deliberately omit subprocess output and file contents."""

    def __init__(self, reason: Reason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def git(root: Path, args: list[str], data: bytes | None = None,
        accepted: tuple[int, ...] = (0,), isolated: bool = False) -> bytes:
    environment = os.environ.copy()
    if isolated:
        environment = {k: v for k, v in environment.items() if not k.startswith("GIT_")}
        environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], input=data, capture_output=True,
            env=environment, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PrivacyError(Reason.GIT_FAILED) from error
    if len(result.stdout) > MAX_GIT_BYTES:
        raise PrivacyError(Reason.RESOURCE_LIMIT)
    if result.returncode not in accepted:
        raise PrivacyError(Reason.GIT_FAILED)
    return result.stdout


def text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise PrivacyError(Reason.INVALID_PATH) from error


def safe_path(name: str) -> str:
    # Git paths and archive members share a repository-relative namespace.
    parts = name.split("/")
    if (not name or name.startswith("/") or "\\" in name or "\0" in name
            or (len(parts[0]) >= 2 and parts[0][1] == ":")
            or any(part in ("", ".", "..") for part in parts)
            or any(part.casefold() == ".git" for part in parts)):
        raise PrivacyError(Reason.INVALID_PATH)
    return name


def entries(root: Path, revision: str | None = None) -> list[tuple[str, str, str]]:
    if revision is None:
        raw = git(root, ["ls-files", "--stage", "-z"])
    else:
        if not OID.fullmatch(revision):
            raise PrivacyError(Reason.INVALID_INPUT)
        raw = git(root, ["ls-tree", "-rz", "--full-tree", revision])
    result = []
    for row in raw.split(b"\0"):
        if not row:
            continue
        metadata, separator, filename = row.partition(b"\t")
        fields = text(metadata).split()
        if not separator or len(fields) != 3:
            raise PrivacyError(Reason.INVALID_INPUT)
        mode, middle, last = fields
        oid = middle if revision is None else last
        if (not OID.fullmatch(oid) or mode not in ("100644", "100755", "120000", "160000")
                or (revision is None and last != "0")):
            raise PrivacyError(Reason.INVALID_INPUT)
        result.append((safe_path(text(filename)), oid, mode))
    return result


def policies(root: Path, files: list[tuple[str, str, str]],
             cache: dict[str, bytes] | None = None) -> dict[str, bytes]:
    result = {}
    for name, oid, mode in files:
        if PurePosixPath(name).name != ".gitignore":
            continue
        if mode not in ("100644", "100755"):
            raise PrivacyError(Reason.INVALID_POLICY)
        value = cache.get(oid) if cache is not None else None
        if value is None:
            value = git(root, ["cat-file", "blob", oid])
            if cache is not None:
                cache[oid] = value
        if len(value) > MAX_POLICY_BYTES or b"\0" in value:
            raise PrivacyError(Reason.INVALID_POLICY)
        result[name] = value
    return result


@contextmanager
def policy_worktree(files: dict[str, bytes]) -> Iterator[Path]:
    """Isolate ignore rules so unstaged edits cannot hide force-added files."""
    # Acquire cleanup before running Git or materializing any untrusted paths.
    with tempfile.TemporaryDirectory(prefix="repository-privacy-") as directory:
        root = Path(directory)
        git(root, ["init", "--quiet"], isolated=True)
        (root / ".git/info/exclude").write_bytes(b"")
        for name, value in files.items():
            safe_path(name)
            if (PurePosixPath(name).name != ".gitignore" or len(value) > MAX_POLICY_BYTES
                    or b"\0" in value):
                raise PrivacyError(Reason.INVALID_POLICY)
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(value)
        yield root


def policy_matches(root: Path, paths: list[str]) -> list[str]:
    if not paths:
        return []
    data = b"\0".join(safe_path(path).encode("utf-8") for path in paths) + b"\0"
    raw = git(root, ["-c", f"core.excludesFile={os.devnull}", "check-ignore",
                          "--no-index", "--stdin", "-z"], data, (0, 1), True)
    return [text(value) for value in raw.split(b"\0") if value]


def worktree_matches(root: Path, paths: list[str]) -> list[str]:
    if not paths:
        return []
    data = b"\0".join(path.encode("utf-8") for path in paths) + b"\0"
    raw = git(root, ["-c", f"core.excludesFile={os.devnull}", "check-ignore", "--no-index",
                     "--stdin", "-z", "-v"], data, (0, 1))
    fields = raw.split(b"\0")[:-1]
    if len(fields) % 4:
        raise PrivacyError(Reason.INVALID_INPUT)
    result = []
    for offset in range(0, len(fields), 4):
        source, _, pattern, path = map(text, fields[offset:offset + 4])
        if PurePosixPath(source).name == ".gitignore" and not pattern.startswith("!"):
            result.append(path)
    return result

# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Inspect archive member names without extracting untrusted release contents."""

from __future__ import annotations

from pathlib import Path
import tarfile
import zipfile

from privacy.git_policy import PrivacyError, Reason, safe_path

MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 100_000
MAX_EXPANDED_BYTES = 512 * 1024 * 1024


def archive_paths(archive: Path, strip_prefix: str, source_prefix: str) -> list[str]:
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise PrivacyError(Reason.ARCHIVE)
    if strip_prefix:
        safe_path(strip_prefix)
    if source_prefix:
        safe_path(source_prefix)
    paths = []
    seen = set()
    total = 0

    def member(name: str, size: int, directory: bool, regular: bool) -> None:
        nonlocal total
        normalized = name.removesuffix("/") if directory else name
        safe_path(normalized)
        if not regular or normalized in seen or size < 0:
            raise PrivacyError(Reason.ARCHIVE)
        seen.add(normalized)
        total += size
        if len(seen) > MAX_MEMBERS or total > MAX_EXPANDED_BYTES:
            raise PrivacyError(Reason.RESOURCE_LIMIT)
        if strip_prefix:
            if directory and normalized == strip_prefix:
                return
            if not normalized.startswith(strip_prefix + "/"):
                raise PrivacyError(Reason.ARCHIVE)
            normalized = normalized[len(strip_prefix) + 1:]
        if not directory:
            paths.append(safe_path(source_prefix + "/" + normalized if source_prefix else normalized))

    try:
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as contents:
                for item in contents.infolist():
                    mode = item.external_attr >> 16
                    kind = mode & 0o170000
                    member(item.filename, item.file_size, item.is_dir(),
                           kind in (0, 0o100000, 0o040000) and not item.flag_bits & 1)
        else:
            with tarfile.open(archive, "r:*") as contents:
                for item in contents:
                    member(item.name, item.size, item.isdir(), item.isfile() or item.isdir())
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise PrivacyError(Reason.ARCHIVE) from error
    return paths

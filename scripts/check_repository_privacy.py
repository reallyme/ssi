#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject ignored tracked paths, outgoing historical paths, and release members."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import sys

from privacy.archive import archive_paths
from privacy.git_policy import (
    OID, PrivacyError, Reason, entries, git, policies, policy_matches, policy_worktree,
    safe_path, text, worktree_matches,
)

MAX_PUSH_INPUT_BYTES = 1024 * 1024
MAX_HISTORY_POLICIES = 1024
MAX_HISTORICAL_PATHS = 1_000_000

LIVE_TRUST_LIST = "crates/trust/tsl-core/tests/fixtures/live-v6"
LIVE_TRUST_LIST_TEST = "crates/trust/tsl-core/tests/live_tsl_corpus_tests.rs"


def held_distribution_path(name: str) -> bool:
    path = name.casefold()
    return (
        path == LIVE_TRUST_LIST or path.startswith(LIVE_TRUST_LIST + "/")
        or path == LIVE_TRUST_LIST_TEST
        or (path.startswith("contexts/") and path.endswith(".jsonld"))
    )


def push_revisions(root: Path, source: bytes) -> list[str]:
    if len(source) > MAX_PUSH_INPUT_BYTES:
        raise PrivacyError(Reason.RESOURCE_LIMIT)
    revisions = set()
    for line in text(source).splitlines():
        fields = line.split()
        if len(fields) != 4:
            raise PrivacyError(Reason.INVALID_INPUT)
        _, local, _, remote = fields
        if not OID.fullmatch(local) or not OID.fullmatch(remote):
            raise PrivacyError(Reason.INVALID_INPUT)
        if set(local) == {"0"}:
            continue
        # A remote's existing ancestry is not an exception to the privacy
        # policy. Inspect every commit reachable from each proposed tip.
        revisions.update(text(git(root, ["rev-list", local])).splitlines())
    return sorted(revisions)


def run(args: argparse.Namespace) -> int:
    root = Path(text(git(Path.cwd(), ["rev-parse", "--show-toplevel"])).strip())
    indexed = entries(root)
    index_files = policies(root, indexed)
    if ".gitignore" not in index_files:
        raise PrivacyError(Reason.INVALID_POLICY)
    current = dict(index_files)
    # Current ignore additions protect local data before the policy is staged.
    for name in index_files:
        file = root / name
        if file.is_symlink():
            raise PrivacyError(Reason.INVALID_POLICY)
        if file.is_file():
            current[name] = file.read_bytes()
    with ExitStack() as stack:
        active = [stack.enter_context(policy_worktree(files)) for files in (index_files, current)]
        if args.baseline_root:
            baseline = Path(args.baseline_root)
            names = json.loads((baseline / "manifest.json").read_text())
            if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                raise PrivacyError(Reason.INVALID_POLICY)
            baseline_files = {safe_path(name): (baseline / safe_path(name)).read_bytes() for name in names}
            active.append(stack.enter_context(policy_worktree(baseline_files)))
        # The local instructions file is never publishable, even if an older
        # branch predates its ignore rule or someone adds an unignore exception.
        excluded = []

        def violations(paths: list[str]) -> set[str]:
            bad = {name for name in paths if Path(name).name.casefold() == "agents.md"}
            if args.public_source:
                bad.update(name for name in paths if held_distribution_path(name))
            for policy in active:
                bad.update(policy_matches(policy, paths))
            bad.update(worktree_matches(root, paths))
            return bad

        excluded.extend(("index", name) for name in violations([name for name, _, _ in indexed]))
        revisions = []
        history = "HEAD" if args.public_source else args.history
        if history:
            if history != "HEAD" and not OID.fullmatch(history):
                raise PrivacyError(Reason.INVALID_INPUT)
            revisions = text(git(root, ["rev-list", history])).splitlines()
        if args.pre_push:
            revisions = push_revisions(root, sys.stdin.buffer.read(MAX_PUSH_INPUT_BYTES + 1))
        # Batch paths by the exact policy present in their commits. Checking an
        # older policy against newer files would create false positives when a
        # later commit deliberately added a generated-source exception.
        buckets = {}
        origins = {}
        blobs = {}
        for revision in revisions:
            historical = entries(root, revision)
            ignore_files = policies(root, historical, blobs)
            key = tuple(sorted(ignore_files.items()))
            if key not in buckets:
                if len(buckets) >= MAX_HISTORY_POLICIES:
                    raise PrivacyError(Reason.RESOURCE_LIMIT)
                buckets[key] = {}
            for name, _, _ in historical:
                origins.setdefault(name, revision)
                buckets[key].setdefault(name, revision)
            if len(origins) > MAX_HISTORICAL_PATHS:
                raise PrivacyError(Reason.RESOURCE_LIMIT)
        if origins:
            excluded.extend((origins[name], name) for name in violations(list(origins)))
        for key, paths in buckets.items():
            with policy_worktree(dict(key)) as policy:
                excluded.extend((paths[name], name) for name in policy_matches(policy, list(paths)))
        if args.archive:
            paths = archive_paths(Path(args.archive), args.strip_prefix, args.source_prefix)
            excluded.extend(("archive", name) for name in violations(paths))
            excluded.extend(("archive", name) for name in paths if held_distribution_path(name))
        if excluded:
            excluded = sorted(set(excluded))
            print("Repository privacy rejected excluded paths:", file=sys.stderr)
            for origin, name in excluded[:100]:
                # Public CI logs must not create another exposure channel for
                # filenames that themselves contain private identifiers.
                if os.environ.get("GITHUB_ACTIONS") == "true":
                    entry = {"source": origin, "path_sha256": hashlib.sha256(name.encode()).hexdigest()}
                else:
                    entry = {"source": origin, "path": name}
                print(json.dumps(entry, ensure_ascii=True), file=sys.stderr)
            print(f"Excluded entries: {len(excluded)}. Local contents were not modified.", file=sys.stderr)
            return 1
        print(f"Repository privacy passed: {len(indexed)} indexed paths; {len(revisions)} commits.")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--history", help="Inspect complete history reachable from HEAD or a full commit OID")
    group.add_argument("--public-source", action="store_true", help="Check HEAD history for restricted distribution paths")
    group.add_argument("--pre-push", action="store_true", help="Read Git's pre-push ref records from stdin")
    group.add_argument("--archive", help="Validate a tar/zip/crate member list without extraction")
    parser.add_argument("--strip-prefix", default="")
    parser.add_argument("--source-prefix", default="")
    parser.add_argument("--baseline-root", help="Installed local policy snapshot")
    args = parser.parse_args()
    if (args.strip_prefix or args.source_prefix) and not args.archive:
        parser.error("archive prefixes require --archive")
    try:
        return run(args)
    except PrivacyError as error:
        print("Repository privacy failed: " + error.reason.value, file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        # Never echo exception text: operating-system messages may contain local
        # paths, and malformed policy JSON is not safe diagnostic material.
        del error
        print("Repository privacy failed: invalid-policy-or-io", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

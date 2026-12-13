#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

readonly initial_schema_tree="c4956d764002cc67f13f05f2c89eaa9683a79d2b"

if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
  printf '%s\n' 'Protobuf baseline selection requires complete Git history.' >&2
  exit 1
fi

if parent=$(git rev-parse --verify --quiet HEAD^) &&
  tag=$(git describe --tags --match 'reallyme-ssi-v[0-9]*' --abbrev=0 "$parent" 2>/dev/null); then
  git rev-parse --verify "${tag}^{commit}"
  exit
fi

# Before the first release tag, the root commit must carry the reviewed schema.
# Descendants are checked against that same root even if no release tag exists.
root=$(git rev-list --max-parents=0 HEAD)
if ! tree=$(git rev-parse --verify --quiet "${root}:crates/proto/proto") ||
  [ "$tree" != "$initial_schema_tree" ]; then
  printf '%s\n' 'Protobuf history does not contain the reviewed initial schema or a prior release tag.' >&2
  exit 1
fi

printf '%s\n' "$root"

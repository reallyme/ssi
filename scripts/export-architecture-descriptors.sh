#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${SCRIPT_DIR}/proto-workspace.sh"
stage_buf_workspace
stage_native_module
buf lint "${BUF_WORKSPACE}" --path "${BUF_WORKSPACE}/native/identity"
buf build "${BUF_WORKSPACE}" --as-file-descriptor-set --output -#format=json

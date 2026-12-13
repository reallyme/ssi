#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

jar="$RUNNER_TEMP/tla2tools.jar"
curl --fail --silent --show-error --location --retry 3 --max-time 60 --retry-max-time 75 \
  --output "$jar" "https://github.com/tlaplus/tlaplus/releases/download/v$TLC_VERSION/tla2tools.jar"
printf '%s  %s\n' "$TLC_JAR_SHA256" "$jar" | sha256sum --check --strict
model="conformance/formal/single-use/$TLC_MODEL"
timeout --verbose --kill-after=10s 2m java -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
  -workers 1 -metadir "$RUNNER_TEMP/tlc-states" \
  -config "$model.cfg" "$model.tla" >"$RUNNER_TEMP/tlc.log" 2>&1 || {
    status=$?
    printf '%s\n' 'Model qualification failed.' >&2
    exit "$status"
  }

#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare SD-JWT schedulers in fresh Linux containers pinned to one vCPU."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile

CORPORA = {
    "bearer": {
        "flat-4": 4,
        "flat-32": 32,
        "reverse-16": 16,
        "wide-128": 128,
        "wide-256": 256,
        "stalled-255": 255,
    },
    "wallet": {
        "holder-wide-128": 128,
        "holder-wide-256": 256,
    },
}
VERIFIERS = ("envelope", "credential")
SCHEDULERS = ("retry", "queue")
TEST = "benchmark_isolated_scheduler"
SCRIPT = Path(__file__).resolve()
MAX_RECORD_BYTES = 1024 * 1024
MEASUREMENT_FIELDS = {
    "case", "scheduler", "samples", "p50_us", "p95_us", "p99_us",
    "rss_peak_bytes", "linear_start_bytes", "linear_peak_bytes",
}


def output_of(command: list[str], env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command, env=env, text=True, capture_output=True, check=False, timeout=180
    )
    if result.returncode != 0:
        # A failed verifier can echo a signed fixture. Keep both streams private.
        raise RuntimeError(f"benchmark subprocess exited {result.returncode}")
    return result.stdout


def _unique_members(pairs: list[tuple[str, object]]) -> dict:
    record = {}
    for name, value in pairs:
        if name in record:
            raise ValueError("duplicate benchmark field")
        record[name] = value
    return record


def read_record(output: str, marker: str) -> dict:
    # The test harness may prefix the marker with the current test name.
    # Do not propagate output or decoder exceptions into the CI log.
    lines = (line.partition(marker)[2] for line in output.splitlines() if marker in line)
    payload = next(lines, None)
    if payload is None or next(lines, None) is not None or len(payload.encode()) > MAX_RECORD_BYTES:
        raise ValueError("expected one bounded benchmark record")
    try:
        record = json.loads(payload, object_pairs_hook=_unique_members)
    except (ValueError, RecursionError):
        raise ValueError("invalid benchmark record") from None
    if not isinstance(record, dict):
        raise ValueError("expected a benchmark object")
    return record


def _positive_integer(value: object) -> bool:
    # Python booleans are integers but never legitimate byte or sample counts.
    return type(value) is int and 0 < value < 2**64


def _positive_time(value: object) -> bool:
    return _positive_integer(value) or (
        type(value) is float and math.isfinite(value) and value > 0
    )


def worker(args: list[str]) -> None:
    runtime, verifier, case, scheduler = args
    env = dict(os.environ, SD_JWT_BENCH_CASE=case)
    if scheduler == "fixture":
        env["SD_JWT_BENCH_MODE"] = "fixture"
        command = [f"/native/{verifier}", TEST, "--ignored", "--nocapture", "--test-threads=1"]
        print(output_of(command, env), end="")
        return
    env.update(
        SD_JWT_BENCH_MODE="measure",
        SD_JWT_BENCH_SCHEDULER=scheduler,
        SD_JWT_BENCH_INPUT=Path(f"/fixtures/{verifier}/{case}").read_text(encoding="utf-8"),
    )
    if runtime == "native":
        command = [f"/native/{verifier}", TEST, "--ignored", "--nocapture", "--test-threads=1"]
    else:
        command = ["node", f"/wasm/{verifier}/run.cjs"]
    print(output_of(command, env), end="")


def prepare_wasm(raw: Path, destination: Path) -> None:
    env = dict(
        os.environ,
        TMPDIR=str(destination),
        SD_JWT_BENCH_MODE="prepare",
        WASM_BINDGEN_KEEP_TEST_BUILD="1",
    )
    command = ["wasm-bindgen-test-runner", str(raw), TEST, "--include-ignored", "--nocapture"]
    if "test result: ok. 1 passed;" not in output_of(command, env):
        raise RuntimeError(f"the Wasm benchmark test did not run for {raw}")
    generated = list(destination.glob("*/run.cjs"))
    if len(generated) != 1:
        raise RuntimeError(f"expected one Node shim under {destination}")
    for entry in generated[0].parent.iterdir():
        entry.rename(destination / entry.name)
    generated[0].parent.rmdir()


def container(args: argparse.Namespace, scratch: Path, runtime: str, verifier: str,
              case: str, scheduler: str) -> str:
    image = args.native_image if runtime == "native" else args.node_image
    command = [
        "docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--read-only", "--cpuset-cpus", str(args.cpu), "--memory", "512m",
        "--mount", f"type=bind,source={SCRIPT},target=/runner.py,readonly",
        "--mount", f"type=bind,source={args.native_dir},target=/native,readonly",
        "--mount", f"type=bind,source={scratch / 'wasm'},target=/wasm,readonly",
        "--mount", f"type=bind,source={scratch / 'fixtures'},target=/fixtures,readonly",
        "--entrypoint", "python3", image,
        "-B", "/runner.py", "_worker", runtime, verifier, case, scheduler,
    ]
    return output_of(command)


def validate_measurement(result: dict, runtime: str, case: str, scheduler: str) -> None:
    # Only reviewed scalar fields may be copied into the public report.
    if result.keys() != MEASUREMENT_FIELDS:
        raise ValueError("unexpected benchmark fields")
    if result.get("case") != case or result.get("scheduler") != scheduler:
        raise ValueError("benchmark result does not match requested case and scheduler")
    times = [result.get(key) for key in ("p50_us", "p95_us", "p99_us")]
    if not all(map(_positive_time, times)) or times != sorted(times):
        raise ValueError("invalid latency percentiles")
    if type(result["samples"]) is not int or result["samples"] != 2048:
        raise ValueError("expected 2048 latency samples")
    rss = result.get("rss_peak_bytes")
    if not _positive_integer(rss):
        raise ValueError("Linux did not report a positive process RSS peak")
    start = result.get("linear_start_bytes")
    peak = result.get("linear_peak_bytes")
    if runtime == "wasm":
        if not _positive_integer(start) or not _positive_integer(peak) or start > peak:
            raise ValueError("Wasm linear memory was not measured")
    elif start is not None or peak is not None:
        raise ValueError("unexpected linear memory figures in native runner")


def run(args: argparse.Namespace, scratch: Path) -> dict:
    (scratch / "wasm").mkdir()
    (scratch / "fixtures").mkdir()
    fixtures = []
    cases = CORPORA[args.corpus]
    for verifier in VERIFIERS:
        generated = scratch / "wasm" / verifier
        generated.mkdir()
        prepare_wasm(args.wasm_dir / f"{verifier}.wasm", generated)
        fixture_dir = scratch / "fixtures" / verifier
        fixture_dir.mkdir()
        for case, count in cases.items():
            output = container(args, scratch, "native", verifier, case, "fixture")
            fixture = read_record(output, "SD_JWT_FIXTURE ")
            compact = fixture.get("compact")
            if (fixture.keys() != {"case", "compact"} or fixture.get("case") != case
                    or not isinstance(compact, str)
                    or compact.count("~") != count + 1):
                raise ValueError(f"invalid signed fixture for {verifier} {case}")
            final_segment = compact.rsplit("~", 1)[-1]
            if args.corpus == "wallet":
                parts = final_segment.split(".")
                if len(parts) != 3 or not all(parts):
                    raise ValueError(f"missing compact key-binding JWT for {verifier} {case}")
            elif final_segment:
                raise ValueError(f"expected a bearer fixture for {verifier} {case}")
            encoded = compact.encode("utf-8")
            (fixture_dir / case).write_bytes(encoded)
            fixtures.append({
                "verifier": verifier,
                "case": case,
                "disclosures": count,
                "compact_bytes": len(encoded),
                "sha256": hashlib.sha256(encoded).hexdigest(),
            })

    rows = []
    for repetition in range(args.repetitions):
        schedulers = SCHEDULERS if repetition % 2 == 0 else tuple(reversed(SCHEDULERS))
        for runtime in ("native", "wasm"):
            for verifier in VERIFIERS:
                for case in cases:
                    for scheduler in schedulers:
                        output = container(args, scratch, runtime, verifier, case, scheduler)
                        result = read_record(output, "SD_JWT_RESULT ")
                        validate_measurement(result, runtime, case, scheduler)
                        result.update(runtime=runtime, verifier=verifier, repetition=repetition + 1)
                        rows.append(result)
                        print(json.dumps(result, separators=(",", ":")), flush=True)

    return {
        "cpu": args.cpu,
        "corpus": args.corpus,
        "native_image": args.native_image,
        "node_image": args.node_image,
        "fixtures": fixtures,
        "rows": rows,
    }


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "_worker":
        worker(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-dir", required=True, type=Path)
    parser.add_argument("--wasm-dir", required=True, type=Path)
    parser.add_argument("--native-image", required=True)
    parser.add_argument("--node-image", default="node:26-bookworm")
    parser.add_argument("--cpu", required=True, type=int)
    parser.add_argument("--corpus", choices=tuple(CORPORA), default="bearer")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.cpu < 0 or not 1 <= args.repetitions <= 10:
        parser.error("expected a nonnegative CPU index and 1 to 10 repetitions")
    if args.output.exists():
        parser.error("output must be a new file")
    args.native_dir = args.native_dir.resolve(strict=True)
    args.wasm_dir = args.wasm_dir.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="sd-jwt-bench-", dir=args.output.parent) as path:
        report = run(args, Path(path).resolve())
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()

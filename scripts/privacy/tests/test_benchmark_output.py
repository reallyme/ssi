# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""A failed verifier or malformed benchmark must not publish a signed fixture."""

import subprocess
import unittest
from unittest.mock import patch

from scripts import benchmark_sd_jwt_queue as queue


class BenchmarkOutputTests(unittest.TestCase):
    def test_failed_command_keeps_both_streams_private(self) -> None:
        failed = subprocess.CompletedProcess(["verify"], 1, "private-token", "private-error")
        with patch.object(subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(RuntimeError, "^benchmark subprocess exited 1$"):
                queue.output_of(["verify"])

    def test_record_rejects_duplicate_members_and_ambiguous_output(self) -> None:
        marker = "SD_JWT_FIXTURE "
        record = marker + '{"case":"flat-4","compact":"private-token"}'
        self.assertEqual(queue.read_record("test verify ... " + record, marker)["case"], "flat-4")
        for output in [
            "private-token", record + "\n" + record, marker + "private-token",
            marker + r'{"compact":"private-token","comp\u0061ct":"other"}',
            marker + "[" * 4096 + "]" * 4096,
            marker + " " * queue.MAX_RECORD_BYTES + "{}",
        ]:
            with self.assertRaises(ValueError) as failure:
                queue.read_record(output, marker)
            self.assertNotIn("private", str(failure.exception))

    def test_only_reviewed_measurements_enter_reports(self) -> None:
        row = {
            "case": "flat-4", "scheduler": "queue", "samples": 2048,
            "p50_us": 1.5, "p95_us": 2, "p99_us": 3, "rss_peak_bytes": 100,
            "linear_start_bytes": None, "linear_peak_bytes": None,
        }
        queue.validate_measurement(row, "native", "flat-4", "queue")
        wasm = dict(row, linear_start_bytes=10, linear_peak_bytes=12)
        queue.validate_measurement(wasm, "wasm", "flat-4", "queue")
        for changed in [
            {"compact": "private-token"}, {"p95_us": "private-token"}, {"samples": 2048.0},
            {"p50_us": True}, {"p99_us": float("inf")}, {"rss_peak_bytes": False},
            {"p95_us": 10}, {"p99_us": 10**400}, {"linear_start_bytes": 13},
            {"linear_peak_bytes": True}, {"linear_start_bytes": False},
        ]:
            with self.assertRaises(ValueError) as failure:
                queue.validate_measurement({**wasm, **changed}, "wasm", "flat-4", "queue")
            self.assertNotIn("private", str(failure.exception))

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
import io
import json
import re
import runpy
import unittest
from pathlib import Path


tools = Path(__file__).resolve().parents[1]
checker = runpy.run_path(str(tools / "check-engine.py"))
pins = json.loads((tools / "dependency-pins.json").read_text(encoding="utf-8"))
module = pins["go_modules"]["module"]
version = pins["xray"]["stealth_build"]


class EngineTests(unittest.TestCase):
    def test_both_patched_tests_and_package_must_pass(self):
        events = [
            {"Package": module, "Action": "pass", "Test": name}
            for name in ("TestStealthSessionsFollowEachOther", "TestStampedRelayLifecycle")
        ] + [{"Package": module, "Action": "pass"}]

        def verify(rows):
            checker["check_tests"](map(json.dumps, rows), module)

        verify(events)
        for index, event in enumerate(events):
            for replacement in ([], [dict(event, Action="skip")], [dict(event, Action="fail")],
                                [dict(event, Package="other")], [event, event]):
                with self.assertRaises(ValueError):
                    verify(events[:index] + replacement + events[index + 1:])

    def test_native_version_must_match_the_pin(self):
        def verify(info):
            checker["check_info"](io.StringIO(json.dumps(info)), version)

        info = {"engine": "fuzeengine"}
        verify(dict(info, xray=version))
        for invalid in (info, dict(info, xray=None), dict(info, xray="0.0.0")):
            with self.assertRaises(ValueError):
                verify(invalid)

    def test_runner_advertises_the_version_checked_in_the_binary(self):
        source = (tools.parent / "macos/Runner/VPN/WireGuardChannel.swift").read_text(encoding="utf-8")
        versions = re.findall(r'^\s*static let stealthEngineVersion\s*=\s*"([^"]+)"', source, re.MULTILINE)
        self.assertEqual(versions, [version])


if __name__ == "__main__":
    unittest.main()

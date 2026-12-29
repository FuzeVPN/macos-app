#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run from tools/build-engine.sh --with-patched-sources, without a build."""

import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


check_sources = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check-engine.py"))["check_sources"]


class EngineSourceTests(unittest.TestCase):
    def test_selected_sources(self):
        check_sources(None, os.environ["FUZE_XRAY_SOURCE"])

    def test_missing_build_tag(self):
        flags = os.environ["GOFLAGS"].replace("-tags=fuzevpn_xray_patched", "")
        with patch.dict(os.environ, GOFLAGS=flags), self.assertRaisesRegex(ValueError, "build tag"):
            check_sources(None, os.environ["FUZE_XRAY_SOURCE"])

    def test_missing_replacement(self):
        flags = "-mod=readonly -tags=fuzevpn_xray_patched"
        with patch.dict(os.environ, GOFLAGS=flags), self.assertRaisesRegex(ValueError, "replacement"):
            check_sources(None, os.environ["FUZE_XRAY_SOURCE"])


if __name__ == "__main__":
    unittest.main()

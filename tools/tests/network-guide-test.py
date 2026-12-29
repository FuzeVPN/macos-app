#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the stage identifiers in the guide independently of its wording."""

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
START = "<!-- unreported-stages -->"
END = "<!-- /unreported-stages -->"


def stages(markdown):
    if markdown.count(START) != 1 or markdown.count(END) != 1:
        raise ValueError("Expected one unreported-stages span")
    _, _, text = markdown.partition(START)
    span, closing, _ = text.partition(END)
    if not closing:
        raise ValueError("Unclosed unreported-stages span")
    return re.findall(r"`([^`]+)`", span)


class NetworkGuideTests(unittest.TestCase):
    def test_documented_stages_match_the_native_contract(self):
        markdown = (ROOT / "docs/network-protection.md").read_text(encoding="utf-8")
        contract = json.loads((ROOT / "test/fixtures/native_channel_contract.json").read_text(encoding="utf-8"))
        expected = contract["macos"]["unreportedAmneziaWgStages"]
        self.assertTrue(expected)
        self.assertCountEqual(stages(markdown), expected)

    def test_rewording_preserves_the_list(self):
        text = f"An example {START}`a` or `b`{END}. Another stage `c`."
        self.assertEqual(stages(text.replace("An example", "Other wording")), ["a", "b"])
        self.assertNotEqual(stages(text.replace("`b`", "`d`")), ["a", "b"])
        for invalid in ("", text + text, END + START):
            with self.assertRaises(ValueError):
                stages(invalid)


if __name__ == "__main__":
    unittest.main()

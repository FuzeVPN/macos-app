#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for the Go engine notice collector, without Go or a network."""

import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = ROOT / "tools" / "engine-notices.py"
gnu_terms = runpy.run_path(str(COLLECTOR))["gnu_terms"]


class GnuTermsTest(unittest.TestCase):
    def test_short_identifiers(self):
        for token, term in (("gpl-3.0-only", ("gpl", "3")), ("gPl-2.0-Or-Later", ("gpl", "2")),
                            ("AgPl-V3", ("agpl", "3")), ("LgPlv2.1", ("lgpl", "2.1")),
                            ("Affero GPL v3", ("agpl", "3"))):
            for licence in (False, True):
                with self.subTest(token=token, licence=licence):
                    self.assertEqual(gnu_terms("SPDX-License-Identifier: " + token, licence), {term})
        self.assertEqual(gnu_terms("gplanet logpl xAgPl testLgPl3", False), set())

    def test_multiple_names_and_versions(self):
        text = ("GNU Lesser General Public License version 3.0\n"
                "GNU Affero General Public License v3.0 is required for subproject.\n"
                "LGPL-3.0-or-later")
        for licence in (False, True):
            self.assertEqual(gnu_terms(text, licence), {("lgpl", "3"), ("agpl", "3")})
        self.assertEqual(gnu_terms("LGPL-3.0 OR GNU Lesser General Public License v2.1", True),
                         {("lgpl", "2.1"), ("lgpl", "3")})
        self.assertEqual(gnu_terms("GNU General Public License OR GNU Affero General Public License v3", True),
                         {("gpl", None), ("agpl", "3")})

    def test_secondary_references_do_not_hide_adjacent_declarations(self):
        mpl = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertEqual(gnu_terms(mpl, True), set())
        self.assertEqual(gnu_terms(mpl + "\nSPDX-License-Identifier: lgpl-3.0-only", True), {("lgpl", "3")})
        gpl = (ROOT / "licenses" / "GPL-3.0.txt").read_text(encoding="utf-8")
        self.assertEqual(gnu_terms(gpl, True), {("gpl", "3"), ("gpl", None)})
        self.assertEqual(gnu_terms(gpl + "\nOther code uses the GNU Affero General Public License v3.", True),
                         {("gpl", "3"), ("gpl", None), ("agpl", "3")})

    def test_collector_stops_on_an_unreviewed_module_or_source_file(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            module = path / "module"
            module.mkdir()
            name = "example.org/package"
            package = {"ImportPath": name, "Dir": str(module), "GoFiles": ["example.go"],
                       "Module": {"Path": name, "Version": "v1.0.0", "Dir": str(module)}}
            (path / "deps.json").write_text(json.dumps(package), encoding="utf-8")
            (path / "review.json").write_text("{}", encoding="utf-8")
            (path / "intro").write_text("Test notices\n", encoding="utf-8")
            arguments = [sys.executable, "-I", "-B", COLLECTOR, "--root", ROOT, "--review", path / "review.json",
                         "--go-license", ROOT / "LICENSE", "--go-version", "test", "--intro", path / "intro",
                         "--output", path / "out", path / "deps.json"]
            for licence, comment, problem in (
                ("MIT", "MIT", None),
                ("gpl-3.0-only", "MIT", "carries the GNU GPL or AGPL"),
                ("LGPLv3\nThis component requires GNU Affero General Public License v3", "MIT",
                 "carries the GNU LGPL with another GNU licence"),
                ("MIT", "LgPl-2.1-OnLy", "linked files name a GNU licence"),
            ):
                with self.subTest(licence=licence, comment=comment):
                    (module / "LICENSE").write_text(licence, encoding="utf-8")
                    (module / "example.go").write_text("// SPDX-License-Identifier: %s\npackage example\n" % comment,
                                                       encoding="utf-8")
                    result = subprocess.run(arguments, capture_output=True, text=True)
                    if problem:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(problem, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(name, (path / "out").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the patched engine's sources, Go test events and library metadata."""

import json
from pathlib import Path
import subprocess
import sys


def check_sources(_stream, xray):
    tools = Path(__file__).resolve().parent
    pins = json.loads((tools / "dependency-pins.json").read_text(encoding="utf-8"))
    engine = pins["go_modules"]
    package = json.loads(subprocess.check_output(["go", "list", "-buildvcs=false", "-json", "."]))
    if (package["ImportPath"] != engine["module"]
            or Path(package["Dir"]).resolve() != (tools.parent / engine["directory"]).resolve()):
        raise ValueError("the engine must be analysed from the checkout")
    files = package["GoFiles"]
    if "xray_patched.go" not in files or "xray_unpatched.go" in files:
        raise ValueError("the patched Xray build tag is missing")
    module = json.loads(subprocess.check_output(["go", "list", "-m", "-json", pins["xray"]["module"]]))
    replacement = module.get("Replace", {}).get("Dir")
    if (module["Version"] != pins["xray"]["version"] or not replacement
            or Path(replacement).resolve() != Path(xray).resolve()):
        raise ValueError("the verified Xray replacement is missing")


def check_tests(lines, module):
    results = {
        "TestStealthSessionsFollowEachOther": [],
        "TestStampedRelayLifecycle": [],
        None: [],  # Package result, so truncated logs cannot pass.
    }
    for line in lines:
        event = json.loads(line)
        name = event.get("Test")
        action = event["Action"]
        if (event.get("Package") == module and name in results
                and action in ("pass", "fail", "skip")):
            results[name].append(action)
    for name, result in results.items():
        if result != ["pass"]:
            raise ValueError(f"{name or module} must pass once, got {result}")


def check_info(stream, version):
    info = json.load(stream)
    if not version or info.get("engine") != "fuzeengine" or info.get("xray") != version:
        raise ValueError(f"linked engine did not report Xray {version}: {info}")


if __name__ == "__main__":
    _, mode, expected = sys.argv
    try:
        {"sources": check_sources, "tests": check_tests, "info": check_info}[mode](sys.stdin, expected)
    except ValueError as error:
        sys.exit(str(error))

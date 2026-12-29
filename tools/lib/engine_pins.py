#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the Go module graph and the complete set of Xray patch outputs."""

import hashlib
import json
import pathlib
import re
import subprocess
import sys


def require(condition, message):
    if not condition:
        sys.exit("error: " + message)


def check_sums(requirements):
    sums = {}
    for line in pathlib.Path("go.sum").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        fields = line.split()
        require(len(fields) == 3, "malformed go.sum entry")
        name, version, digest = fields
        key = (name, version)
        require(re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", digest), f"invalid go.sum hash for {name} {version}")
        require(sums.setdefault(key, digest) == digest, f"conflicting go.sum hashes for {name} {version}")
    for requirement in requirements:
        name, version = requirement["Path"], requirement["Version"]
        for item in (version, version + "/go.mod"):
            require((name, item) in sums, f"go.sum lacks {name} {item}")


def check_modules(pins, go):
    modules = pins["go_modules"]
    info = json.loads(subprocess.check_output([go, "mod", "edit", "-json"]))
    require(info["Module"]["Path"] == modules["module"], "unexpected engine module")
    # A local replacement keeps the required version but substitutes files
    # outside the cache key. The only replacement belongs to the verified
    # Xray stage and is applied later, to a disposable copy of go.mod.
    require(not info.get("Replace"), "unexpected replacement in the engine go.mod")
    check_sums(info["Require"])
    direct = {item["Path"]: item["Version"] for item in info["Require"] if not item.get("Indirect")}
    require(direct and direct == modules["require"], "go.mod differs from go_modules.require")
    require(direct.get(pins["xray"]["module"]) == pins["xray"]["version"], "unexpected Xray version")
    indirect = {item["Path"]: item["Version"] for item in info["Require"] if item.get("Indirect")}
    for module, version in modules["indirect"].items():
        require(indirect.get(module) == version, "unexpected indirect requirement " + module)
    for module, version in sorted({**direct, **modules["indirect"]}.items()):
        print(module, version)


def check_patch(pins, root, source):
    patch = pins["xray"]
    expected = patch["patched_files_sha256"]
    stats = subprocess.check_output(
        ["git", "apply", "--numstat", "-z", "--unidiff-zero", str(root / patch["patch"])],
        cwd=root,
    )
    paths = {row.split(b"\t", 2)[2].decode("utf-8") for row in stats.split(b"\0") if row}
    require(paths and paths == set(expected), "Xray patch paths differ from patched_files_sha256")
    for name in paths:
        parts = name.split("/")
        require(not any(p in {"", ".", ".."} for p in parts), "invalid Xray patch path")
        require(re.fullmatch(r"[a-f0-9]{64}", expected[name]), "invalid Xray digest for " + name)
        if source is not None:
            path = source / name
            require(not path.is_symlink() and path.is_file(), "missing patched Xray file " + name)
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            require(actual == expected[name], "patched Xray file %s has SHA-256 %s, pinned %s"
                    % (name, actual, expected[name]))


if __name__ == "__main__":
    manifest = pathlib.Path(sys.argv[1])
    data = json.loads(manifest.read_text(encoding="utf-8"))
    stage = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else None
    check_patch(data, manifest.parent.parent, stage)
    if stage is None:
        check_modules(data, sys.argv[2])

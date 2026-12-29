#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the complete native cache and stage one generation for Xcode.

The calling build script holds the native output lock throughout. Release
material is taken from the same directory as the libraries Xcode links.
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


def digest(path):
    if not path.is_file() or path.is_symlink() or not path.stat().st_size:
        raise ValueError(f"missing or empty {path}")
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def header_digest(tree):
    # Include the per-architecture headers selected by generated wrappers.
    # The engine owns its own header and can be rebuilt separately.
    for name in ("openssl/ssl.h", "openssl/configuration.h", "asio.hpp", "fmt/format.h", "lz4.h", "xxhash.h"):
        digest(tree / "include" / name)
    sha = hashlib.sha256()
    for folder in ("include", "include-arch"):
        for path in sorted((tree / folder).rglob("*")):
            if path == tree / "include/fuzeengine.h" or path.is_dir():
                continue
            sha.update(f"{digest(path)}  {path.relative_to(tree)}\n".encode())
    return sha.hexdigest()


def copy_file(source, destination):
    destination.parent.mkdir(exist_ok=True, parents=True)
    staging = destination.with_suffix(".partial")
    shutil.copyfile(source, staging)
    staging.replace(destination)


def process(args):
    engine = args.engine_notices is not None
    root = args.root
    marker = Path("lib") / (".fuzeengine.stamp" if engine else ".openvpn-deps.stamp")
    stamp = root / marker
    old = "" if args.write else stamp.read_text(encoding="utf-8")
    if not args.write and not old.startswith(f"inputs={args.inputs}\n"):
        return False
    archs = args.archs.split()
    if not args.write and not engine:
        # A universal OpenVPN cache may also serve a thin build.
        built = [line[6:].split() for line in old.splitlines() if line.startswith("archs=")]
        if len(built) != 1 or not set(archs) <= set(built[0]) <= {"arm64", "x86_64"}:
            return False
        archs = built[0]
    lines = [f"inputs={args.inputs}", "archs=" + " ".join(archs)]
    files = {}
    if engine:
        libraries = ["fuzeengine"]
        files[Path("include/fuzeengine.h")] = root / "include/fuzeengine.h"
        for name in ("fuzeengine-NOTICES.txt", "GPL-3.0.txt", "Xray-core-FuzeVPN.patch"):
            files[Path("notices/fuzeengine") / name] = args.engine_notices / name
    else:
        # A separate signing job has only the material frozen from this stamp.
        lines.append("vcpkg_tool=" + args.vcpkg_tool)
        libraries = ["ssl", "crypto", "lz4", "fmt"]
        if (root / "lib/libxxhash.a").exists():
            libraries.append("xxhash")
        for port in ("openssl", "asio", "lz4", "fmt", "xxhash"):
            path = Path("notices") / (port + "-copyright.txt")
            files[path] = root / path
        fingerprint = header_digest(root)
        lines.append("sha256.headers=" + fingerprint)
    for library in libraries:
        path = Path("lib") / ("lib" + library + ".a")
        subprocess.run(["lipo", root / path, "-verify_arch", *archs], check=True)
        files[path] = root / path
    for path, source in files.items():
        lines.append(f"sha256.{path.name}={digest(source)}")
    content = "\n".join(lines) + "\n"
    if args.write:
        staging = stamp.with_suffix(".partial")
        staging.write_text(content, encoding="utf-8")
        staging.replace(stamp)
    elif old != content:
        return False
    if args.xcode:
        target = Path(args.xcode)
        owner = target / ".fuzevpn-native-output"
        identity = json.dumps([str(Path(__file__).resolve().parents[2]), str(target.resolve())]) + "\n"
        if (target.is_symlink() or owner.is_symlink() or not owner.is_file()
                or owner.read_text() != identity):
            raise ValueError(f"unowned Xcode staging directory: {target}")
        if target.resolve() == root.resolve():
            raise ValueError("the Xcode staging directory must be separate from the shared cache")
        # A failed publication must never leave a valid-looking stamp.
        (target / marker).unlink(missing_ok=True)
        for path, source in files.items():
            copy_file(source, target / path)
        if not engine:
            # Keep the engine's header separate, even when replacing every
            # OpenVPN header including ones removed by a dependency update.
            headers = target / "OpenVPN"
            if headers.exists():
                shutil.rmtree(headers)
            for folder in ("include", "include-arch"):
                if (root / folder).exists():
                    shutil.copytree(root / folder, headers / folder, ignore=shutil.ignore_patterns("fuzeengine.h"))
            if header_digest(headers) != fingerprint:
                raise ValueError("Xcode OpenVPN headers differ from the native cache")
        copy_file(stamp, target / marker)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("inputs")
    parser.add_argument("archs")
    component = parser.add_mutually_exclusive_group(required=True)
    component.add_argument("--engine-notices", type=Path)
    component.add_argument("--vcpkg-tool", choices=("source", "prebuilt"))
    parser.add_argument("--xcode")
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    try:
        valid = process(options)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        if options.write:
            sys.exit(f"cannot publish native outputs: {error}")
        valid = False
    sys.exit(0 if valid else 1)

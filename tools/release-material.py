#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Freeze the notices next to a build and verify them before distribution.

The signing job and a resumed notarization must use the material of the
original build. Neither may reconstruct it from a later build/ directory.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import zipfile
import zlib


ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / "tools/dependency-pins.json").read_text(encoding="utf-8"))
CORE = "third_party/openvpn3-core"
ARCHIVE = "OpenVPN3-corresponding-source.zip"
FLUTTER = "Contents/Frameworks/App.framework/Resources/flutter_assets/NOTICES.Z"


def sources(native, openvpn):
    """The complete list, without globs or fallbacks to other builds."""
    engine = native / "notices/fuzeengine"
    files = {
        "LICENSE-MPL-2.0.txt": ROOT / "LICENSE",
        "LICENSING.md": ROOT / "LICENSING.md",
        "THIRD_PARTY_NOTICES.md": ROOT / "THIRD_PARTY_NOTICES.md",
        "Flutter-BSD-3-Clause.txt": ROOT / "licenses/Flutter-BSD-3-Clause.txt",
        "GPL-3.0.txt": ROOT / "licenses/GPL-3.0.txt",
        "Archivo-OFL.txt": ROOT / "assets/fonts/Archivo-OFL.txt",
        "Flags-NOTICE.md": ROOT / "third_party/flags/NOTICE.md",
        "tray_manager-LICENSE.txt": ROOT / "third_party/tray_manager/LICENSE",
        "tray_manager-FUZEVPN-PATCHES.md": ROOT / "third_party/tray_manager/FUZEVPN-PATCHES.md",
        "fuzeengine/fuzeengine-NOTICES.txt": engine / "fuzeengine-NOTICES.txt",
        "fuzeengine/GPL-3.0.txt": engine / "GPL-3.0.txt",
        "fuzeengine/Xray-core-FuzeVPN.patch": engine / "Xray-core-FuzeVPN.patch",
    }
    if openvpn:
        files.update({
            "OpenVPN3-LICENSE.md": ROOT / CORE / "LICENSE.md",
            "OpenVPN3-MPL-2.0.txt": ROOT / CORE / "LICENSES/MPL-2.0.txt",
            "OpenVPN3-version.txt": ROOT / CORE / "FUZEVPN-PINNED-VERSION.txt",
        })
        for port in ("openssl", "asio", "lz4", "fmt", "xxhash"):
            name = port + "-copyright.txt"
            files[name] = native / "notices" / name
    return files


def digest(path):
    if not path.is_file() or path.is_symlink() or not path.stat().st_size:
        raise ValueError(f"missing or empty {path}")
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def verify_native(native, inputs, hashes, openvpn):
    """Compare the copies in Licenses to the stamps of the linked libraries."""
    vcpkg_tool = None
    for engine in ("fuzeengine", "openvpn-deps") if openvpn else ("fuzeengine",):
        stamp = native / "lib" / ("." + engine + ".stamp")
        lines = stamp.read_text(encoding="utf-8").splitlines()
        archs = [line[6:].split() for line in lines if line.startswith("archs=")]
        if len(archs) != 1 or sorted(archs[0]) != sorted(PINS["macos"]["archs"]):
            raise ValueError(f"unexpected architectures in {stamp}")
        folder = native / "notices"
        if engine == "fuzeengine":
            folder /= "fuzeengine"
        else:
            modes = [line.partition("=")[2] for line in lines if line.startswith("vcpkg_tool=")]
            if len(modes) != 1 or modes[0] not in ("source", "prebuilt"):
                raise ValueError(f"missing or invalid vcpkg tool mode in {stamp}")
            vcpkg_tool = modes[0]
        for name, path in inputs.items():
            if path.parent == folder:
                prefix = "sha256." + path.name + "="
                expected = [line[len(prefix):] for line in lines if line.startswith(prefix)]
                if expected != [hashes.get(name)]:
                    raise ValueError(f"{name} differs from {stamp}")
    return vcpkg_tool


def check_archive(archive, revision):
    # export-ignore and export-subst can change an otherwise valid ZIP,
    # including via .git/info/attributes. Compare to the commit itself on
    # both the build and the signing Mac, independent of the working tree.
    prefix = "openvpn3-core/"
    expected = {prefix: None}
    tree = git("ls-tree", "-r", "-t", "-z", revision + ":" + CORE, binary=True)
    for row in tree.split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        _, kind, oid = meta.split()
        name = prefix + path.decode("utf-8")
        if kind == b"tree":
            expected[name + "/"] = None
        elif kind == b"blob":
            expected[name] = oid.decode("ascii")
        else:
            raise ValueError(f"{name} cannot be included as source")

    with zipfile.ZipFile(archive) as source:
        if source.comment != revision.encode("ascii"):
            raise ValueError(f"{archive} does not name the build commit")
        for item in source.infolist():
            if item.filename not in expected:
                raise ValueError(f"unexpected or duplicate path in {archive}: {item.filename}")
            oid = expected.pop(item.filename)
            if oid is None:
                # Reading every member also verifies the ZIP headers and CRCs.
                if item.file_size or source.read(item):
                    raise ValueError(f"nonempty directory entry in {archive}: {item.filename}")
                continue
            # Git hashes the object type and length as well as the bytes.
            algorithm = "sha1" if len(oid) == 40 else "sha256"
            blob = hashlib.new(algorithm, f"blob {item.file_size}\0".encode("ascii"))
            with source.open(item) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    blob.update(chunk)
            if blob.hexdigest() != oid:
                raise ValueError(f"source differs from the commit: {item.filename}")
        if expected:
            raise ValueError(f"missing committed source in {archive}: {next(iter(expected))}")
        for name in ("LICENSE.md", "FUZEVPN-PINNED-VERSION.txt"):
            if not source.getinfo(prefix + name).file_size:
                raise ValueError(f"{archive} lacks {name}")


def git(*args, binary=False):
    data = subprocess.check_output(["git", "--no-replace-objects", "-C", str(ROOT), *args],
                                   env={**os.environ, "TZ": "UTC", "GIT_ATTR_NOSYSTEM": "1"})
    return data if binary else data.decode("utf-8").strip()


def run(options):
    output = options.directory.resolve()
    app = output / (PINS["macos"]["app_name"] + ".app")
    licenses = output / "Licenses"
    manifest = output / "release-material.json"
    with (app / "Contents/Info.plist").open("rb") as stream:
        info = plistlib.load(stream)
    revision = info["FuzeBuildRevision"]
    if revision == "unversioned":
        if not options.development:
            raise ValueError("a distributed build needs a Git revision")
    elif revision != git("rev-parse", "HEAD"):
        raise ValueError("the checkout is not the build revision " + revision)
    if options.record:
        licenses.mkdir()
    if licenses.is_symlink() or not licenses.is_dir():
        raise ValueError(f"missing build notices in {licenses}")

    def problem(message):
        if not options.development:
            raise ValueError(message)
        print("warning: missing third-party notice: " + message, file=sys.stderr)

    # No live dependency cache is read on a verification.
    inputs = sources(options.native, not options.no_openvpn)
    hashes = {}
    for name, path in inputs.items():
        item = licenses / name
        if options.record:
            if not path.is_file() or not path.stat().st_size:
                problem(f"missing or empty {path}")
                continue
            item.parent.mkdir(exist_ok=True)
            shutil.copyfile(path, item)
        hashes[name] = digest(item)
    if options.record:
        vcpkg_tool = verify_native(options.native, inputs, hashes, not options.no_openvpn)
    else:
        saved = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(saved, dict):
            raise ValueError("invalid release-material.json")
        vcpkg_tool = saved.get("vcpkg_tool")
    if not options.development and vcpkg_tool != "source":
        raise ValueError("distribution requires a vcpkg tool built from source")
    for name, reference in (
        ("fuzeengine/Xray-core-FuzeVPN.patch", ROOT / PINS["xray"]["patch"]),
        ("fuzeengine/GPL-3.0.txt", ROOT / "licenses/GPL-3.0.txt"),
    ):
        if name in hashes and hashes[name] != digest(reference):
            problem(f"{name} differs from {reference}")

    if not options.no_openvpn:
        archive = licenses / ARCHIVE
        if options.record:
            if revision == "unversioned" or git("status", "--porcelain", "--", CORE):
                problem("the OpenVPN 3 Core source differs from the commit or is unversioned")
            else:
                # Archiving a commit from this directory limits the ZIP to the
                # Core and uses the commit date, ID and repository attributes.
                # A detached tree object would use the current time instead.
                git("-C", CORE, "-c", "core.attributesFile=" + os.devnull,
                    "-c", "core.autocrlf=false", "-c", "core.eol=lf",
                    "archive", "--format=zip", "--prefix=openvpn3-core/",
                    "--output=" + str(archive), revision)
        if archive.exists() or not options.development:
            hashes[ARCHIVE] = digest(archive)
            check_archive(archive, revision)

    for item in licenses.rglob("*"):
        relative = item.relative_to(licenses).as_posix()
        if item.is_symlink() or (relative not in hashes and relative != "fuzeengine"):
            raise ValueError(f"unexpected file in build notices: {relative}")
    flutter = app / FLUTTER
    if not gzip.decompress(flutter.read_bytes()).strip():
        raise ValueError("empty Flutter NOTICES.Z")
    tunnel = PINS["macos"]["tunnel_bundle_identifier"]
    binaries = (
        "Contents/MacOS/" + info["CFBundleExecutable"],
        f"Contents/Library/SystemExtensions/{tunnel}.systemextension/Contents/MacOS/{tunnel}",
        "Contents/Frameworks/App.framework/App",
        "Contents/Frameworks/FlutterMacOS.framework/FlutterMacOS",
    )
    record = {
        "revision": revision,
        "version": info["CFBundleShortVersionString"],
        "build": info["CFBundleVersion"],
        "vcpkg_tool": vcpkg_tool,
        "licenses": hashes,
        "flutter": digest(flutter),
        "executables": {binary: digest((app / binary).resolve()) for binary in binaries},
    }
    if options.record:
        with manifest.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True, indent=2)
            stream.write("\n")
    else:
        if options.resigned:
            # sign-macos verifies the unsigned record before signing and the
            # new signatures before refreshing just the changed executables.
            saved["executables"] = record["executables"]
        if saved != record:
            raise ValueError("application or notices differ from release-material.json")
        if options.resigned:
            temporary = manifest.with_suffix(".tmp")
            with temporary.open("x", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True, indent=2)
                stream.write("\n")
            temporary.replace(manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--record", action="store_true", help="freeze material at build time")
    parser.add_argument("--resigned", action="store_true", help="record verified Developer ID signatures")
    parser.add_argument("--native", type=Path, default=ROOT / "build/macos-native")
    parser.add_argument("--development", action="store_true", help="allow incomplete unsigned builds")
    parser.add_argument("--no-openvpn", action="store_true")
    args = parser.parse_args()
    if args.resigned and args.record:
        parser.error("cannot record a new build while signing a previous one")
    if (args.development and not args.record) or (args.no_openvpn and not args.development):
        parser.error("development exceptions are limited to recording unsigned builds")
    try:
        run(args)
    except (OSError, EOFError, ValueError, KeyError, zipfile.BadZipFile, zlib.error,
            subprocess.CalledProcessError, plistlib.InvalidFileException) as error:
        sys.exit(f"error: release material: {error}")

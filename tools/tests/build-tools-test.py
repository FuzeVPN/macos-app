#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the build scripts with local tool doubles and disposable outputs."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tarfile
import time
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[2]


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def script(path, body):
    write(path, "#!/bin/bash\nset -eu\n" + body + "\n")
    path.chmod(0o755)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class XcodeTests(unittest.TestCase):
    def test_write_and_check(self):
        spec = importlib.util.spec_from_file_location("project", ROOT / "tools/xcode/generate_project.py")
        project = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(project)
        with tempfile.TemporaryDirectory() as folder:
            project.OUTPUT = Path(folder) / "project.pbxproj"
            with patch.object(sys, "argv", ["generate_project.py"]), patch.object(project, "ROOT", Path(folder)):
                self.assertEqual(project.main(), 0)
                self.assertEqual(project.OUTPUT.read_bytes(), project.build().encode("utf-8"))
                self.assertNotIn(b"\r", project.OUTPUT.read_bytes())
                sys.argv.append("--check")
                self.assertEqual(project.main(), 0)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.tools = self.root / "tools"
        self.bin = self.root / "bin"
        self.sdk = self.root / ".toolchain"
        self.cache = self.sdk / "flutter/bin/cache"
        self.manifest = self.tools / "dependency-pins.json"
        self.pins = json.loads((ROOT / "tools/dependency-pins.json").read_text())
        self.env = {"PATH": str(self.bin) + os.pathsep + os.defpath, "HOME": str(self.root),
                    "FIXTURE": str(self.root), "MACHINE": "x86_64", "ARM": "1"}
        for item in ("bootstrap-macos.sh", "build-native.sh", "build-engine.sh", "build-openvpn-deps.sh", "test-openvpn-core.sh",
                     "check-engine.py", "lib/native_stamp.py", "lib/common.sh", "lib/engine_pins.py", "lib/flutter_offline.py"):
            (self.tools / item).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "tools" / item, self.tools / item)
        script(self.bin / "uname", 'if [[ "$1" == -s ]]; then echo Darwin; else echo "$MACHINE"; fi')
        script(self.bin / "sysctl", 'echo "$ARM"')
        script(self.bin / "curl", 'touch "$FIXTURE/network"; exit 1')
        script(self.bin / "unzip", 'python3 -I -m zipfile -e "${@: -3:1}" "${@: -1}"')
        bootstrap = self.tools / "bootstrap-macos.sh"
        write(bootstrap, bootstrap.read_text().replace("/usr/bin/unzip", "unzip")
              .replace("/usr/bin/curl", "curl"))
        tray = self.pins["tray_manager_upstream"]
        archive = self.sdk / "downloads" / tray["name"]
        write(archive, "tray")
        tray["hash"] = digest(archive)
        self.save()

    def save(self):
        write(self.manifest, json.dumps(self.pins))

    def execute(self, tool, *args, failure=None, **extra):
        done = subprocess.run(["bash", str(self.tools / tool), *args], cwd=self.root,
                              env={**self.env, **extra}, capture_output=True, text=True, timeout=30)
        self.assertFalse((self.root / "network").exists())
        if failure is not None:
            self.assertNotEqual(done.returncode, 0, done.stderr)
            self.assertIn(failure, done.stderr)
        else:
            self.assertEqual(done.returncode, 0, done.stderr)
        return done.stderr


class NativeTests(Fixture):
    def test_clean_only_after_validation_of_arguments_and_ownership(self):
        script(self.tools / "build-engine.sh", "exit 0")
        script(self.bin / "rm", 'echo "$*" >> "$FIXTURE/removed"')
        dest = self.root / "build/macos-native"
        external = self.root / "shared"
        external.mkdir()
        self.execute("build-native.sh", "--clean", "--unknown", failure="unknown option")
        self.execute("build-native.sh", "--clean", "--engine-only", "--openvpn-only", failure="choose only")
        self.execute("build-native.sh", "--clean", ARCHS="arm64 invalid", failure="invalid native architectures")
        self.execute("build-native.sh", "--clean", FUZE_NATIVE_DIR=str(external), failure="requires this checkout")
        dest.parent.mkdir(exist_ok=True)
        dest.symlink_to(external, target_is_directory=True)
        self.execute("build-native.sh", "--clean", failure="requires this checkout")
        dest.unlink()
        dest.mkdir()
        self.execute("build-native.sh", "--engine-only")
        self.execute("build-native.sh", "--clean", failure="unowned")
        dest.rename(self.root / "unmanaged")
        self.execute("build-native.sh", "--engine-only")
        self.execute("build-native.sh", "--clean", "--engine-only", "--invalid", failure="unknown option")
        self.assertFalse((self.root / "removed").exists())
        self.execute("build-native.sh", "--clean", "--engine-only")
        self.assertEqual((self.root / "removed").read_text(), "-rf " + str(dest) + "\n")


class OpenVPNTests(Fixture):
    def setUp(self):
        super().setUp()
        self.native = self.root / "build/macos-native"
        self.snapshot = self.root / "build/.macos-native.ABC123"
        self.env.update(FUZE_OFFLINE="1", CONFIGURATION_TEMP_DIR=str(self.root / "Xcode Debug"),
                        FUZE_XCODE_NATIVE_DIR=str(self.snapshot))
        spec = self.pins["vcpkg"]
        ports = ["openssl", "asio", "lz4", "fmt", "xxhash"]
        write(self.root / spec["manifest"], json.dumps({"builtin-baseline": spec["commit"], "dependencies": ports}))
        write(self.root / spec["overlays"] / "fixture", "overlay")
        (self.sdk / "vcpkg/.git").mkdir(parents=True)
        write(self.sdk / "vcpkg/.fuzevpn-vcpkg-tool", "source fixture")
        write(self.sdk / "vcpkg/scripts/vcpkg-tool-metadata.txt", "VCPKG_TOOL_RELEASE_TAG=fixture")
        script(self.sdk / "vcpkg/vcpkg", '[[ "$*" == *--no-downloads* ]]')
        script(self.bin / "pkg-config", "exit 0")
        script(self.bin / "git", 'if [[ "$3" == rev-parse ]]; then echo ' + spec["commit"] + '; fi')
        script(self.bin / "xcrun", "echo sdk")
        script(self.bin / "ditto", 'mkdir -p "$2"; cp -R "$1/." "$2/"')
        script(self.bin / "lipo", r"""
if [[ "$1" == -create ]]; then cat "$2" "$3" > "$5"
elif [[ "$2" == -verify_arch ]]; then
  archive="$1"; shift 2
  for arch in "$@"; do grep -qx "$arch" "$archive" || exit 1; done
else exit 2; fi
""")
        for arch, triplet in (("x86_64", "x64-osx-fuzevpn"), ("arm64", "arm64-osx-fuzevpn")):
            write(self.root / spec["overlay_triplets"] / (triplet + ".cmake"), "triplet")
            tree = self.sdk / "vcpkg-work" / ("installed-" + triplet) / triplet
            for name in ("ssl", "crypto", "lz4", "fmt", "xxhash"):
                write(tree / ("lib/lib" + name + ".a"), arch + "\n")
            for name in ("openssl/ssl.h", "asio.hpp", "fmt/format.h", "lz4.h", "xxhash.h", "asio/detail/header.hpp"):
                write(tree / "include" / name, "header")
            write(tree / "include/openssl/configuration.h", "#define OPENSSL_NO_AUTOLOAD_CONFIG\n//" + arch)
            for port in ports:
                write(tree / "share" / port / "copyright", "licence " + port)

    def test_foreign_output_and_symbolic_links_survive(self):
        foreign = self.root / "shared"
        sentinel = foreign / "OpenVPN/keep"
        header = foreign / "include/openssl/keep"
        for path in (sentinel, header):
            write(path, "untouched")
        self.execute("build-native.sh", "--openvpn-only", "--from-xcode", FUZE_XCODE_NATIVE_DIR=str(foreign),
                     failure="unexpected Xcode native output directory")
        self.execute("build-openvpn-deps.sh", FUZE_NATIVE_DIR=str(foreign), failure="unowned native directory")
        self.snapshot.symlink_to(foreign, target_is_directory=True)
        self.execute("build-openvpn-deps.sh", "--from-xcode", failure="unexpected Xcode native output directory")
        self.snapshot.unlink()
        write(self.snapshot / "OpenVPN/keep", "untouched")
        self.execute("build-native.sh", "--openvpn-only", "--from-xcode", failure="unowned native directory")
        self.assertEqual((self.snapshot / "OpenVPN/keep").read_text(), "untouched")
        self.execute("build-openvpn-deps.sh")
        (self.native / "include-arch").rename(self.root / "saved")
        (self.native / "include-arch").symlink_to(foreign, target_is_directory=True)
        self.execute("build-openvpn-deps.sh", "--force", failure="symbolic link in native output")
        for path in (sentinel, header):
            self.assertEqual(path.read_text(), "untouched")

    def test_partial_cache_and_xcode_snapshot(self):
        self.execute("build-native.sh", "--openvpn-only")
        self.assertIn("up to date", self.execute("build-native.sh", "--from-xcode", "--openvpn-only"))
        for name, replacement in (("lib/libssl.a", ""), ("lib/libfmt.a", "arm64\n"),
                                  ("notices/openssl-copyright.txt", ""), ("notices/asio-copyright.txt", "truncated"),
                                  ("include/lz4.h", None), ("include/fmt/format.h", None),
                                  ("include-arch/arm64/openssl/configuration.h", None),
                                  ("include/asio/detail/header.hpp", "broken")):
            with self.subTest(path=name):
                path = self.native / name
                original = path.read_bytes()
                if replacement is None:
                    path.unlink()
                else:
                    write(path, replacement)
                self.assertNotIn("up to date", self.execute("build-openvpn-deps.sh"))
                self.assertEqual(path.read_bytes(), original)
        self.execute("build-openvpn-deps.sh", "--force", ARCHS="arm64")
        self.assertEqual((self.native / "lib/libssl.a").read_text().split(), ["arm64"])
        self.assertEqual((self.snapshot / "lib/libssl.a").read_text().split(), ["arm64", "x86_64"])
        self.assertTrue((self.snapshot / "OpenVPN/include-arch/arm64/openssl/configuration.h").is_file())
        stamp = (self.snapshot / "lib/.openvpn-deps.stamp").read_text()
        self.assertIn("archs=arm64 x86_64", stamp)
        for port in ("openssl", "asio", "lz4", "fmt", "xxhash"):
            path = self.snapshot / "notices" / (port + "-copyright.txt")
            self.assertIn("sha256." + path.name + "=" + digest(path), stamp)

    def test_vcpkg_tool_mode_follows_the_libraries_into_xcode(self):
        marker = self.sdk / "vcpkg/.fuzevpn-vcpkg-tool"
        stamp = self.native / "lib/.openvpn-deps.stamp"
        staged = self.snapshot / "lib/.openvpn-deps.stamp"

        def build(mode):
            return self.execute("build-openvpn-deps.sh", "--from-xcode", FUZE_VCPKG_TOOL=mode)

        for mode in ("source", "prebuilt", "source"):
            write(marker, mode + " fixture")
            self.assertNotIn("up to date", build(mode))
            expected = stamp.read_text()
            self.assertIn("\nvcpkg_tool=" + mode + "\n", expected)
            self.assertEqual(staged.read_text(), expected)
            self.assertIn("up to date", build(mode))
            write(stamp, expected.replace("vcpkg_tool=" + mode + "\n", ""))
            self.assertNotIn("up to date", build(mode))
            self.assertEqual(staged.read_text(), expected)

    def test_removed_headers_do_not_survive_the_next_export(self):
        headers = [self.sdk / "vcpkg-work" / ("installed-" + triplet) / triplet / "include/obsolete.h"
                   for triplet in ("arm64-osx-fuzevpn", "x64-osx-fuzevpn")]
        for header in headers:
            write(header, "old generation")
        self.execute("build-openvpn-deps.sh", "--from-xcode")
        exported = self.native / "include/obsolete.h"
        copied = self.snapshot / "OpenVPN/include/obsolete.h"
        self.assertEqual(exported.read_text(), "old generation")
        self.assertEqual(copied.read_text(), "old generation")
        engine = self.native / "include/fuzeengine.h"
        write(engine, "engine header")
        for header in headers:
            header.unlink()
        self.execute("build-openvpn-deps.sh", "--from-xcode", "--force")
        self.assertFalse(exported.exists())
        self.assertFalse(copied.exists())
        self.assertEqual(engine.read_text(), "engine header")
        self.assertIn("up to date", self.execute("build-openvpn-deps.sh"))

    def test_core_link_holds_lock_and_uses_native_host(self):
        import fcntl
        self.execute("build-native.sh", "--openvpn-only")
        script(self.tools / "build-engine.sh", "exit 0")
        script(self.bin / "xcrun", r"""
[[ "$*" == *" -arch arm64 "* ]] || exit 2
touch "$FIXTURE/paused"
until [[ -e "$FIXTURE/resume" ]]; do sleep .05; done
[[ -s "$FIXTURE/build/macos-native/include/lz4.h" && -s "$FIXTURE/build/macos-native/lib/libssl.a" ]]
while [[ "$1" != -o ]]; do shift; done
printf '#!/bin/bash\nexit 0\n' > "$2"
chmod +x "$2"
""")
        with subprocess.Popen(["bash", "tools/test-openvpn-core.sh"], cwd=self.root, env=self.env,
                              stderr=subprocess.PIPE, text=True) as test:
            try:
                for _ in range(300):
                    if (self.root / "paused").exists() or test.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "paused").exists(), test.stderr.read() if test.poll() is not None else "")
                with (self.root / "build/.fuzeengine.lock").open("a") as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with subprocess.Popen(["bash", "tools/build-native.sh", "--clean", "--engine-only"],
                                      cwd=self.root, env=self.env, stderr=subprocess.PIPE, text=True) as clean:
                    try:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            clean.wait(timeout=.5)
                    finally:
                        (self.root / "resume").touch()
                    self.assertEqual(clean.wait(timeout=30), 0, clean.stderr.read())
            finally:
                (self.root / "resume").touch()
            self.assertEqual(test.wait(timeout=30), 0, test.stderr.read())
        self.assertFalse((self.native / "lib/libssl.a").exists())

    def test_clean_waits_for_openvpn_publication(self):
        import fcntl
        script(self.tools / "build-engine.sh", "exit 0")
        script(self.bin / "mv", r"""
/bin/mv "$@"
if [[ "$2" == */libssl.a ]]; then
  touch "$FIXTURE/paused"
  until [[ -e "$FIXTURE/resume" ]]; do sleep .05; done
fi
""")
        command = ["bash", "tools/build-native.sh"]
        with subprocess.Popen(command + ["--openvpn-only", "--from-xcode"], cwd=self.root, env=self.env,
                              stderr=subprocess.PIPE, text=True) as first:
            try:
                for _ in range(300):
                    if (self.root / "paused").exists() or first.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "paused").exists(), first.stderr.read() if first.poll() is not None else "")
                with (self.root / "build/.fuzeengine.lock").open("a") as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with subprocess.Popen(command + ["--clean", "--engine-only"], cwd=self.root, env=self.env,
                                      stderr=subprocess.PIPE, text=True) as second:
                    try:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            second.wait(timeout=.5)
                        self.assertTrue((self.native / "lib/libssl.a").is_file())
                    finally:
                        (self.root / "resume").touch()
                    self.assertEqual(second.wait(timeout=30), 0, second.stderr.read())
            finally:
                (self.root / "resume").touch()
            self.assertEqual(first.wait(timeout=30), 0, first.stderr.read())
        self.assertFalse((self.native / "lib/libssl.a").exists())
        self.assertEqual((self.snapshot / "lib/libssl.a").read_text().split(), ["arm64", "x86_64"])
        self.assertTrue((self.snapshot / "notices/openssl-copyright.txt").is_file())


class BootstrapTests(Fixture):
    def test_concurrent_bootstraps_replace_stale_sdk_once(self):
        import fcntl
        spec = self.pins["go"]
        go = self.sdk / ("go" + spec["version"])
        write(go / ".fuze-archive-sha256", "stale")
        script(self.root / "go/bin/go", 'echo "go version go' + spec["version"] + ' darwin/arm64"')
        archive = self.sdk / "downloads" / spec["darwin"]["arm64"]["name"]
        with tarfile.open(archive, "w:gz") as output:
            output.add(self.root / "go", "go")
        spec["darwin"]["arm64"]["hash"] = digest(archive)
        self.save()
        script(self.bin / "mv", r"""
echo moving >> "$FIXTURE/moves"
if [[ -n "${PAUSE:-}" ]]; then
  until [[ -e "$FIXTURE/resume" ]]; do sleep .05; done
fi
/bin/mv "$@"
""")
        command = ["bash", "tools/bootstrap-macos.sh", "--offline", "--skip-xcode-check", "--skip-flutter"]
        with subprocess.Popen(command, cwd=self.root, env={**self.env, "PAUSE": "1"},
                              stderr=subprocess.PIPE, text=True) as first:
            try:
                for _ in range(300):
                    if (self.root / "moves").exists() or first.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "moves").exists(), first.stderr.read() if first.poll() is not None else "")
                with (self.sdk / ".bootstrap.lock").open("a") as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with subprocess.Popen(command, cwd=self.root, env=self.env, stderr=subprocess.PIPE, text=True) as second:
                    (self.root / "resume").touch()
                    self.assertEqual(second.wait(timeout=30), 0, second.stderr.read())
            finally:
                (self.root / "resume").touch()
            self.assertEqual(first.wait(timeout=30), 0, first.stderr.read())
        self.assertEqual((self.root / "moves").read_text(), "moving\n")
        self.assertTrue((go / "bin/go").is_file())
        self.assertEqual((go / ".fuze-archive-sha256").read_text().strip(), digest(archive))


class FlutterTests(Fixture):
    def setUp(self):
        super().setUp()
        flutter = self.sdk / "flutter"
        spec = self.pins["flutter"]
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools/tests/flutter-fixture.py"),
                        str(flutter), str(self.manifest)], check=True)
        (flutter / ".git").mkdir(parents=True)
        script(self.bin / "git", 'if [[ "$3" == rev-parse ]]; then echo ' + spec["commit"] + '; fi')
        self.stamp = self.cache / "flutter_tools.stamp"
        self.lock = flutter / "packages/flutter_tools/pubspec.lock"
        script(flutter / "bin/flutter", """
echo "$*" >> "$FIXTURE/flutter-calls"
if [[ "$1" == --version ]]; then cat "$FIXTURE/version.json"; fi
""")
        write(self.root / "version.json", json.dumps({"frameworkVersion": spec["version"],
              "engineRevision": spec["engine"], "dartSdkVersion": spec["dart_version"]}))
        for group in ("universal", "darwin-arm64", "darwin-x64"):
            trees = self.pins["flutter_artifact_trees"][group]
            for dest in trees:
                marker = self.cache / dest / "content"
                write(marker, "fixture")
                lines = sorted(digest(path) + "  " + path.relative_to(marker.parent).as_posix().lower()
                               for path in marker.parent.rglob("*") if path.is_file())
                trees[dest] = hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()
        self.save()

    def offline(self, *args, **kwargs):
        return self.execute("bootstrap-macos.sh", "--flutter-only", "--skip-xcode-check", "--offline",
                            *args, **kwargs)

    def test_stale_flutter_launcher_never_runs(self):
        stamp = self.stamp.read_text()
        self.stamp.unlink()
        self.offline(failure="current Flutter tool cache")
        write(self.stamp, "not-current")
        self.offline(failure="current Flutter tool cache")
        write(self.stamp, stamp)
        self.offline(FLUTTER_TOOL_ARGS="--changed", failure="current Flutter tool cache")
        os.utime(self.lock, (1, 1))
        self.offline(failure="current Flutter tool cache")
        calls = self.root / "flutter-calls"
        self.assertFalse(calls.exists())
        os.utime(self.lock, None)
        self.offline()
        self.assertEqual(calls.read_text().splitlines(), [
            "--no-version-check pub get --enforce-lockfile --offline"])
        calls.unlink()
        self.offline("--no-pub-get")
        self.assertFalse(calls.exists())

    def test_incomplete_sdk_cache_never_runs_flutter(self):
        flutter = self.sdk / "flutter"
        for path in (self.cache / "engine_stamp.stamp", self.cache / "engine_stamp.json", self.cache / "flutter.version.json",
                     self.cache / "flutter_sdk.stamp", self.cache / "material_fonts.stamp",
                     self.cache / "macos-sdk.stamp", self.cache / "artifacts/libusbmuxd/iproxy",
                     flutter / "cached package/pubspec.yaml",
                     flutter / "packages/flutter_tools/.dart_tool/package_config.json"):
            with self.subTest(path=path):
                data = path.read_bytes()
                path.unlink()
                self.offline(failure="offline Flutter cache:")
                path.write_bytes(data)
        write(self.cache / "font-subset.stamp", "old")
        self.offline(failure="font-subset.stamp")
        self.assertFalse((self.root / "flutter-calls").exists())

    def test_missing_hash_hot_and_cold(self):
        self.pins["flutter_artifacts"]["darwin-arm64"][-1]["hash"] = None
        self.save()
        self.offline(failure="no pinned hash")
        self.cache.joinpath("artifacts").rename(self.root / "old-cache")
        self.offline(failure="no pinned hash")
        self.assertFalse((self.root / "flutter-calls").exists())

    def test_missing_patched_sdk_product_hot_and_cold(self):
        destination = "artifacts/engine/common"
        tree = self.cache / destination
        tree.rename(self.root / "original-common")
        entries = self.pins["flutter_artifacts"]["universal"]
        members = [item for item in entries if item["destination"] == destination]
        self.assertEqual(len(members), 2)
        lines = []
        for item, name in zip(members, ("flutter_patched_sdk", "flutter_patched_sdk_product")):
            path = name + "/platform_strong.dill"
            archive = self.sdk / "downloads" / item["name"]
            with zipfile.ZipFile(archive, "w") as output:
                output.writestr(path, name)
            item["hash"] = digest(archive)
            lines.append(hashlib.sha256(name.encode()).hexdigest() + "  " + path + "\n")
        self.pins["flutter_artifact_trees"]["universal"][destination] = hashlib.sha256(
            "".join(sorted(lines)).encode()).hexdigest()
        self.save()
        self.offline("--no-pub-get")
        self.offline("--no-pub-get")
        entries.remove(members[1])
        self.save()
        error = "Flutter archive list or order differs from the pinned SDK for " + destination
        self.offline(failure=error)
        self.offline("--allow-unpinned-flutter-artifacts", failure=error)
        tree.rename(self.root / "warm-common")
        self.offline(failure=error)
        self.assertFalse(tree.exists())
        entries.insert(entries.index(members[0]) + 1, members[1])
        self.save()
        self.offline("--no-pub-get")
        product = tree / "flutter_patched_sdk_product/platform_strong.dill"
        self.assertEqual(product.read_text(), "flutter_patched_sdk_product")
        self.assertFalse((self.root / "flutter-calls").exists())

    def test_flutter_archive_groups_match_each_host(self):
        groups = self.pins["flutter_artifacts"]
        for host, arm in (("darwin-arm64", "1"), ("darwin-x64", "0")):
            self.offline("--no-pub-get", ARM=arm)
            original = groups[host]
            for suffix in ("", "-profile", "-release"):
                destination = "artifacts/engine/darwin-x64" + suffix
                first, second = [i for i, item in enumerate(original) if item["destination"] == destination][:2]
                for change in ("omit", "duplicate", "reverse"):
                    with self.subTest(host=host, destination=destination, change=change):
                        entries = original.copy()
                        if change == "omit":
                            entries.pop(first)
                        elif change == "duplicate":
                            entries[second] = dict(entries[second], url=entries[first]["url"])
                        else:
                            entries[first], entries[second] = entries[second], entries[first]
                        groups[host] = entries
                        self.save()
                        self.offline(failure="Flutter archive list or order differs", ARM=arm)
            other = "darwin-x64" if arm == "1" else "darwin-arm64"
            groups[host] = groups[other]
            self.save()
            self.offline(failure="Flutter archive list or order differs", ARM=arm)
            groups[host] = original
            self.save()
        # Dropping a whole package and its tree pin must not make it optional.
        groups["universal"] = [a for a in groups["universal"] if a["destination"] != "pkg/flutter_gpu"]
        del self.pins["flutter_artifact_trees"]["universal"]["pkg/flutter_gpu"]
        self.save()
        self.offline(failure="Flutter archive list or order differs")
        self.assertFalse((self.root / "flutter-calls").exists())

    def test_present_archive_must_agree_with_pin_even_with_warm_tree(self):
        artifact = next(item for item in self.pins["flutter_artifacts"]["universal"]
                        if item["destination"] == "artifacts/material_fonts")
        archive = self.sdk / "downloads" / artifact["name"]
        write(archive, "cached archive")
        artifact["hash"] = digest(archive)
        self.save()
        self.offline("--no-pub-get")
        artifact["hash"] = "0" * 64
        self.save()
        self.offline(failure="does not match its pinned hash")
        (self.cache / "artifacts/material_fonts").rename(self.root / "old-cache")
        self.offline(failure="does not match its pinned hash")
        self.assertFalse((self.root / "flutter-calls").exists())

    def test_incomplete_measurement_cannot_reuse_old_tree(self):
        group = "darwin-arm64"
        destination = "artifacts/engine/darwin-x64-profile"
        self.pins["flutter_artifact_trees"][group][destination] = None
        members = [item for item in self.pins["flutter_artifacts"][group] if item["destination"] == destination]
        for item in members:
            item["hash"] = None
            with zipfile.ZipFile(self.sdk / "downloads" / item["name"], "w") as archive:
                archive.writestr("content", "fixture")
        self.save()
        original = self.manifest.read_bytes()
        self.offline("--allow-unpinned-flutter-artifacts")
        self.offline("--merge-recorded-flutter-pins")
        self.assertIsNotNone(json.loads(self.manifest.read_bytes())["flutter_artifact_trees"][group][destination])
        self.save()
        members[-1]["exclude"] = ["extra"]
        self.save()
        self.offline("--merge-recorded-flutter-pins", failure="another artifact manifest")
        self.manifest.write_bytes(original)
        with zipfile.ZipFile(self.sdk / "downloads" / members[-1]["name"], "w") as archive:
            archive.writestr("content", "different")
        self.offline("--allow-unpinned-flutter-artifacts")
        self.offline("--merge-recorded-flutter-pins", failure="no matching measured tree")
        self.assertEqual(self.manifest.read_bytes(), original)


class EngineTests(Fixture):
    def setUp(self):
        super().setUp()
        module = self.pins["go_modules"]
        go = self.pins["go"]
        xray = self.pins["xray"]
        self.sdk_go = self.sdk / ("go" + go["version"])
        self.engine = self.root / module["directory"]
        self.library = self.root / "build/macos-native/lib/libfuzeengine.a"
        self.temp = self.root / "Xcode Debug"
        self.patch = self.root / xray["patch"]
        self.env.update(CONFIGURATION_TEMP_DIR=str(self.temp), SDK_HOST="arm64", SDK_VERSION=go["version"],
                        XRAY_VERSION=xray["stealth_build"], ENGINE_MODULE=module["module"])
        write(self.sdk_go / ".fuze-archive-sha256", go["darwin"]["arm64"]["hash"])
        for path in ("THIRD_PARTY_NOTICES.md", "LICENSING.md", "licenses/GPL-3.0.txt",
                     "macos/engine/include/fuzeengine.h"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.root / path)
        write(self.engine / "engine.go", "package main\n")
        write(self.engine / "go.mod", "fixture")
        shutil.copyfile(ROOT / module["directory"] / "go.sum", self.engine / "go.sum")
        write(self.tools / "engine-notices/review.json", "{}")
        write(self.tools / "engine-notices.py", """
import sys, pathlib
pathlib.Path(sys.argv[sys.argv.index('--output') + 1]).write_text('notices')
""")
        self.graph = {"Module": {"Path": module["module"]}, "Require": [
            {"Path": name, "Version": version, "Indirect": key == "indirect"}
            for key in ("require", "indirect") for name, version in module[key].items()
        ]}
        write(self.root / "graph.json", json.dumps(self.graph))
        write(self.root / "versions", "\n".join(item["Path"] + " " + item["Version"]
                                              for item in self.graph["Require"]))
        write(self.patch, "--- a/name.go\n+++ b/name.go\n@@ -1 +1 @@\n-old\n+new\n")
        xray["patched_files_sha256"] = {"name.go": hashlib.sha256(b"new\n").hexdigest()}
        with zipfile.ZipFile(self.root / "module.zip", "w") as archive:
            archive.writestr(xray["module"] + "@" + xray["version"] + "/name.go", "old\n")
        self.save()
        exports = re.findall(r"\b(fuze_[a-z_]+)\s*\(", (self.engine / "include/fuzeengine.h").read_text())
        write(self.root / "symbols", "".join("0 T _" + name + "\n" for name in exports))
        script(self.sdk_go / "bin/go", r"""
if [[ "${FUZE_OFFLINE:-}" == 1 && ( "$GOPROXY" != off || "$GOSUMDB" != off ) ]]; then
  touch "$FIXTURE/network"
  exit 1
fi
if [[ "${1:-}" == mod && "${2:-}" == download ]]; then
  echo "$GOPROXY $GOSUMDB" >> "$FIXTURE/downloads"
fi
case "$1" in
  version) echo "go version go$SDK_VERSION darwin/$SDK_HOST" ;;
  mod)
    if [[ "$2 ${3:-}" == "edit -json" ]]; then cat "$FIXTURE/graph.json"
    elif [[ "$2 ${3:-}" == "download -json" ]]; then echo '{"Zip":"'"$FIXTURE"'/module.zip"}'; fi ;;
  list)
    if [[ "$2" == -buildvcs=false ]]; then
      printf '{"ImportPath":"%s","Dir":"%s","GoFiles":["xray_patched.go"]}\n' "$ENGINE_MODULE" "$PWD"
    elif [[ "$2 $3" == "-m -json" ]]; then
      version="$(awk -v name="$4" '$1 == name {print $2}' "$FIXTURE/versions")"
      printf '{"Version":"%s","Replace":{"Dir":"%s"}}\n' "$version" "$FUZE_XRAY_SOURCE"
    elif [[ "$2" == -m ]]; then awk -v name="$5" '$1 == name {print $2}' "$FIXTURE/versions"
    fi ;;
  vet) ;;
  test)
    [[ " $* " == *" -race "* && " $* " == *" -tags fuzevpn_xray_patched "* ]] || exit 3
    if [[ " $* " == *" -json "* ]]; then
      [[ "$*" == *"-X $ENGINE_MODULE.stealthBuild=$XRAY_VERSION"* ]] || exit 4
      printf '{"Package":"%s","Action":"start","Output":"%s"}\n' "$ENGINE_MODULE" "$RUN"
      if [[ "$RUN" == first ]]; then
        touch "$FIXTURE/paused"
        until [[ -e "$FIXTURE/resume" ]]; do sleep .05; done
      fi
      for name in TestStealthSessionsFollowEachOther TestStampedRelayLifecycle; do
        printf '{"Package":"%s","Test":"%s","Action":"pass"}\n' "$ENGINE_MODULE" "$name"
      done
      printf '{"Package":"%s","Action":"pass"}\n' "$ENGINE_MODULE"
    else
      [[ "$*" == *'-run ^TestStampedRelayLifecycle$'* && "$*" != *'-ldflags'* ]] || exit 5
      echo 'patched Xray requires a matching Stealth stamp' >&2
      exit 1
    fi ;;
  build) while [[ "$1" != -o ]]; do shift; done
         if [[ "$GOARCH" == amd64 ]]; then echo x86_64; else echo arm64; fi > "$2" ;;
  *) exit 2 ;;
esac
""")
        script(self.bin / "xcrun", """
if [[ "$1" == nm ]]; then cat "$FIXTURE/symbols"
elif [[ "$3" == --find ]]; then echo "$FIXTURE/bin/clang"
else echo sdk; fi
""")
        script(self.bin / "clang", r"""
if [[ "$1" == --version ]]; then echo compiler; exit; fi
while [[ "$1" != -o ]]; do shift; done
printf '%s\n' '#!/bin/bash' 'echo "{\"engine\":\"fuzeengine\",\"xray\":\"$XRAY_VERSION\"}"' > "$2"
chmod +x "$2"
""")
        script(self.bin / "lipo", r"""
if [[ "$1" == -archs ]]; then cat "$2"
elif [[ "$1" == -create ]]; then cat "$2" "$3" > "$5"
elif [[ "$2" == -verify_arch ]]; then
  archive="$1"; shift 2
  for arch in "$@"; do grep -qx "$arch" "$archive" || exit 1; done
else exit 2; fi
""")

    def build(self, *args, **kwargs):
        return self.execute("build-engine.sh", "--offline", *args, **kwargs)

    def test_locked_sums_before_go_download(self):
        sums = self.engine / "go.sum"
        original = sums.read_text()
        # Also check a transitive requirement outside the selected pins.
        extra = {"Path": "github.com/google/uuid", "Version": "v1.6.0", "Indirect": True}
        self.graph["Require"].append(extra)
        write(self.root / "graph.json", json.dumps(self.graph))
        for requirement in (self.graph["Require"][0], extra):
            for suffix in ("", "/go.mod"):
                name = requirement["Path"] + " " + requirement["Version"] + suffix
                partial = "".join(line for line in original.splitlines(True) if not line.startswith(name + " "))
                self.assertNotEqual(partial, original)
                write(sums, partial)
                self.build("--initialize", failure="go.sum lacks " + name)
                self.assertEqual(sums.read_text(), partial)
                self.assertFalse((self.root / "downloads").exists())
        write(sums, original)
        self.build("--initialize", GOSUMDB="sum.golang.org", GOPROXY="direct")
        self.assertEqual((self.root / "downloads").read_text(), "off off\n")
        self.assertEqual(sums.read_text(), original)

    def test_analysis_uses_the_checkout_even_with_a_cached_library(self):
        self.build()
        self.build("--with-patched-sources", failure="missing command")
        command = self.bin / "list-sources"
        script(command, r"""
[[ "$PWD" == "$FIXTURE/macos/engine" ]]
stage="$(dirname "$FUZE_XRAY_SOURCE")"
[[ "$(cat "$FUZE_XRAY_SOURCE/name.go")" == new ]]
[[ -s "$stage/engine.mod" && -s "$stage/engine.sum" ]]
[[ "$GOFLAGS" == *"-modfile=$stage/engine.mod"* && "$GOFLAGS" == *"-tags=fuzevpn_xray_patched"* ]]
printf '%s\n' "$stage" > "$FIXTURE/source-stage"
if [[ "$1" == 1 ]]; then echo "simulated analysis failure" >&2; exit 1; fi
""")
        self.build("--with-patched-sources", str(command), "0")
        self.assertFalse(Path((self.root / "source-stage").read_text().strip()).exists())
        self.build("--with-patched-sources", str(command), "1", failure="simulated analysis failure")
        self.assertFalse(Path((self.root / "source-stage").read_text().strip()).exists())
        self.assertIn("up to date", self.build())

    def test_concurrent_engine_reports(self):
        report = self.root / "build/engine-tests-arm64.jsonl"

        def verify(run):
            events = [json.loads(row) for row in report.read_text().splitlines()]
            self.assertEqual(len(events), 4)
            self.assertEqual(events[0]["Output"], run)

        command = ["bash", "tools/build-engine.sh", "--offline", "--test-only"]
        with subprocess.Popen(command, cwd=self.root, env={**self.env, "RUN": "first"},
                              stderr=subprocess.PIPE, text=True) as first:
            try:
                for _ in range(300):
                    if (self.root / "paused").exists() or first.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "paused").exists(), first.stderr.read() if first.poll() is not None else "")
                self.assertFalse(report.exists(), "an incomplete report is visible")
                self.build("--test-only", RUN="second")
                verify("second")
            finally:
                (self.root / "resume").touch()
            self.assertEqual(first.wait(timeout=30), 0, first.stderr.read())
        verify("first")
        self.assertFalse(self.library.exists())

    def test_intel_engine_runs_the_version_probe(self):
        self.env.update(ARM="0", MACHINE="x86_64", SDK_HOST="amd64", ARCHS="x86_64", RUN="intel")
        write(self.sdk_go / ".fuze-archive-sha256", self.pins["go"]["darwin"]["amd64"]["hash"])
        self.build("--test")
        self.assertEqual(self.library.read_text().split(), ["x86_64"])
        # A stale library must fail even when the stamped tests passed.
        probe = self.bin / "clang"
        write(probe, probe.read_text().replace("$XRAY_VERSION", "0.0.0"))
        self.build("--test", failure="unverified Stealth version")

    def test_native_translated_and_intel_consistent(self):
        for machine, arm, go in (("x86_64", "0", "amd64"), ("arm64", "1", "arm64"), ("x86_64", "1", "arm64")):
            self.env.update(ARM=arm, MACHINE=machine, SDK_HOST=go)
            write(self.sdk_go / ".fuze-archive-sha256", self.pins["go"]["darwin"][go]["hash"])
            self.execute("bootstrap-macos.sh", "--offline", "--skip-flutter", "--skip-xcode-check")
            self.build("--initialize")

    def test_pin_changes_even_on_cache_hits(self):
        original = copy.deepcopy(self.pins)
        original_patch = self.patch.read_text()
        for warm in (False, True):
            if warm:
                self.build()
                self.assertIn("up to date", self.build())
            expected = self.pins["xray"]["patched_files_sha256"]
            expected["name.go"] = "0" * 64
            self.save()
            self.build(failure="patched Xray file name.go has SHA-256")
            expected.clear()
            self.save()
            self.build(failure="patch paths differ")
            self.pins = copy.deepcopy(original)
            self.save()
            write(self.patch, original_patch + original_patch.replace("name.go", "other.go"))
            self.build(failure="patch paths differ")
            write(self.patch, original_patch)
            self.pins["go_modules"]["require"].pop("golang.org/x/net")
            self.save()
            self.build(failure="go.mod differs")
            self.pins = copy.deepcopy(original)
            self.save()
            substituted = {**self.graph, "Replace": [{"Old": {"Path": "golang.org/x/net"},
                                                      "New": {"Path": "../local"}}]}
            write(self.root / "graph.json", json.dumps(substituted))
            self.build(failure="unexpected replacement")
            write(self.root / "graph.json", json.dumps(self.graph))

    def test_concurrent_publication_and_reuse(self):
        # Pause after moving the archive, before the stamp. The second
        # compiler must wait, and Xcode gets its own stable link input.
        script(self.bin / "mv", r"""
/bin/mv "$@"
if [[ "$2" == */libfuzeengine.a && -n "${PAUSE:-}" ]]; then
  touch "$FIXTURE/paused"
  until [[ -e "$FIXTURE/go" ]]; do sleep .05; done
fi
""")
        with subprocess.Popen(["bash", "tools/build-engine.sh", "--offline"], cwd=self.root,
                              env={**self.env, "PAUSE": "1"}, stderr=subprocess.PIPE, text=True) as first:
            try:
                for _ in range(300):
                    if (self.root / "paused").exists() or first.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "paused").exists(), first.stderr.read() if first.poll() is not None else "")
                import fcntl
                with (self.root / "build/.fuzeengine.lock").open("a") as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with subprocess.Popen(["bash", "tools/build-engine.sh", "--offline", "--from-xcode"],
                                      cwd=self.root, env={**self.env, "ARCHS": "arm64"},
                                      stderr=subprocess.PIPE, text=True) as second:
                    try:
                        for _ in range(200):
                            if (self.temp / "FuzeEngine").exists() or second.poll() is not None:
                                break
                            time.sleep(.05)
                        self.assertTrue((self.temp / "FuzeEngine").exists())
                        self.assertIsNone(second.poll())
                    finally:
                        (self.root / "go").touch()
                    self.assertEqual(second.wait(timeout=30), 0, second.stderr.read())
            finally:
                (self.root / "go").touch()
            self.assertEqual(first.wait(timeout=30), 0, first.stderr.read())
        link_input = self.temp / "FuzeEngine/lib/libfuzeengine.a"
        self.assertEqual(link_input.read_text().split(), ["arm64"])
        self.assertEqual(self.library.read_text().split(), ["arm64", "x86_64"])
        self.assertIn("up to date", self.build())
        write(self.library, "arm64\n")
        self.assertNotIn("up to date", self.build())
        self.assertEqual(self.library.read_text().split(), ["arm64", "x86_64"])
        self.assertIn("up to date", self.build("--from-xcode"))
        self.assertEqual(link_input.read_bytes(), self.library.read_bytes())
        snapshot = self.root / "build/.macos-native.ABC123"
        self.assertIn("up to date", self.build("--from-xcode", FUZE_XCODE_NATIVE_DIR=str(snapshot)))
        stamp = snapshot / "lib/.fuzeengine.stamp"
        notice = snapshot / "notices/fuzeengine/fuzeengine-NOTICES.txt"
        self.assertIn("archs=arm64 x86_64", stamp.read_text())
        self.assertIn("sha256." + notice.name + "=" + digest(notice), stamp.read_text())
        expected = notice.read_bytes()
        write(self.tools / "engine-notices.py", (self.tools / "engine-notices.py").read_text()
              .replace("write_text('notices')", "write_text('thin')"))
        self.build(ARCHS="arm64")
        self.assertEqual((self.root / "build/notices/fuzeengine" / notice.name).read_text(), "thin")
        self.assertEqual(notice.read_bytes(), expected)
        self.assertEqual((snapshot / "lib/libfuzeengine.a").read_text().split(), ["arm64", "x86_64"])

    def test_separate_checkouts_cannot_mix_one_output(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        other = Path(temporary.name) / "checkout-b"
        shutil.copytree(self.root, other)
        write(other / self.engine.relative_to(self.root) / "engine.go", "package main\n// checkout B\n")
        lipo = other / "bin/lipo"
        write(lipo, lipo.read_text().replace('cat "$2" "$3" > "$5"', 'cat "$2" "$3" > "$5"; echo checkout-b >> "$5"'))
        env = {**self.env, "FIXTURE": str(other), "PATH": str(other / "bin") + os.pathsep + os.defpath}
        command = ["bash", "tools/build-engine.sh", "--offline"]
        second = subprocess.run(command, cwd=other, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("checkout-b", (other / self.library.relative_to(self.root)).read_text())
        shared = self.root / "shared-output"
        script(self.bin / "mv", r"""
/bin/mv "$@"
if [[ "$2" == */libfuzeengine.a ]]; then
  touch "$FIXTURE/paused"
  until [[ -e "$FIXTURE/resume" ]]; do sleep .05; done
fi
""")
        with subprocess.Popen(command, cwd=self.root, env={**self.env, "FUZE_NATIVE_DIR": str(shared)},
                              stderr=subprocess.PIPE, text=True) as first:
            try:
                for _ in range(300):
                    if (self.root / "paused").exists() or first.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue((self.root / "paused").exists(), first.stderr.read() if first.poll() is not None else "")
                for alias in (shared, shared.parent / "alias" / shared.name):
                    if alias != shared:
                        alias.parent.symlink_to(shared.parent, target_is_directory=True)
                    second = subprocess.run(command, cwd=other, env={**env, "FUZE_NATIVE_DIR": str(alias)},
                                            capture_output=True, text=True, timeout=30)
                    self.assertNotEqual(second.returncode, 0, second.stderr)
                    self.assertIn("unowned native directory", second.stderr)
            finally:
                (self.root / "resume").touch()
            self.assertEqual(first.wait(timeout=30), 0, first.stderr.read())
        self.assertIn("up to date", self.build(FUZE_NATIVE_DIR=str(shared)))
        self.assertEqual((shared / "lib/libfuzeengine.a").read_text().split(), ["arm64", "x86_64"])

    def test_partial_notices_cache(self):
        self.build()
        for name in ("Xray-core-FuzeVPN.patch", "GPL-3.0.txt", "fuzeengine-NOTICES.txt"):
            path = self.root / "build/notices/fuzeengine" / name
            actual = path.read_bytes()
            write(path, "")
            self.assertNotIn("up to date", self.build())
            self.assertEqual(path.read_bytes(), actual)
            path.write_bytes(actual[:1])
            self.assertNotIn("up to date", self.build())
            self.assertEqual(path.read_bytes(), actual)

    def test_engine_preserves_foreign_outputs(self):
        foreign = self.temp / "FuzeEngine"
        sentinel = foreign / "notices/fuzeengine/keep"
        write(sentinel, "untouched")
        self.build("--from-xcode", ARCHS="arm64", failure="unowned native directory")
        self.build(FUZE_NATIVE_DIR=str(foreign), failure="unowned native directory")
        self.assertEqual(sentinel.read_text(), "untouched")


if __name__ == "__main__":
    unittest.main()

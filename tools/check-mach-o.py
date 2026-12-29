#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the slices of all Mach-O code in FuzeVPN.app, including plugins."""

import os
import re
import subprocess
import sys
from pathlib import Path

# Thin and universal Mach-O, 32/64 bits, in either byte order. Names and
# permission bits alone miss helpers, versioned frameworks and plugins.
MAGIC = {bytes.fromhex(value) for value in ("feedface", "feedfacf", "cafebabe", "cafebabf")}
MAGIC |= {value[::-1] for value in MAGIC}
REQUIRED_LOADS = {"LC_LOAD_DYLIB", "LC_REEXPORT_DYLIB", "LC_LOAD_UPWARD_DYLIB", "LC_LAZY_LOAD_DYLIB"}


def fail(message):
    sys.exit("error: " + message)


def binaries(app, executables):
    def embedded(path):
        if not path.is_file():
            fail("missing executable %s" % path)
        actual = path.resolve(strict=True)
        if app not in actual.parents:
            fail("executable outside the application: %s" % path)
        return actual

    required = {embedded(path) for path in executables}
    # A transfer can preserve the Mach-O bytes while losing the execute
    # permission. Only the two process entry points are launched directly.
    for path in executables:
        if not os.access(path, os.X_OK):
            fail("missing execute permission on %s" % path)
    for name in ("App", "FlutterMacOS"):
        required.add(embedded(app / "Contents" / "Frameworks" / (name + ".framework") / name))

    def scan(directory):
        for path in directory.iterdir():
            if path.is_symlink() and app not in path.resolve(strict=True).parents:
                fail("link outside the application: %s" % path)
            if path.suffix == ".framework":
                required.add(embedded(path / path.stem))
            if path.suffix == ".dylib":
                required.add(embedded(path))
            # The physical file behind an internal link is visited once.
            if path.is_symlink():
                continue
            if path.is_dir():
                scan(path)
            elif path.is_file():
                with path.open("rb") as stream:
                    if stream.read(4) in MAGIC:
                        required.add(path)

    scan(app)
    return sorted(required)


def load_commands(commands, label):
    targets, rpaths, loads = [], [], []
    for section in re.split(r"(?m)^[ \t]*cmd[ \t]+", commands)[1:]:
        command = section.splitlines()[0].strip()
        fields = dict(re.findall(r"(?m)^[ \t]*(\w+)[ \t]+(.+?)\s*$", section))
        if command == "LC_BUILD_VERSION":
            if fields.get("platform", "").lower() not in ("1", "macos"):
                fail("%s is not built for macOS" % label)
            targets.append(fields.get("minos", ""))
        elif command == "LC_VERSION_MIN_MACOSX":
            targets.append(fields.get("version", ""))
        elif command in REQUIRED_LOADS or command == "LC_RPATH":
            # otool ends a path (which may contain spaces) with its offset.
            field = "path" if command == "LC_RPATH" else "name"
            value = re.sub(r"\s+\(offset \d+\)$", "", fields.get(field, ""))
            if not value:
                fail("%s has an unreadable %s" % (label, command))
            (rpaths if command == "LC_RPATH" else loads).append(value)
    if len(targets) != 1 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", targets[0]):
        fail("%s has no unambiguous macOS deployment target" % label)
    return targets[0], rpaths, loads


def verify_loads(images, arch, runner, extension):
    """Resolve required local dependencies in each process's load chain.
    Weak loads may be absent. System libraries can exist only in the dyld
    shared cache, so checking their presence on the build host is invalid."""
    visited = set()

    def expand(name, loader, executable):
        token, _, suffix = name.partition("/")
        if token == "@loader_path":
            return loader.parent / suffix
        if token == "@executable_path":
            return executable.parent / suffix
        return Path(name)

    def resolve(name, binary, executable, search):
        if name.startswith("@rpath/"):
            candidates = [folder / name[len("@rpath/"):] for folder in search]
        else:
            candidates = [expand(name, binary, executable)]
        for path in candidates:
            if not path.is_absolute():
                continue
            if not name.startswith("@") and os.path.normpath(path).startswith(("/System/Library/", "/usr/lib/")):
                return None
            # A Swift runtime search path must not satisfy a missing plugin.
            if path.parent == Path("/usr/lib/swift") and path.match("libswift*.dylib"):
                return None
            if path.is_file() and path.resolve() in images:
                return path.resolve()
        fail("the %s slice of %s is missing required dependency %s" % (arch, binary, name))

    def visit(binary, executable, inherited):
        if (executable, binary) in visited:
            return
        visited.add((executable, binary))
        rpaths, loads = images[binary]
        search = [expand(path, binary, executable) for path in rpaths] + inherited
        for name in loads:
            dependency = resolve(name, binary, executable, search)
            if dependency is not None:
                visit(dependency, executable, search)

    for executable in (runner, extension):
        visit(executable, executable, [])
    # Flutter loads App.framework dynamically. Inspect dynamically loaded
    # images too, using the runpaths of their enclosing executable.
    for binary in images:
        if not any(image == binary for _, image in visited):
            executable = extension if extension.parent.parent in binary.parents else runner
            inherited = [expand(path, executable, executable) for path in images[executable][0]]
            visit(binary, executable, inherited)


def version(value):
    parts = [int(item) for item in value.split(".")]
    return parts + [0] * (3 - len(parts))


def main():
    app, runner, extension, target, architectures = sys.argv[1:]
    executables = [Path(runner).resolve(), Path(extension).resolve()]
    images = {arch: {} for arch in architectures.split()}
    for binary in binaries(Path(app).resolve(), executables):
        archs = sorted(subprocess.check_output(["lipo", "-archs", binary], text=True).split())
        if archs != architectures.split():
            fail("%s has architectures '%s', expected '%s'" % (binary, " ".join(archs), architectures))
        for arch in archs:
            label = "the %s slice of %s" % (arch, binary)
            commands = subprocess.check_output(["otool", "-arch", arch, "-l", binary], text=True)
            found, rpaths, loads = load_commands(commands, label)
            images[arch][binary] = rpaths, loads
            # The two targets built here must match the pin. A prebuilt
            # dependency can support older macOS releases too.
            if version(found) > version(target) or (binary in executables and version(found) != version(target)):
                expected = target if binary in executables else "at most " + target
                fail("%s has deployment target '%s', expected %s" % (label, found, expected))
    for arch, slices in images.items():
        verify_loads(slices, arch, *executables)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        fail("could not inspect the application: %s" % error)

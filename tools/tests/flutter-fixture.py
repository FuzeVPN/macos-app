#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Prepare a disposable Flutter checkout for the scripts' offline preflight."""

import json
from pathlib import Path
import sys


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def prepare(flutter, pins):
    internal = flutter / "bin/internal"
    cache = flutter / "bin/cache"
    tools = flutter / "packages/flutter_tools"
    engine = pins["flutter"]["engine"]
    write(tools / "pubspec.yaml", "name: flutter_tools")
    write(tools / "pubspec.lock", "packages: {}")
    dependency = flutter / "cached package"
    write(dependency / "pubspec.yaml", "name: dependency")
    write(tools / ".dart_tool/package_config.json", json.dumps({
        "configVersion": 2,
        "packages": [{"name": "flutter_tools", "rootUri": "../"},
                     {"name": "dependency", "rootUri": dependency.as_uri()}],
    }))
    write(cache / "flutter_tools.stamp", pins["flutter"]["commit"] + ":\n")
    write(cache / "flutter_tools.snapshot", "snapshot")
    write(internal / "engine.version", engine)
    write(cache / "engine_stamp.json", json.dumps({"git_revision": engine}))
    write(cache / "flutter.version.json", json.dumps({
        "frameworkVersion": pins["flutter"]["version"], "frameworkRevision": pins["flutter"]["commit"],
        "engineRevision": engine, "dartSdkVersion": pins["flutter"]["dart_version"],
    }))
    for name in ("engine", "engine-dart-sdk", "engine_stamp", "flutter_sdk", "font-subset", "macos-sdk"):
        write(cache / (name + ".stamp"), engine)
    for item in pins["flutter_artifacts"]["universal"]:
        if item["destination"] in ("artifacts/gradle_wrapper", "artifacts/material_fonts"):
            version = item["url"].split("storage.googleapis.com/")[1]
            name = Path(item["destination"]).name
            write(internal / (name + ".version"), version)
            write(cache / (name + ".stamp"), version)
    for name in ("libimobiledevice", "libusbmuxd", "libplist", "openssl", "libimobiledeviceglue", "ios-deploy"):
        write(internal / (name + ".version"), "version")
        write(cache / (name + ".stamp"), "version")
        (cache / "artifacts" / name).mkdir(parents=True, exist_ok=True)
    for name in ("artifacts/engine/common", "pkg/sky_engine", "pkg/flutter_gpu", "artifacts/material_fonts",
                 "artifacts/engine/darwin-x64", "artifacts/engine/darwin-x64-profile", "artifacts/engine/darwin-x64-release"):
        (cache / name).mkdir(parents=True, exist_ok=True)
    for name in ("gradle_wrapper/gradlew", "gradle_wrapper/gradlew.bat",
                 "gradle_wrapper/gradle/wrapper/gradle-wrapper.jar", "libimobiledevice/idevicescreenshot",
                 "libimobiledevice/idevicesyslog", "libusbmuxd/iproxy"):
        write(cache / "artifacts" / name, "fixture")
    write(cache / "dart-sdk/bin/dart", "#!/bin/bash\nexit 1\n")
    (cache / "dart-sdk/bin/dart").chmod(0o755)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]).resolve(), json.loads(Path(sys.argv[2]).read_bytes()))

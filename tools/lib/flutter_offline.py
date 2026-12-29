#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the pinned Flutter tool's cache before running any offline command."""

import json
import os
from pathlib import Path
import sys
from urllib.parse import unquote, urljoin, urlsplit


def require(condition, path):
    if not condition:
        raise ValueError(f"missing or stale {path}")


def check(flutter, pins):
    engine = pins["engine"]
    cache = flutter / "bin/cache"
    artifacts = cache / "artifacts"
    internal = flutter / "bin/internal"

    def stamp(name, version):
        path = cache / (name + ".stamp")
        require(version and path.read_text().strip() == version, path)

    # FlutterCommandRunner always updates informative artifacts. Commands
    # also update universal ones (including iOS USB tools on a Mac), and
    # build macos adds the macOS engine. --offline only controls pub.
    dart = cache / "dart-sdk/bin/dart"
    require(dart.is_file() and os.access(dart, os.X_OK), dart)
    for name in ("engine-dart-sdk", "engine_stamp", "flutter_sdk", "font-subset", "macos-sdk"):
        stamp(name, engine)
    info = cache / "engine_stamp.json"
    require(json.loads(info.read_bytes())["git_revision"] == engine, info)
    version_path = cache / "flutter.version.json"
    version = json.loads(version_path.read_bytes())
    for key, pin in (("engineRevision", "engine"), ("frameworkRevision", "commit"),
                     ("frameworkVersion", "version"), ("dartSdkVersion", "dart_version")):
        require(version[key] == pins[pin], version_path)
    for folder in ("artifacts/engine/common", "pkg/sky_engine", "pkg/flutter_gpu", "artifacts/engine/darwin-x64",
                   "artifacts/engine/darwin-x64-profile", "artifacts/engine/darwin-x64-release"):
        require((cache / folder).is_dir(), cache / folder)
    for name in ("material_fonts", "gradle_wrapper", "libimobiledevice", "libusbmuxd", "libplist",
                 "openssl", "libimobiledeviceglue", "ios-deploy"):
        stamp(name, (internal / (name + ".version")).read_text().strip())
        require((artifacts / name).is_dir(), artifacts / name)
    for filename in ("gradle_wrapper/gradlew", "gradle_wrapper/gradlew.bat",
                     "gradle_wrapper/gradle/wrapper/gradle-wrapper.jar", "libimobiledevice/idevicescreenshot",
                     "libimobiledevice/idevicesyslog", "libusbmuxd/iproxy"):
        require((artifacts / filename).is_file(), artifacts / filename)

    # Flutter's PubDependencies also refreshes the tool itself when a
    # package has disappeared since the snapshot was compiled.
    config = flutter / "packages/flutter_tools/.dart_tool/package_config.json"
    data = json.loads(config.read_bytes())
    packages = data["packages"]
    require(data["configVersion"] == 2 and isinstance(packages, list) and packages, config)
    names = set()
    for package in packages:
        name, root = package["name"], package["rootUri"]
        require(isinstance(name, str) and name and name not in names and isinstance(root, str) and root, config)
        names.add(name)
        uri = urlsplit(urljoin(config.as_uri(), root))
        require(uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment, config)
        manifest = Path(unquote(uri.path)) / "pubspec.yaml"
        require(manifest.is_file(), manifest)


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]).resolve(), json.loads(Path(sys.argv[2]).read_bytes())["flutter"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"offline Flutter cache: {error}")

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Generate macos/Runner.xcodeproj/project.pbxproj.

The project keeps every object of the Flutter macOS template under its
original identifier (the Flutter tool looks some of them up) and adds:

* the Packet Tunnel system extension target (Swift, Objective-C++);
* the shared Swift sources compiled into both the app and the extension;
* the embedding of the system extension in Contents/Library/SystemExtensions;
* the phase that builds the native engines before the extension compiles;
* the TunnelTests target: unit tests without a host application that compile
  every source of the extension except main.swift, with its settings.

Source files are discovered on disk, so adding or removing a file only needs
`python3 tools/xcode/generate_project.py`; `--check` fails when the committed
project differs from the generated one, or when the shared scheme names a
target the project does not have (used by CI).

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import sys
from xml.etree import ElementTree

ROOT = pathlib.Path(__file__).resolve().parents[2]
MACOS = ROOT / "macos"
OUTPUT = MACOS / "Runner.xcodeproj" / "project.pbxproj"
SCHEME = MACOS / "Runner.xcodeproj" / "xcshareddata" / "xcschemes" / "Runner.xcscheme"

APP_PRODUCT = "FuzeVPN.app"
EXTENSION_PRODUCT = "com.fuzevpn.app.tunnel.systemextension"

SOURCE_SUFFIXES = {
    ".swift": "sourcecode.swift",
    ".m": "sourcecode.c.objc",
    ".mm": "sourcecode.cpp.objcpp",
    ".c": "sourcecode.c.c",
    ".cpp": "sourcecode.cpp.cpp",
}
HEADER_SUFFIXES = {
    ".h": "sourcecode.c.h",
    ".hpp": "sourcecode.cpp.h",
}
OTHER_TYPES = {
    ".plist": "text.plist.xml",
    ".entitlements": "text.plist.entitlements",
    ".xcconfig": "text.xcconfig",
    ".strings": "text.plist.strings",
    ".md": "net.daringfireball.markdown",
}


def ident(*parts: str) -> str:
    """Stable 24-character identifier for an object added by this script."""
    digest = hashlib.sha1("\0".join(("fuzevpn",) + parts).encode()).hexdigest()
    return digest[:24].upper()


# --------------------------------------------------------------------------
# Serialisation (OpenStep property list, as written by Xcode)
# --------------------------------------------------------------------------

_BARE = re.compile(r"^[A-Za-z0-9_$./]+$")


def quote(value: str) -> str:
    if value and _BARE.match(value) and not value.startswith("//"):
        return value
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


class Project:
    def __init__(self) -> None:
        self.objects: dict[str, dict] = {}
        self.comments: dict[str, str] = {}

    def add(self, oid: str, comment: str, body: dict) -> str:
        if oid in self.objects:
            raise SystemExit(f"duplicate object identifier {oid} ({comment})")
        self.objects[oid] = body
        self.comments[oid] = comment
        return oid

    def ref(self, oid: str) -> str:
        comment = self.comments.get(oid)
        return f"{oid} /* {comment} */" if comment else oid

    def render_value(self, value, indent: int) -> str:
        pad = "\t" * indent
        if isinstance(value, dict):
            lines = ["{"]
            for key, item in value.items():
                lines.append(
                    f"{pad}\t{quote(key)} = {self.render_value(item, indent + 1)};"
                )
            lines.append(f"{pad}}}")
            return "\n".join(lines)
        if isinstance(value, list):
            lines = ["("]
            for item in value:
                lines.append(f"{pad}\t{self.render_value(item, indent + 1)},")
            lines.append(f"{pad})")
            return "\n".join(lines)
        if isinstance(value, int):
            return str(value)
        if isinstance(value, Ref):
            if value.oid not in self.objects:
                raise SystemExit(f"dangling reference {value.oid}")
            return self.ref(value.oid)
        return quote(str(value))

    def render_compact(self, value) -> str:
        if isinstance(value, dict):
            inner = "".join(f"{quote(k)} = {self.render_compact(v)}; " for k, v in value.items())
            return f"{{{inner}}}"
        if isinstance(value, list):
            inner = "".join(f"{self.render_compact(v)}, " for v in value)
            return f"({inner})"
        return self.render_value(value, 0)

    def render_inline(self, oid: str, body: dict) -> str:
        parts = []
        for key, item in body.items():
            parts.append(f"{quote(key)} = {self.render_compact(item)}; ")
        return f"\t\t{self.ref(oid)} = {{{''.join(parts)}}};"

    def render(self, root: str) -> str:
        sections: dict[str, list[str]] = {}
        for oid in sorted(self.objects):
            body = self.objects[oid]
            isa = body["isa"]
            if isa in ("PBXBuildFile", "PBXFileReference"):
                text = self.render_inline(oid, body)
            else:
                text = f"\t\t{self.ref(oid)} = {self.render_value(body, 2)};"
            sections.setdefault(isa, []).append(text)
        out = [
            "// !$*UTF8*$!",
            "{",
            "\tarchiveVersion = 1;",
            "\tclasses = {",
            "\t};",
            "\tobjectVersion = 54;",
            "\tobjects = {",
        ]
        for isa in sorted(sections):
            out.append("")
            out.append(f"/* Begin {isa} section */")
            out.extend(sections[isa])
            out.append(f"/* End {isa} section */")
        out.append("\t};")
        out.append(f"\trootObject = {self.ref(root)};")
        out.append("}")
        return "\n".join(out) + "\n"


class Ref:
    def __init__(self, oid: str) -> None:
        self.oid = oid


# --------------------------------------------------------------------------
# File discovery
# --------------------------------------------------------------------------


def discover(folder: pathlib.Path) -> list[pathlib.Path]:
    if not folder.is_dir():
        return []
    found = (
        p
        for p in folder.rglob("*")
        if p.is_file()
        and not any(part.startswith(".") for part in p.relative_to(MACOS).parts)
        and p.suffix in {**SOURCE_SUFFIXES, **HEADER_SUFFIXES, **OTHER_TYPES}
    )
    # Host-independent order: Windows paths compare case-insensitively,
    # POSIX paths case-sensitively.
    return sorted(found, key=lambda p: p.relative_to(MACOS).as_posix())


class Tree:
    """Builds PBXGroup objects that mirror the folders on disk."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self.groups: dict[pathlib.Path, list] = {}
        self.group_ids: dict[pathlib.Path, str] = {}
        self.file_ids: dict[pathlib.Path, str] = {}

    def file(self, path: pathlib.Path) -> str:
        if path in self.file_ids:
            return self.file_ids[path]
        rel = path.relative_to(MACOS).as_posix()
        suffix = path.suffix
        kind = {**SOURCE_SUFFIXES, **HEADER_SUFFIXES, **OTHER_TYPES}[suffix]
        body = {"isa": "PBXFileReference"}
        if suffix in (".swift", ".m", ".mm", ".c", ".cpp", ".h", ".hpp"):
            body["fileEncoding"] = 4
        body["lastKnownFileType"] = kind
        body["path"] = path.name
        body["sourceTree"] = "<group>"
        oid = self.project.add(ident("file", rel), path.name, body)
        self.file_ids[path] = oid
        self.groups.setdefault(path.parent, []).append(oid)
        self._ensure_group(path.parent)
        return oid

    def _ensure_group(self, folder: pathlib.Path) -> None:
        if folder in self.group_ids or folder == MACOS:
            return
        rel = folder.relative_to(MACOS).as_posix()
        self.group_ids[folder] = ident("group", rel)
        self.groups.setdefault(folder.parent, [])
        if folder.parent != MACOS:
            self._ensure_group(folder.parent)

    def emit_groups(self) -> list[str]:
        """Creates group objects; returns the top-level group identifiers."""
        top = []
        for folder in sorted(self.group_ids, key=lambda p: p.as_posix()):
            children = []
            subfolders = sorted(
                (f for f in self.group_ids if f.parent == folder),
                key=lambda p: p.name.lower(),
            )
            children.extend(Ref(self.group_ids[f]) for f in subfolders)
            files = sorted(self.groups.get(folder, []), key=lambda o: self.project.comments[o].lower())
            children.extend(Ref(o) for o in files)
            self.project.add(
                self.group_ids[folder],
                folder.name,
                {
                    "isa": "PBXGroup",
                    "children": children,
                    "path": folder.name,
                    "sourceTree": "<group>",
                },
            )
            if folder.parent == MACOS:
                top.append(self.group_ids[folder])
        return top


# --------------------------------------------------------------------------
# Project content
# --------------------------------------------------------------------------

# Identifiers from the Flutter macOS template.
T = {
    "project": "33CC10E52044A3C60003C045",
    "main_group": "33CC10E42044A3C60003C045",
    "products": "33CC10EE2044A3C60003C045",
    "frameworks_group": "D73912EC22F37F3D000D13A0",
    "flutter_group": "33CEB47122A05771004F2AC0",
    "runner": "33CC10EC2044A3C60003C045",
    "runner_tests": "331C80D4294CF70F00263BE5",
    "assemble": "33CC111A2044C6BA0003C045",
    "app_ref": "33CC10ED2044A3C60003C045",
    "tests_ref": "331C80D5294CF71000263BE5",
    "runner_sources": "33CC10E92044A3C60003C045",
    "runner_frameworks": "33CC10EA2044A3C60003C045",
    "runner_resources": "33CC10EB2044A3C60003C045",
    "bundle_framework": "33CC110E2044A8840003C045",
    "embed_script": "3399D490228B24CF009A79C7",
    "assemble_script": "33CC111E2044C6BF0003C045",
    "tests_sources": "331C80D1294CF70F00263BE5",
    "tests_frameworks": "331C80D2294CF70F00263BE5",
    "tests_resources": "331C80D3294CF70F00263BE5",
    "dep_assemble": "33CC11202044C79F0003C045",
    "proxy_assemble": "33CC111F2044C79F0003C045",
    "dep_runner": "331C80DA294CF71000263BE5",
    "proxy_runner": "331C80D9294CF71000263BE5",
    "registrant": "335BBD1A22A9A15E00E9071D",
    "registrant_build": "335BBD1B22A9A15E00E9071D",
    "assets": "33CC10F22044A3C60003C045",
    "assets_build": "33CC10F32044A3C60003C045",
    "mainmenu": "33CC10F42044A3C60003C045",
    "mainmenu_base": "33CC10F52044A3C60003C045",
    "mainmenu_build": "33CC10F62044A3C60003C045",
    "info_plist": "33CC10F72044A3C60003C045",
    "resources_group": "33CC11242044D66E0003C045",
    "flutter_debug": "33CEB47222A05771004F2AC0",
    "flutter_release": "33CEB47422A05771004F2AC0",
    "flutter_generated": "33CEB47722A0578A004F2AC0",
    "spm_ref": "78E0A7A72DC9AD7400C4905E",
    "spm_build": "78A318202AECB46A00862997",
    "spm_product": "78A3181F2AECB46A00862997",
    "spm_package": "781AD8BC2B33823900A9FFBB",
    "cfg_project_debug": "33CC10F92044A3C60003C045",
    "cfg_project_release": "33CC10FA2044A3C60003C045",
    "cfg_project_profile": "338D0CE9231458BD00FA5F75",
    "cfg_runner_debug": "33CC10FC2044A3C60003C045",
    "cfg_runner_release": "33CC10FD2044A3C60003C045",
    "cfg_runner_profile": "338D0CEA231458BD00FA5F75",
    "cfg_assemble_debug": "33CC111C2044C6BA0003C045",
    "cfg_assemble_release": "33CC111D2044C6BA0003C045",
    "cfg_assemble_profile": "338D0CEB231458BD00FA5F75",
    "cfg_tests_debug": "331C80DB294CF71000263BE5",
    "cfg_tests_release": "331C80DC294CF71000263BE5",
    "cfg_tests_profile": "331C80DD294CF71000263BE5",
    "cfglist_project": "33CC10E82044A3C60003C045",
    "cfglist_runner": "33CC10FB2044A3C60003C045",
    "cfglist_assemble": "33CC111B2044C6BA0003C045",
    "cfglist_tests": "331C80DE294CF71000263BE5",
}

PROJECT_SETTINGS = {
    "ALWAYS_SEARCH_USER_PATHS": "NO",
    "ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS": "YES",
    "CLANG_ANALYZER_NONNULL": "YES",
    "CLANG_ANALYZER_NUMBER_OBJECT_CONVERSION": "YES_AGGRESSIVE",
    "CLANG_CXX_LANGUAGE_STANDARD": "c++20",
    "CLANG_CXX_LIBRARY": "libc++",
    "CLANG_ENABLE_MODULES": "YES",
    "CLANG_ENABLE_OBJC_ARC": "YES",
    "CLANG_WARN_BLOCK_CAPTURE_AUTORELEASING": "YES",
    "CLANG_WARN_BOOL_CONVERSION": "YES",
    "CLANG_WARN_CONSTANT_CONVERSION": "YES",
    "CLANG_WARN_DEPRECATED_OBJC_IMPLEMENTATIONS": "YES",
    "CLANG_WARN_DIRECT_OBJC_ISA_USAGE": "YES_ERROR",
    "CLANG_WARN_DOCUMENTATION_COMMENTS": "YES",
    "CLANG_WARN_EMPTY_BODY": "YES",
    "CLANG_WARN_ENUM_CONVERSION": "YES",
    "CLANG_WARN_INFINITE_RECURSION": "YES",
    "CLANG_WARN_INT_CONVERSION": "YES",
    "CLANG_WARN_NON_LITERAL_NULL_CONVERSION": "YES",
    "CLANG_WARN_OBJC_LITERAL_CONVERSION": "YES",
    "CLANG_WARN_OBJC_ROOT_CLASS": "YES_ERROR",
    "CLANG_WARN_RANGE_LOOP_ANALYSIS": "YES",
    "CLANG_WARN_SUSPICIOUS_MOVE": "YES",
    "CODE_SIGN_IDENTITY": "-",
    "COPY_PHASE_STRIP": "NO",
    "DEAD_CODE_STRIPPING": "YES",
    "ENABLE_STRICT_OBJC_MSGSEND": "YES",
    "ENABLE_USER_SCRIPT_SANDBOXING": "NO",
    "GCC_C_LANGUAGE_STANDARD": "gnu11",
    "GCC_NO_COMMON_BLOCKS": "YES",
    "GCC_WARN_64_TO_32_BIT_CONVERSION": "YES",
    "GCC_WARN_ABOUT_RETURN_TYPE": "YES_ERROR",
    "GCC_WARN_UNINITIALIZED_AUTOS": "YES_AGGRESSIVE",
    "GCC_WARN_UNUSED_FUNCTION": "YES",
    "GCC_WARN_UNUSED_VARIABLE": "YES",
    "MACOSX_DEPLOYMENT_TARGET": "13.0",
    "SDKROOT": "macosx",
}


def project_config(name: str) -> dict:
    settings = dict(PROJECT_SETTINGS)
    if name == "Debug":
        settings.update(
            {
                "DEBUG_INFORMATION_FORMAT": "dwarf",
                "ENABLE_TESTABILITY": "YES",
                "GCC_DYNAMIC_NO_PIC": "NO",
                "GCC_OPTIMIZATION_LEVEL": "0",
                "GCC_PREPROCESSOR_DEFINITIONS": ["DEBUG=1", "$(inherited)"],
                "MTL_ENABLE_DEBUG_INFO": "YES",
                "ONLY_ACTIVE_ARCH": "YES",
                "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG",
                "SWIFT_OPTIMIZATION_LEVEL": "-Onone",
            }
        )
    else:
        settings.update(
            {
                "DEBUG_INFORMATION_FORMAT": "dwarf-with-dsym",
                "ENABLE_NS_ASSERTIONS": "NO",
                "MTL_ENABLE_DEBUG_INFO": "NO",
                "SWIFT_COMPILATION_MODE": "wholemodule",
                "SWIFT_OPTIMIZATION_LEVEL": "-O",
            }
        )
    return dict(sorted(settings.items()))


def build() -> str:
    p = Project()
    tree = Tree(p)

    runner_dir = MACOS / "Runner"
    shared_dir = MACOS / "Shared"
    tunnel_dir = MACOS / "PacketTunnel"
    tests_dir = MACOS / "RunnerTests"
    tunnel_tests_dir = MACOS / "TunnelTests"

    template_runner_files = {
        runner_dir / "AppDelegate.swift": ("33CC10F02044A3C60003C045", "33CC10F12044A3C60003C045"),
        runner_dir / "MainFlutterWindow.swift": ("33CC11122044BFA00003C045", "33CC11132044BFA00003C045"),
        tests_dir / "RunnerTests.swift": ("331C80D7294CF71000263BE5", "331C80D8294CF71000263BE5"),
    }
    template_configs = {
        runner_dir / "Configs" / "AppInfo.xcconfig": "33E5194F232828860026EE4D",
        runner_dir / "Configs" / "Debug.xcconfig": "9740EEB21CF90195004384FC",
        runner_dir / "Configs" / "Release.xcconfig": "7AFA3C8E1D35360C0083082E",
        runner_dir / "Configs" / "Warnings.xcconfig": "333000ED22D3DE5D00554162",
        runner_dir / "DebugProfile.entitlements": "33E51913231747F40026EE4D",
        runner_dir / "Release.entitlements": "33E51914231749380026EE4D",
    }

    # Pre-register template file references so their identifiers survive.
    for path, (file_id, _) in template_runner_files.items():
        tree.file_ids[path] = file_id
    for path, file_id in template_configs.items():
        tree.file_ids[path] = file_id

    def register(path: pathlib.Path) -> str:
        if path in tree.file_ids and tree.file_ids[path] not in p.objects:
            oid = tree.file_ids[path]
            body = {
                "isa": "PBXFileReference",
            }
            if path.suffix in (".swift", ".m", ".mm", ".h"):
                body["fileEncoding"] = 4
            body["lastKnownFileType"] = {**SOURCE_SUFFIXES, **HEADER_SUFFIXES, **OTHER_TYPES}[path.suffix]
            body["path"] = path.name
            body["sourceTree"] = "<group>"
            p.add(oid, path.name, body)
            tree.groups.setdefault(path.parent, []).append(oid)
            tree._ensure_group(path.parent)
            return oid
        return tree.file(path)

    def build_file(target: str, path: pathlib.Path, file_id: str, phase: str) -> Ref:
        rel = path.relative_to(MACOS).as_posix()
        preset = template_runner_files.get(path)
        oid = preset[1] if preset and target in ("Runner", "RunnerTests") else ident("build", target, rel)
        p.add(oid, f"{path.name} in {phase}", {"isa": "PBXBuildFile", "fileRef": Ref(file_id)})
        return Ref(oid)

    runner_sources: list[Ref] = []
    tunnel_sources: list[Ref] = []
    tests_sources: list[Ref] = []
    tunnel_tests_sources: list[Ref] = []

    # Template resources that are not plain files.
    resource_like = {runner_dir / "Info.plist", runner_dir / "Assets.xcassets", runner_dir / "Base.lproj" / "MainMenu.xib"}

    for path in discover(runner_dir):
        if path in resource_like:
            continue
        fid = register(path)
        if path.suffix in SOURCE_SUFFIXES:
            runner_sources.append(build_file("Runner", path, fid, "Sources"))
    for path in discover(shared_dir):
        fid = register(path)
        if path.suffix in SOURCE_SUFFIXES:
            runner_sources.append(build_file("Runner", path, fid, "Sources"))
            tunnel_sources.append(build_file("PacketTunnel", path, fid, "Sources"))
            tunnel_tests_sources.append(build_file("TunnelTests", path, fid, "Sources"))
    for path in discover(tunnel_dir):
        fid = register(path)
        if path.suffix in SOURCE_SUFFIXES:
            tunnel_sources.append(build_file("PacketTunnel", path, fid, "Sources"))
            # main.swift starts the extension process; a test bundle has none.
            if path != tunnel_dir / "main.swift":
                tunnel_tests_sources.append(build_file("TunnelTests", path, fid, "Sources"))
    for path in discover(tests_dir):
        fid = register(path)
        if path.suffix in SOURCE_SUFFIXES:
            tests_sources.append(build_file("RunnerTests", path, fid, "Sources"))
    for path in discover(tunnel_tests_dir):
        fid = register(path)
        if path.suffix in SOURCE_SUFFIXES:
            tunnel_tests_sources.append(build_file("TunnelTests", path, fid, "Sources"))

    # Template-only references.
    p.add(T["registrant"], "GeneratedPluginRegistrant.swift", {
        "isa": "PBXFileReference", "fileEncoding": 4, "lastKnownFileType": "sourcecode.swift",
        "path": "GeneratedPluginRegistrant.swift", "sourceTree": "<group>"})
    p.add(T["registrant_build"], "GeneratedPluginRegistrant.swift in Sources", {
        "isa": "PBXBuildFile", "fileRef": Ref(T["registrant"])})
    runner_sources.append(Ref(T["registrant_build"]))
    p.add(T["assets"], "Assets.xcassets", {
        "isa": "PBXFileReference", "lastKnownFileType": "folder.assetcatalog", "name": "Assets.xcassets",
        "path": "Runner/Assets.xcassets", "sourceTree": "<group>"})
    p.add(T["assets_build"], "Assets.xcassets in Resources", {"isa": "PBXBuildFile", "fileRef": Ref(T["assets"])})
    p.add(T["mainmenu_base"], "Base", {
        "isa": "PBXFileReference", "lastKnownFileType": "file.xib", "name": "Base",
        "path": "Base.lproj/MainMenu.xib", "sourceTree": "<group>"})
    p.add(T["mainmenu"], "MainMenu.xib", {
        "isa": "PBXVariantGroup", "children": [Ref(T["mainmenu_base"])], "name": "MainMenu.xib",
        "path": "Runner", "sourceTree": "<group>"})
    p.add(T["mainmenu_build"], "MainMenu.xib in Resources", {"isa": "PBXBuildFile", "fileRef": Ref(T["mainmenu"])})
    p.add(T["info_plist"], "Info.plist", {
        "isa": "PBXFileReference", "lastKnownFileType": "text.plist.xml", "name": "Info.plist",
        "path": "Runner/Info.plist", "sourceTree": "<group>"})
    p.add(T["resources_group"], "Resources", {
        "isa": "PBXGroup", "children": [Ref(T["assets"]), Ref(T["mainmenu"]), Ref(T["info_plist"])],
        "name": "Resources", "path": "..", "sourceTree": "<group>"})
    p.add(T["flutter_debug"], "Flutter-Debug.xcconfig", {
        "isa": "PBXFileReference", "lastKnownFileType": "text.xcconfig", "path": "Flutter-Debug.xcconfig", "sourceTree": "<group>"})
    p.add(T["flutter_release"], "Flutter-Release.xcconfig", {
        "isa": "PBXFileReference", "lastKnownFileType": "text.xcconfig", "path": "Flutter-Release.xcconfig", "sourceTree": "<group>"})
    p.add(T["flutter_generated"], "Flutter-Generated.xcconfig", {
        "isa": "PBXFileReference", "lastKnownFileType": "text.xcconfig", "name": "Flutter-Generated.xcconfig",
        "path": "ephemeral/Flutter-Generated.xcconfig", "sourceTree": "<group>"})
    p.add(T["spm_ref"], "FlutterGeneratedPluginSwiftPackage", {
        "isa": "PBXFileReference", "lastKnownFileType": "wrapper", "name": "FlutterGeneratedPluginSwiftPackage",
        "path": "ephemeral/Packages/FlutterGeneratedPluginSwiftPackage", "sourceTree": "<group>"})
    p.add(T["flutter_group"], "Flutter", {
        "isa": "PBXGroup",
        "children": [Ref(T["spm_ref"]), Ref(T["registrant"]), Ref(T["flutter_debug"]),
                     Ref(T["flutter_release"]), Ref(T["flutter_generated"])],
        "path": "Flutter", "sourceTree": "<group>"})
    p.add(T["spm_build"], "FlutterGeneratedPluginSwiftPackage in Frameworks", {
        "isa": "PBXBuildFile", "productRef": Ref(T["spm_product"])})
    p.add(T["spm_product"], "FlutterGeneratedPluginSwiftPackage", {
        "isa": "XCSwiftPackageProductDependency", "productName": "FlutterGeneratedPluginSwiftPackage"})
    p.add(T["spm_package"], 'XCLocalSwiftPackageReference "Flutter/ephemeral/Packages/FlutterGeneratedPluginSwiftPackage"', {
        "isa": "XCLocalSwiftPackageReference",
        "relativePath": "Flutter/ephemeral/Packages/FlutterGeneratedPluginSwiftPackage"})

    # System frameworks.
    def sdk_framework(name: str) -> str:
        return p.add(ident("sdkframework", name), f"{name}.framework", {
            "isa": "PBXFileReference", "lastKnownFileType": "wrapper.framework",
            "name": f"{name}.framework", "path": f"System/Library/Frameworks/{name}.framework",
            "sourceTree": "SDKROOT"})

    def sdk_library(name: str) -> str:
        return p.add(ident("sdklibrary", name), name, {
            "isa": "PBXFileReference", "lastKnownFileType": "sourcecode.text-based-dylib-definition",
            "name": name, "path": f"usr/lib/{name}", "sourceTree": "SDKROOT"})

    frameworks = {
        name: sdk_framework(name)
        for name in ("NetworkExtension", "SystemExtensions", "ServiceManagement", "Security",
                     "SystemConfiguration", "UserNotifications", "CryptoKit", "Network")
    }
    libresolv = sdk_library("libresolv.tbd")

    def link(target: str, ref_id: str, label: str) -> Ref:
        return Ref(p.add(ident("link", target, label), f"{label} in Frameworks",
                         {"isa": "PBXBuildFile", "fileRef": Ref(ref_id)}))

    runner_links = [Ref(T["spm_build"])] + [
        link("Runner", frameworks[n], f"{n}.framework")
        for n in ("NetworkExtension", "SystemExtensions", "ServiceManagement", "Security",
                  "SystemConfiguration", "UserNotifications")
    ]

    def tunnel_link(target: str) -> list[Ref]:
        return [
            link(target, frameworks[n], f"{n}.framework")
            for n in ("NetworkExtension", "Security", "SystemConfiguration", "Network")
        ] + [link(target, libresolv, "libresolv.tbd")]

    tunnel_links = tunnel_link("PacketTunnel")
    tunnel_tests_links = tunnel_link("TunnelTests")

    p.add(T["frameworks_group"], "Frameworks", {
        "isa": "PBXGroup",
        "children": [Ref(frameworks[n]) for n in sorted(frameworks)] + [Ref(libresolv)],
        "name": "Frameworks", "sourceTree": "<group>"})

    # Products.
    p.add(T["app_ref"], APP_PRODUCT, {
        "isa": "PBXFileReference", "explicitFileType": "wrapper.application", "includeInIndex": 0,
        "path": APP_PRODUCT, "sourceTree": "BUILT_PRODUCTS_DIR"})
    p.add(T["tests_ref"], "RunnerTests.xctest", {
        "isa": "PBXFileReference", "explicitFileType": "wrapper.cfbundle", "includeInIndex": 0,
        "path": "RunnerTests.xctest", "sourceTree": "BUILT_PRODUCTS_DIR"})
    ext_ref = p.add(ident("product", "PacketTunnel"), EXTENSION_PRODUCT, {
        "isa": "PBXFileReference", "explicitFileType": "wrapper.system-extension", "includeInIndex": 0,
        "path": EXTENSION_PRODUCT, "sourceTree": "BUILT_PRODUCTS_DIR"})
    tunnel_tests_ref = p.add(ident("product", "TunnelTests"), "TunnelTests.xctest", {
        "isa": "PBXFileReference", "explicitFileType": "wrapper.cfbundle", "includeInIndex": 0,
        "path": "TunnelTests.xctest", "sourceTree": "BUILT_PRODUCTS_DIR"})
    p.add(T["products"], "Products", {
        "isa": "PBXGroup",
        "children": [Ref(T["app_ref"]), Ref(T["tests_ref"]), Ref(ext_ref), Ref(tunnel_tests_ref)],
        "name": "Products", "sourceTree": "<group>"})

    # Share the address cases with Dart. The hosted RunnerTests cannot
    # rely on reading the checkout from the application sandbox.
    relay_cases = "stealth_relay_addresses.json"
    relay_ref = p.add(ident("fixture", relay_cases), relay_cases, {
        "isa": "PBXFileReference", "lastKnownFileType": "text.json",
        "name": relay_cases, "path": "../test/fixtures/" + relay_cases, "sourceTree": "SOURCE_ROOT"})

    def relay_fixture(target: str) -> Ref:
        return Ref(p.add(ident("fixture", target, relay_cases), relay_cases + " in Resources", {
            "isa": "PBXBuildFile", "fileRef": Ref(relay_ref)}))

    # Groups mirroring the folders.
    top_groups = tree.emit_groups()
    runner_group = tree.group_ids[runner_dir]
    p.objects[runner_group]["children"].append(Ref(T["resources_group"]))
    main_children = [Ref(g) for g in top_groups if g == runner_group]
    main_children += [Ref(g) for g in top_groups if g != runner_group]
    main_children += [Ref(relay_ref), Ref(T["flutter_group"]), Ref(T["products"]), Ref(T["frameworks_group"])]
    p.add(T["main_group"], "", {"isa": "PBXGroup", "children": main_children, "sourceTree": "<group>"})
    p.comments[T["main_group"]] = ""

    # Build phases.
    def phase(oid: str, isa: str, label: str, files: list, **extra) -> str:
        body = {"isa": isa, "buildActionMask": 2147483647}
        body.update(extra)
        body["files"] = files
        body["runOnlyForDeploymentPostprocessing"] = 0
        return p.add(oid, label, body)

    phase(T["runner_sources"], "PBXSourcesBuildPhase", "Sources", runner_sources)
    phase(T["runner_frameworks"], "PBXFrameworksBuildPhase", "Frameworks", runner_links)
    phase(T["runner_resources"], "PBXResourcesBuildPhase", "Resources",
          [Ref(T["assets_build"]), Ref(T["mainmenu_build"])])
    phase(T["bundle_framework"], "PBXCopyFilesBuildPhase", "Bundle Framework", [],
          dstPath="", dstSubfolderSpec=10, name="Bundle Framework")
    embed_ext_build = p.add(ident("embed", "PacketTunnel"), f"{EXTENSION_PRODUCT} in Embed System Extensions", {
        "isa": "PBXBuildFile", "fileRef": Ref(ext_ref),
        "settings": {"ATTRIBUTES": ["RemoveHeadersOnCopy"]}})
    embed_ext_phase = phase(ident("phase", "embed-system-extensions"), "PBXCopyFilesBuildPhase",
                            "Embed System Extensions", [Ref(embed_ext_build)],
                            dstPath="$(SYSTEM_EXTENSIONS_FOLDER_PATH)", dstSubfolderSpec=16,
                            name="Embed System Extensions")
    p.add(T["embed_script"], "ShellScript", {
        "isa": "PBXShellScriptBuildPhase", "alwaysOutOfDate": 1, "buildActionMask": 2147483647,
        "files": [], "inputFileListPaths": [], "inputPaths": [], "outputFileListPaths": [], "outputPaths": [],
        "runOnlyForDeploymentPostprocessing": 0, "shellPath": "/bin/sh",
        "shellScript": 'echo "$PRODUCT_NAME.app" > "$PROJECT_DIR"/Flutter/ephemeral/.app_filename && "$FLUTTER_ROOT"/packages/flutter_tools/bin/macos_assemble.sh embed\n'})
    p.add(T["assemble_script"], "ShellScript", {
        "isa": "PBXShellScriptBuildPhase", "buildActionMask": 2147483647, "files": [],
        "inputFileListPaths": ["Flutter/ephemeral/FlutterInputs.xcfilelist"],
        "inputPaths": ["Flutter/ephemeral/tripwire"],
        "outputFileListPaths": ["Flutter/ephemeral/FlutterOutputs.xcfilelist"], "outputPaths": [],
        "runOnlyForDeploymentPostprocessing": 0, "shellPath": "/bin/sh",
        "shellScript": '"$FLUTTER_ROOT"/packages/flutter_tools/bin/macos_assemble.sh && touch Flutter/ephemeral/tripwire'})

    tunnel_sources_phase = phase(ident("phase", "tunnel-sources"), "PBXSourcesBuildPhase", "Sources", tunnel_sources)
    tunnel_frameworks_phase = phase(ident("phase", "tunnel-frameworks"), "PBXFrameworksBuildPhase", "Frameworks", tunnel_links)
    tunnel_resources_phase = phase(ident("phase", "tunnel-resources"), "PBXResourcesBuildPhase", "Resources", [])
    native_script = p.add(ident("phase", "native-engines"), "Build native engines", {
        "isa": "PBXShellScriptBuildPhase", "alwaysOutOfDate": 1, "buildActionMask": 2147483647, "files": [],
        "inputFileListPaths": [], "inputPaths": [], "name": "Build native engines",
        "outputFileListPaths": [], "outputPaths": ["$(FUZE_XCODE_NATIVE_DIR)/lib/libfuzeengine.a"],
        "runOnlyForDeploymentPostprocessing": 0,
        "shellPath": "/bin/sh",
        "shellScript": 'set -e\n/bin/bash "$PROJECT_DIR/../tools/build-native.sh" --from-xcode\n'})

    phase(T["tests_sources"], "PBXSourcesBuildPhase", "Sources", tests_sources)
    phase(T["tests_frameworks"], "PBXFrameworksBuildPhase", "Frameworks", [])
    phase(T["tests_resources"], "PBXResourcesBuildPhase", "Resources", [relay_fixture("RunnerTests")])

    tunnel_tests_sources_phase = phase(ident("phase", "tunnel-tests-sources"), "PBXSourcesBuildPhase",
                                       "Sources", tunnel_tests_sources)
    tunnel_tests_frameworks_phase = phase(ident("phase", "tunnel-tests-frameworks"), "PBXFrameworksBuildPhase",
                                          "Frameworks", tunnel_tests_links)
    tunnel_tests_resources_phase = phase(ident("phase", "tunnel-tests-resources"), "PBXResourcesBuildPhase",
                                         "Resources", [relay_fixture("TunnelTests")])

    # Dependencies.
    p.add(T["proxy_assemble"], "PBXContainerItemProxy", {
        "isa": "PBXContainerItemProxy", "containerPortal": Ref(T["project"]), "proxyType": 1,
        "remoteGlobalIDString": T["assemble"], "remoteInfo": "FLX"})
    p.add(T["dep_assemble"], "PBXTargetDependency", {
        "isa": "PBXTargetDependency", "target": Ref(T["assemble"]), "targetProxy": Ref(T["proxy_assemble"])})
    p.add(T["proxy_runner"], "PBXContainerItemProxy", {
        "isa": "PBXContainerItemProxy", "containerPortal": Ref(T["project"]), "proxyType": 1,
        "remoteGlobalIDString": T["runner"], "remoteInfo": "Runner"})
    p.add(T["dep_runner"], "PBXTargetDependency", {
        "isa": "PBXTargetDependency", "target": Ref(T["runner"]), "targetProxy": Ref(T["proxy_runner"])})
    tunnel_target = ident("target", "PacketTunnel")
    proxy_tunnel = p.add(ident("proxy", "PacketTunnel"), "PBXContainerItemProxy", {
        "isa": "PBXContainerItemProxy", "containerPortal": Ref(T["project"]), "proxyType": 1,
        "remoteGlobalIDString": tunnel_target, "remoteInfo": "PacketTunnel"})
    dep_tunnel = p.add(ident("dependency", "PacketTunnel"), "PBXTargetDependency", {
        "isa": "PBXTargetDependency", "target": Ref(tunnel_target), "targetProxy": Ref(proxy_tunnel)})
    # TunnelTests links the native engines that the extension's phase builds.
    proxy_tests_tunnel = p.add(ident("proxy", "TunnelTests", "PacketTunnel"), "PBXContainerItemProxy", {
        "isa": "PBXContainerItemProxy", "containerPortal": Ref(T["project"]), "proxyType": 1,
        "remoteGlobalIDString": tunnel_target, "remoteInfo": "PacketTunnel"})
    dep_tests_tunnel = p.add(ident("dependency", "TunnelTests", "PacketTunnel"), "PBXTargetDependency", {
        "isa": "PBXTargetDependency", "target": Ref(tunnel_target), "targetProxy": Ref(proxy_tests_tunnel)})

    # Build configurations.
    def cfg(oid: str, name: str, settings: dict, base: str | None = None) -> str:
        body = {"isa": "XCBuildConfiguration"}
        if base:
            body["baseConfigurationReference"] = Ref(base)
        body["buildSettings"] = dict(sorted(settings.items()))
        body["name"] = name
        return p.add(oid, name, body)

    def cfg_list(oid: str, comment: str, ids: list[str]) -> str:
        return p.add(oid, comment, {
            "isa": "XCConfigurationList", "buildConfigurations": [Ref(i) for i in ids],
            "defaultConfigurationIsVisible": 0, "defaultConfigurationName": "Release"})

    xc_debug = template_configs[runner_dir / "Configs" / "Debug.xcconfig"]
    xc_release = template_configs[runner_dir / "Configs" / "Release.xcconfig"]
    xc_app = template_configs[runner_dir / "Configs" / "AppInfo.xcconfig"]

    cfg(T["cfg_project_debug"], "Debug", project_config("Debug"), xc_debug)
    cfg(T["cfg_project_release"], "Release", project_config("Release"), xc_release)
    cfg(T["cfg_project_profile"], "Profile", project_config("Profile"), xc_release)
    cfg_list(T["cfglist_project"], 'Build configuration list for PBXProject "Runner"',
             [T["cfg_project_debug"], T["cfg_project_release"], T["cfg_project_profile"]])

    def runner_settings(name: str) -> dict:
        return {
            "ASSETCATALOG_COMPILER_APPICON_NAME": "AppIcon",
            "CLANG_ENABLE_MODULES": "YES",
            "CODE_SIGN_ENTITLEMENTS": "$(FUZE_APP_ENTITLEMENTS)",
            "COMBINE_HIDPI_IMAGES": "YES",
            "INFOPLIST_FILE": "Runner/Info.plist",
            "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks"],
            "SWIFT_VERSION": "5.0",
            **({"SWIFT_OPTIMIZATION_LEVEL": "-Onone"} if name == "Debug" else {}),
        }

    cfg(T["cfg_runner_debug"], "Debug", runner_settings("Debug"), xc_app)
    cfg(T["cfg_runner_release"], "Release", runner_settings("Release"), xc_app)
    cfg(T["cfg_runner_profile"], "Profile", runner_settings("Profile"), xc_app)
    cfg_list(T["cfglist_runner"], 'Build configuration list for PBXNativeTarget "Runner"',
             [T["cfg_runner_debug"], T["cfg_runner_release"], T["cfg_runner_profile"]])

    tunnel_xcconfig = tree.file_ids.get(tunnel_dir / "Configs" / "PacketTunnel.xcconfig")
    tunnel_cfgs = []
    for name in ("Debug", "Release", "Profile"):
        tunnel_cfgs.append(cfg(ident("config", "PacketTunnel", name), name, {
            "SWIFT_VERSION": "5.0",
            **({"SWIFT_OPTIMIZATION_LEVEL": "-Onone"} if name == "Debug" else {}),
        }, tunnel_xcconfig))
    tunnel_cfglist = cfg_list(ident("configlist", "PacketTunnel"),
                              'Build configuration list for PBXNativeTarget "PacketTunnel"', tunnel_cfgs)

    for key, name in (("cfg_assemble_debug", "Debug"), ("cfg_assemble_release", "Release"),
                      ("cfg_assemble_profile", "Profile")):
        cfg(T[key], name, {"CODE_SIGN_STYLE": "Manual", "PRODUCT_NAME": "$(TARGET_NAME)"})
    cfg_list(T["cfglist_assemble"], 'Build configuration list for PBXAggregateTarget "Flutter Assemble"',
             [T["cfg_assemble_debug"], T["cfg_assemble_release"], T["cfg_assemble_profile"]])

    for key, name in (("cfg_tests_debug", "Debug"), ("cfg_tests_release", "Release"),
                      ("cfg_tests_profile", "Profile")):
        cfg(T[key], name, {
            "BUNDLE_LOADER": "$(TEST_HOST)",
            "CURRENT_PROJECT_VERSION": "1",
            "GENERATE_INFOPLIST_FILE": "YES",
            "MARKETING_VERSION": "1.0",
            "PRODUCT_BUNDLE_IDENTIFIER": "com.fuzevpn.app.RunnerTests",
            "PRODUCT_NAME": "$(TARGET_NAME)",
            "SWIFT_VERSION": "5.0",
            "TEST_HOST": "$(BUILT_PRODUCTS_DIR)/FuzeVPN.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/FuzeVPN",
        })
    cfg_list(T["cfglist_tests"], 'Build configuration list for PBXNativeTarget "RunnerTests"',
             [T["cfg_tests_debug"], T["cfg_tests_release"], T["cfg_tests_profile"]])

    # The extension's own settings, engines included, for a bundle that no
    # application hosts.
    tunnel_tests_cfgs = []
    for name in ("Debug", "Release", "Profile"):
        tunnel_tests_cfgs.append(cfg(ident("config", "TunnelTests", name), name, {
            "CODE_SIGN_ENTITLEMENTS": "",
            "CURRENT_PROJECT_VERSION": "1",
            "GENERATE_INFOPLIST_FILE": "YES",
            "INFOPLIST_FILE": "",
            "MARKETING_VERSION": "1.0",
            "PRODUCT_BUNDLE_IDENTIFIER": "com.fuzevpn.app.TunnelTests",
            "PRODUCT_MODULE_NAME": "TunnelTests",
            "PRODUCT_NAME": "TunnelTests",
            "PROVISIONING_PROFILE_SPECIFIER": "",
            "SWIFT_VERSION": "5.0",
            **({"SWIFT_OPTIMIZATION_LEVEL": "-Onone"} if name == "Debug" else {}),
        }, tunnel_xcconfig))
    tunnel_tests_cfglist = cfg_list(ident("configlist", "TunnelTests"),
                                    'Build configuration list for PBXNativeTarget "TunnelTests"',
                                    tunnel_tests_cfgs)

    # Targets.
    p.add(T["assemble"], "Flutter Assemble", {
        "isa": "PBXAggregateTarget", "buildConfigurationList": Ref(T["cfglist_assemble"]),
        "buildPhases": [Ref(T["assemble_script"])], "dependencies": [], "name": "Flutter Assemble",
        "productName": "FLX"})
    p.add(T["runner"], "Runner", {
        "isa": "PBXNativeTarget", "buildConfigurationList": Ref(T["cfglist_runner"]),
        "buildPhases": [Ref(T["runner_sources"]), Ref(T["runner_frameworks"]), Ref(T["runner_resources"]),
                        Ref(T["bundle_framework"]), Ref(embed_ext_phase), Ref(T["embed_script"])],
        "buildRules": [], "dependencies": [Ref(T["dep_assemble"]), Ref(dep_tunnel)], "name": "Runner",
        "packageProductDependencies": [Ref(T["spm_product"])], "productName": "Runner",
        "productReference": Ref(T["app_ref"]), "productType": "com.apple.product-type.application"})
    p.add(tunnel_target, "PacketTunnel", {
        "isa": "PBXNativeTarget", "buildConfigurationList": Ref(tunnel_cfglist),
        "buildPhases": [Ref(native_script), Ref(tunnel_sources_phase), Ref(tunnel_frameworks_phase),
                        Ref(tunnel_resources_phase)],
        "buildRules": [], "dependencies": [], "name": "PacketTunnel", "productName": "PacketTunnel",
        "productReference": Ref(ext_ref), "productType": "com.apple.product-type.system-extension"})
    p.add(T["runner_tests"], "RunnerTests", {
        "isa": "PBXNativeTarget", "buildConfigurationList": Ref(T["cfglist_tests"]),
        "buildPhases": [Ref(T["tests_sources"]), Ref(T["tests_frameworks"]), Ref(T["tests_resources"])],
        "buildRules": [], "dependencies": [Ref(T["dep_runner"])], "name": "RunnerTests",
        "productName": "RunnerTests", "productReference": Ref(T["tests_ref"]),
        "productType": "com.apple.product-type.bundle.unit-test"})
    tunnel_tests_target = p.add(ident("target", "TunnelTests"), "TunnelTests", {
        "isa": "PBXNativeTarget", "buildConfigurationList": Ref(tunnel_tests_cfglist),
        "buildPhases": [Ref(tunnel_tests_sources_phase), Ref(tunnel_tests_frameworks_phase),
                        Ref(tunnel_tests_resources_phase)],
        "buildRules": [], "dependencies": [Ref(dep_tests_tunnel)], "name": "TunnelTests",
        "productName": "TunnelTests", "productReference": Ref(tunnel_tests_ref),
        "productType": "com.apple.product-type.bundle.unit-test"})

    p.add(T["project"], "Project object", {
        "isa": "PBXProject",
        "attributes": {
            "BuildIndependentTargetsInParallel": "YES",
            "LastSwiftUpdateCheck": "0920",
            "LastUpgradeCheck": "1510",
            "ORGANIZATIONNAME": "FuzeVPN",
            "TargetAttributes": {
                T["runner_tests"]: {"CreatedOnToolsVersion": "14.0", "TestTargetID": T["runner"]},
                T["runner"]: {"CreatedOnToolsVersion": "9.2", "LastSwiftMigration": "1100",
                              "ProvisioningStyle": "Manual"},
                tunnel_target: {"CreatedOnToolsVersion": "16.0", "ProvisioningStyle": "Manual"},
                tunnel_tests_target: {"CreatedOnToolsVersion": "16.0", "ProvisioningStyle": "Manual"},
                T["assemble"]: {"CreatedOnToolsVersion": "9.2", "ProvisioningStyle": "Manual"},
            },
        },
        "buildConfigurationList": Ref(T["cfglist_project"]),
        "compatibilityVersion": "Xcode 9.3",
        "developmentRegion": "en",
        "hasScannedForEncodings": 0,
        "knownRegions": ["en", "Base"],
        "mainGroup": Ref(T["main_group"]),
        "packageReferences": [Ref(T["spm_package"])],
        "productRefGroup": Ref(T["products"]),
        "projectDirPath": "",
        "projectRoot": "",
        "targets": [Ref(T["runner"]), Ref(tunnel_target), Ref(T["runner_tests"]), Ref(tunnel_tests_target),
                    Ref(T["assemble"])],
    })

    return p.render(T["project"])


def scheme_errors() -> list[str]:
    """Targets the shared scheme names wrongly, or test targets it leaves out."""
    targets = {
        T["runner"]: "Runner",
        T["runner_tests"]: "RunnerTests",
        ident("target", "TunnelTests"): "TunnelTests",
    }
    root = ElementTree.parse(SCHEME).getroot()
    errors = [
        f"unknown target {reference.get('BlueprintName')} ({reference.get('BlueprintIdentifier')})"
        for reference in root.iter("BuildableReference")
        if targets.get(reference.get("BlueprintIdentifier")) != reference.get("BlueprintName")
    ]
    tested = {
        reference.get("BlueprintName")
        for testable in root.iter("TestableReference")
        if testable.get("skipped") == "NO"
        for reference in testable.iter("BuildableReference")
    }
    errors += [f"{name} is not tested" for name in ("RunnerTests", "TunnelTests") if name not in tested]
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the project is out of date")
    args = parser.parse_args()
    text = build()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            print(f"{OUTPUT.relative_to(ROOT)} is out of date; run tools/xcode/generate_project.py",
                  file=sys.stderr)
            return 1
        errors = scheme_errors()
        for error in errors:
            print(f"{SCHEME.relative_to(ROOT)}: {error}", file=sys.stderr)
        return 1 if errors else 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(text.encode("utf-8"))
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

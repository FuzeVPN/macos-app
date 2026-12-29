#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stand-ins for the Apple tools that the release scripts call, for
tools/tests/release-scripts-test.sh. They keep submissions in the directory
$FAKE_STATE, read their answers there and write every call to its file `log`.
A signature is a file of the bundle, or beside the file it signs: it follows a
copy of the bundle.

    apple-tools.py <tool> <arguments of the tool>
"""

import datetime
import hashlib
import json
import os
import plistlib
import re
import shutil
import sys

STATE = os.environ["FAKE_STATE"]
TEAM = "ABCDE12345"
NAME = "Developer ID Application: FuzeVPN Test (%s)" % TEAM
CERTIFICATE = b"certificate in use"
FINGERPRINT = hashlib.sha1(CERTIFICATE).hexdigest().upper()


def state(name):
    return os.path.join(STATE, name)


def read(name, default=""):
    try:
        with open(state(name), encoding="utf-8") as stream:
            return stream.read().strip()
    except FileNotFoundError:
        return default


def write(path, data):
    with open(path, "wb") as stream:
        stream.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def signature_of(path):
    return os.path.join(path, ".signature") if os.path.isdir(path) else path + ".signature"


def option(arguments, name):
    return arguments[arguments.index(name) + 1] if name in arguments else None


def fail(message):
    sys.stderr.write(message + "\n")
    sys.exit(1)


def codesign(arguments):
    path = arguments[-1]
    signature = signature_of(path)
    if "--sign" in arguments:
        identity = option(arguments, "--sign")
        # The keychain holds the certificate in use and the one it renewed,
        # under the same name.
        if identity == NAME:
            fail("%s: ambiguous (matches two certificates)" % identity)
        if identity != FINGERPRINT:
            fail("%s: no identity found" % identity)
        entitlements = option(arguments, "--entitlements")
        data = b""
        if entitlements:
            with open(entitlements, "rb") as stream:
                data = stream.read()
        write(signature, data)
    elif "--verify" in arguments:
        if not os.path.exists(signature):
            fail("%s: code object is not signed at all" % path)
    elif "--display" in arguments:
        if not os.path.exists(signature):
            fail("%s: code object is not signed at all" % path)
        prefix = [item.split("=", 1)[1] for item in arguments if item.startswith("--extract-certificates=")]
        if prefix:
            write(prefix[0] + "0", CERTIFICATE)
            write(prefix[0] + "1", b"certificate authority")
        elif "--entitlements" in arguments:
            with open(signature, "rb") as stream:
                sys.stdout.write(stream.read().decode("utf-8"))
        else:
            team = read("extension-team", TEAM) if path.endswith(".systemextension") else TEAM
            sys.stderr.write("CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1\n"
                             "Authority=%s\nAuthority=Developer ID Certification Authority\n"
                             "Timestamp=1 Dec 2026\nTeamIdentifier=%s\n" % (NAME, team))


def security(arguments):
    if arguments[0] == "find-identity":
        print(read("identities"))
    elif arguments[0] == "cms":
        with open(option(arguments, "-i"), "rb") as stream:
            data = stream.read()
        if not data.startswith(b"<?xml"):
            fail("security: problem decoding")
        sys.stdout.write(data.decode("utf-8"))


def load(path):
    with open(path, "rb") as stream:
        return plistlib.load(stream)


def plutil(arguments):
    path = arguments[-1]
    try:
        value = load(path)
    except Exception:
        fail("%s: not a property list" % path)
    if "-extract" in arguments:
        for key in re.split(r"(?<!\\)\.", option(arguments, "-extract")):
            key = key.replace("\\.", ".")
            if key not in value:
                fail("no value at that key path")
            value = value[key]
        print(value)


def plist_buddy(arguments):
    command, path = option(arguments, "-c"), arguments[-1]
    verb, key_path = command.split(" ")[:2]
    root = value = load(path)
    keys = key_path.split(":")[1:]
    for key in keys[:-1]:
        value = value[key]
    if verb == "Print":
        if keys[-1] not in value:
            fail("Does Not Exist")
        print(value[keys[-1]])
        return
    if verb == "Delete":
        if keys[-1] not in value:
            fail("Does Not Exist")
        del value[keys[-1]]
    elif verb == "Set":
        value[keys[-1]] = command.split(" ", 2)[2]
    write(path, plistlib.dumps(root))


# A Mach-O magic followed by "<architecture> <minos> [platform or legacy]".
def slices(path):
    with open(path, "rb") as stream:
        if stream.read(4) not in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
            fail("%s: not a Mach-O file" % path)
        return [line.decode("ascii").split() for line in stream if line.strip()]


def otool(arguments):
    wanted = option(arguments, "-arch")
    for arch, minos, *rest in slices(arguments[-1]):
        if wanted in (None, arch):
            print("%s (architecture %s):" % (arguments[-1], arch))
            if rest == ["legacy"]:
                print("      cmd LC_VERSION_MIN_MACOSX\n  version %s\n      sdk 10.14" % minos)
            else:
                print("      cmd LC_BUILD_VERSION\n platform %s\n    minos %s\n      sdk 15.5"
                      % (rest[0] if rest else "1", minos))
            print(read("%s.%s.loads" % (os.path.basename(arguments[-1]), arch)))


def ditto(arguments):
    if "-c" in arguments:
        write(arguments[-1], b"zip")
        return
    source, target = arguments[-2:]
    shutil.copytree(source, target, symlinks=True, dirs_exist_ok=True)


def hdiutil(arguments):
    if arguments[0] == "create":
        shutil.rmtree(state("dmg"), ignore_errors=True)
        shutil.copytree(option(arguments, "-srcfolder"), state("dmg"), symlinks=True)
        write(arguments[-1], b"dmg")


def notarytool(arguments):
    command = arguments[0]
    def status():
        if read("pause-dmg") and read(arguments[1]).endswith(".dmg"):
            return "In Progress"
        return read("notarization-status", "Accepted")
    if command == "submit":
        name = os.path.basename(arguments[1])
        identifier = "submission-%d" % (len([item for item in os.listdir(STATE) if item.startswith("submission-")]) + 1)
        write(state(identifier), name)
        print(json.dumps({"id": identifier, "message": "Successfully uploaded file", "path": arguments[1]}))
    elif command == "info":
        if not os.path.exists(state(arguments[1])):
            fail("Submission does not exist")
        print(json.dumps({"id": arguments[1], "name": read(arguments[1]),
                          "status": status(),
                          "createdDate": datetime.datetime(2026, 12, 1).isoformat()}))
    elif command == "wait":
        if status() == "In Progress":
            fail("Timeout was reached before processing completed.")
        replace = read("replace-during-wait")
        if replace:
            write(replace, b"unrelated package")


def xcrun(arguments):
    if arguments[0] == "notarytool":
        notarytool(arguments[1:])
    elif arguments[0] == "stapler" and arguments[-1].endswith(".app"):
        ticket = os.path.join(arguments[-1], "Contents", "CodeResources")
        if arguments[1] == "staple":
            write(ticket, b"application ticket")
        elif arguments[1] == "validate" and not os.path.isfile(ticket):
            fail("missing application ticket")
    elif arguments[:2] == ["stapler", "staple"] and arguments[-1].endswith(".dmg"):
        with open(arguments[-1], "ab") as stream:
            stream.write(b"+ticket")


def spctl(arguments):
    if read("stop-before-package") and arguments[-1].endswith(".app"):
        fail("interrupted after application stapling")
    print("accepted\nsource=Notarized Developer ID")


TOOLS = {
    "codesign": codesign,
    "ditto": ditto,
    "hdiutil": hdiutil,
    "lipo": lambda arguments: print(" ".join(slice_[0] for slice_ in slices(arguments[-1]))),
    "otool": otool,
    "PlistBuddy": plist_buddy,
    "plutil": plutil,
    "security": security,
    "spctl": spctl,
    "xattr": lambda arguments: None,
    "xcrun": xcrun,
}


def main():
    # Python on Windows would end lines with CR LF.
    sys.stdout.reconfigure(newline="\n")
    with open(state("log"), "a", encoding="utf-8", newline="\n") as log:
        log.write(" ".join(sys.argv[1:]).replace("\\", "/") + "\n")
    TOOLS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()

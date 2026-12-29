#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bind the active Apple submission to the release and the submitted bytes."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def app_digest(app):
    # A new ditto ZIP can have different timestamps on resume. Fingerprint
    # the signed bundle itself, including links, executable bits and nested code.
    if not app.is_dir() or app.is_symlink():
        raise ValueError(f"expected an application bundle at {app}")
    entries = {}
    for path in app.rglob("*"):
        name = path.relative_to(app).as_posix()
        if path.is_symlink():
            entries[name] = ["link", os.readlink(path)]
        elif path.is_file():
            entries[name] = ["file", path.stat().st_mode & 0o777, digest(path)]
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def swap_bundles(active, staged):
    """Exchange two nonempty directories without ever hiding the application."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        # renamex_np(..., RENAME_SWAP) on the release Mac.
        result = libc.renamex_np(os.fsencode(active), os.fsencode(staged), 2)
    elif sys.platform == "linux":
        # Same-filesystem RENAME_EXCHANGE for the release tests.
        result = libc.renameat2(-100, os.fsencode(active), -100, os.fsencode(staged), 2)
    else:
        raise ValueError("atomic bundle exchange requires macOS or Linux")
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(active))


def main(args):
    directory = args.app.parent
    receipt = directory / "notarization-receipt.json"
    image = args.file.suffix == ".dmg"
    # The bundle is stapled between the two submissions. For a disk image,
    # also bind the exact stapled app present when the image was submitted.
    identity = {
        "id": args.submission,
        "name": args.file.name,
        "manifest": digest(directory / "release-material.json"),
    }
    signed_app = app_digest(args.app)
    if image:
        identity["application"] = signed_app
    current = digest(args.file) if image else signed_app
    if args.action == "measure":
        print(current)
        return
    if not args.submission:
        raise ValueError("missing submission identifier")
    if args.action == "submit":
        if current != args.expected:
            raise ValueError("release changed during submission")
        record = dict(identity, submitted=current)
    else:
        record = json.loads(receipt.read_text(encoding="utf-8"))
        if any(record.get(key) != value for key, value in identity.items()):
            raise ValueError("submission does not match the notarization receipt")
        if current not in (record.get("submitted"), record.get("stapled")):
            raise ValueError("release bytes differ from the notarization receipt")
        if args.action == "check":
            if args.staged and (image or app_digest(args.staged) != current):
                raise ValueError("staged application differs from the submitted application")
            print("stapled" if current == record.get("stapled") else "submitted")
            return
        # Record both digests before replacing the submitted artefact. An
        # interruption on either side of the atomic rename is recoverable.
        if not args.staged:
            raise ValueError("missing staged package")
        if image:
            record["stapled"] = digest(args.staged)
        else:
            stage = args.staged.parent
            if (stage.parent != directory or not stage.name.startswith(".stapling.")
                    or stage.is_symlink() or args.staged.name != args.app.name):
                raise ValueError("expected the staged bundle next to the application")
            record["stapled"] = app_digest(args.staged)
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as out:
        json.dump(record, out, sort_keys=True, indent=2)
        out.write("\n")
    os.replace(out.name, receipt)
    if args.action == "stage" and not image:
        swap_bundles(args.app, args.staged)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("file", type=Path)
    parser.add_argument("action", choices=("measure", "submit", "check", "stage"))
    parser.add_argument("submission", nargs="?")
    parser.add_argument("--expected")
    parser.add_argument("--staged", type=Path)
    try:
        main(parser.parse_args())
    except (OSError, ValueError) as error:
        sys.exit(f"error: notarization receipt: {error}")

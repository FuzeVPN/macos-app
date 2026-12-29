#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Checks a Developer ID provisioning profile and completes an entitlements
file for it, as Xcode does when it signs. Used by tools/sign-macos.sh and
tools/check-bundle.sh, which compares the result with a signature.

    signing-profile.py --profile <decoded profile> --name <name in messages>
        --team <Team ID> --bundle <bundle identifier>
        --certificate <SHA-1 of the signing certificate>
        --entitlements <source .entitlements>
        (--output <file> | --verify <signed plist> <application bundle identifier>)

The profile is the property list that `security cms -D -i <profile>` prints.
It must belong to the team and to the bundle, hold the signing certificate,
be a distribution profile that has not expired, and grant every restricted
entitlement of the source file: macOS kills a program whose entitlements its
profile does not grant, although its signature is valid and notarized.

The written file is the source file with $(TeamIdentifierPrefix) and
$(AppIdentifierPrefix) replaced, plus the application identifier and the team
identifier of the profile.
"""

import argparse
import datetime
import hashlib
import plistlib
import re
import sys

APPLICATION_IDENTIFIER = "com.apple.application-identifier"
TEAM_IDENTIFIER = "com.apple.developer.team-identifier"
KEYCHAIN_GROUPS = "keychain-access-groups"


def restricted(key):
    """Whether only a provisioning profile can grant the entitlement."""
    return key.startswith("com.apple.developer.") or key == KEYCHAIN_GROUPS


class ProfileError(Exception):
    pass


def granted(requested, allowed):
    """Whether the profile value `allowed` covers the `requested` one. The
    keychain groups of a profile end with a wildcard: <Team ID>.*"""
    if isinstance(requested, list):
        if not isinstance(allowed, list) or not all(isinstance(item, str) for item in requested + allowed):
            return False
        return all(any(item == entry or (entry.endswith("*") and item.startswith(entry[:-1])) for entry in allowed)
                   for item in requested)
    return type(requested) is type(allowed) and requested == allowed


def expand(value, prefixes):
    if isinstance(value, dict):
        return {key: expand(item, prefixes) for key, item in value.items()}
    if isinstance(value, list):
        return [expand(item, prefixes) for item in value]
    if isinstance(value, str):
        for variable, prefix in prefixes.items():
            value = value.replace("$(%s)" % variable, prefix)
        if "$(" in value:
            raise ProfileError("unknown build setting in the entitlements: %s" % value)
    return value


def signing_entitlements(profile, source, team, bundle, certificate, now):
    """The entitlements to sign `bundle` with, or a ProfileError."""
    grants = profile.get("Entitlements")
    if not isinstance(grants, dict):
        raise ProfileError("it carries no entitlements")
    teams = profile.get("TeamIdentifier")
    if not isinstance(teams, list) or team not in teams or grants.get(TEAM_IDENTIFIER, team) != team:
        raise ProfileError("it does not belong to team %s" % team)
    identifier = grants.get(APPLICATION_IDENTIFIER, "")
    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Z0-9]{10}\." + re.escape(bundle), identifier):
        raise ProfileError("it is for %s, not for %s" % (identifier or "no application", bundle))
    if "ProvisionedDevices" in profile:
        raise ProfileError("it is a development profile, not a Developer ID profile")
    expiration = profile.get("ExpirationDate")
    if not isinstance(expiration, datetime.datetime) or expiration <= now:
        raise ProfileError("it expired on %s" % expiration)
    encoded = profile.get("DeveloperCertificates")
    if not isinstance(encoded, list) or not all(isinstance(data, bytes) for data in encoded):
        raise ProfileError("it has no valid certificate list")
    certificates = {hashlib.sha1(data).hexdigest().upper() for data in encoded}
    if certificate.upper() not in certificates:
        raise ProfileError("it does not hold the signing certificate %s: make the profile again with it" % certificate)

    entitlements = expand(source, {
        "TeamIdentifierPrefix": team + ".",
        "AppIdentifierPrefix": identifier[:-len(bundle)],
    })
    for key, value in entitlements.items():
        if restricted(key) and not granted(value, grants.get(key)):
            raise ProfileError("it does not grant %s" % key)
    entitlements[APPLICATION_IDENTIFIER] = identifier
    entitlements[TEAM_IDENTIFIER] = team
    return entitlements


def verify_entitlements(path, app, expected, bundle):
    """Compare typed plist values, including the profile's App ID prefix
    (which can differ from the team used for the application group)."""
    try:
        with open(path, "rb") as stream:
            actual = plistlib.load(stream)
    except Exception:
        actual = None
    if not isinstance(actual, dict):
        sys.exit("error: unreadable signed entitlements of %s" % bundle)
    for key, value in expected.items():
        if type(actual.get(key)) is not type(value) or actual[key] != value:
            sys.exit("error: %s has an incorrect signed entitlement: %s" % (bundle, key))
    for key in ("get-task-allow", "com.apple.security.get-task-allow"):
        if key in actual:
            sys.exit("error: a release bundle must not carry get-task-allow")
    for key in actual.keys() - expected.keys():
        if restricted(key):
            sys.exit("error: %s has an unexpected signed entitlement: %s" % (bundle, key))
    # Keep these invariants independent of edits to the source plists.
    install = "com.apple.developer.system-extension.install"
    if (bundle == app and actual.get(install) is not True) or (bundle != app and install in actual):
        sys.exit("error: only the application must have the system extension install entitlement")
    if actual.get("com.apple.developer.networking.networkextension") != ["packet-tunnel-provider-systemextension"]:
        sys.exit("error: %s lacks the packet-tunnel-provider-systemextension entitlement" % bundle)
    if actual.get("com.apple.security.application-groups") != [expected[TEAM_IDENTIFIER] + "." + app]:
        sys.exit("error: %s does not hold the expected application group" % bundle)


def main():
    parser = argparse.ArgumentParser(description="Checks a provisioning profile and completes entitlements.")
    for option in ("profile", "name", "team", "bundle", "certificate", "entitlements"):
        parser.add_argument("--" + option, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output")
    action.add_argument("--verify", nargs=2, metavar=("SIGNED_PLIST", "APP_BUNDLE_ID"))
    options = parser.parse_args()
    try:
        try:
            with open(options.profile, "rb") as stream:
                profile = plistlib.load(stream)
        except Exception:
            raise ProfileError("it is not a provisioning profile")
        if not isinstance(profile, dict):
            raise ProfileError("it is not a provisioning profile")
        with open(options.entitlements, "rb") as stream:
            source = plistlib.load(stream)
        # Property lists carry UTC dates without a time zone.
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        entitlements = signing_entitlements(profile, source, options.team, options.bundle, options.certificate, now)
    except ProfileError as error:
        sys.exit("error: the provisioning profile %s cannot be used: %s" % (options.name, error))
    if options.verify:
        verify_entitlements(*options.verify, entitlements, options.bundle)
    else:
        with open(options.output, "wb") as stream:
            plistlib.dump(entitlements, stream)


if __name__ == "__main__":
    main()

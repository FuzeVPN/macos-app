#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Checks a Developer ID provisioning profile and completes an entitlements
file for it, as Xcode does when it signs. Used by tools/sign-macos.sh.

    signing-profile.py --profile <decoded profile> --name <name in messages>
        --team <Team ID> --bundle <bundle identifier>
        --certificate <SHA-1 of the signing certificate>
        --entitlements <source .entitlements> --output <file>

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
        return isinstance(allowed, list) and all(
            any(item == entry or (entry.endswith("*") and item.startswith(entry[:-1])) for entry in allowed)
            for item in requested)
    return requested == allowed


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
    if team not in profile.get("TeamIdentifier", []):
        raise ProfileError("it does not belong to team %s" % team)
    identifier = grants.get(APPLICATION_IDENTIFIER, "")
    if not re.fullmatch(r"[A-Z0-9]{10}\." + re.escape(bundle), identifier):
        raise ProfileError("it is for %s, not for %s" % (identifier or "no application", bundle))
    if "ProvisionedDevices" in profile:
        raise ProfileError("it is a development profile, not a Developer ID profile")
    expiration = profile.get("ExpirationDate")
    if not isinstance(expiration, datetime.datetime) or expiration <= now:
        raise ProfileError("it expired on %s" % expiration)
    certificates = {hashlib.sha1(data).hexdigest().upper() for data in profile.get("DeveloperCertificates", [])}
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


def main():
    parser = argparse.ArgumentParser(description="Checks a provisioning profile and completes entitlements.")
    for option in ("profile", "name", "team", "bundle", "certificate", "entitlements", "output"):
        parser.add_argument("--" + option, required=True)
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
    with open(options.output, "wb") as stream:
        plistlib.dump(entitlements, stream)


if __name__ == "__main__":
    main()

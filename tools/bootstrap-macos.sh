#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Prepares the pinned macOS build toolchain in .toolchain/:
#
#   .toolchain/flutter          Flutter 3.47.9 (tag and commit verified)
#   .toolchain/go1.27.5         Go for the host architecture (SHA-256 verified)
#   .toolchain/downloads        verified archives, reused by --offline
#   .toolchain/pub-cache        PUB_CACHE of the locked Dart packages
#   .toolchain/env.sh           exports PATH, PUB_CACHE and GOTOOLCHAIN=local
#
# Every version and hash comes from tools/dependency-pins.json. An existing
# checkout or toolchain is verified, never reset or replaced silently.
#
# The Flutter tool downloads its Dart SDK and engine artifacts over HTTPS
# without an integrity check of its own. The Dart SDK is therefore installed
# from a hash-verified archive and stamped as the pinned engine's before the
# first `flutter` run, and every bin/cache tree the build uses must equal its
# pinned tree digest after `flutter precache --macos`; a differing tree is
# rebuilt from the verified archives (the procedure of the Windows bootstrap).
#
# Options:
#   --offline                            use only .toolchain/ content; no network
#   --allow-unpinned-flutter-artifacts   accept darwin Flutter archives whose
#                                        hash is not recorded yet (null in the
#                                        pins): they are downloaded over HTTPS
#                                        from the pinned engine revision and
#                                        the measured values are written to
#                                        build/flutter-artifact-pins.<host>.json
#                                        A cache tree installed by the Flutter
#                                        tool itself is kept; its digest is
#                                        recorded only when the listed
#                                        archives reproduce it exactly.
#                                        Also FUZE_ALLOW_UNPINNED_FLUTTER_ARTIFACTS=1.
#   --merge-recorded-flutter-pins        copy the values of that file into
#                                        tools/dependency-pins.json and exit
#                                        (review the diff before committing)
#   --flutter-only                       prepare Flutter only (no Go)
#   --skip-flutter                       prepare Go only
#   --skip-xcode-check                   do not run tools/check-xcode.sh
#   --exact-xcode                        require the pinned Xcode version
#   --no-pub-get                         do not resolve the locked packages
#   -h, --help                           show this help

source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '4,/^$/{s/^# \{0,1\}//;p;}' "$0"; }

offline=0
allow_unpinned="${FUZE_ALLOW_UNPINNED_FLUTTER_ARTIFACTS:-0}"
merge_record=0
want_flutter=1
want_go=1
check_xcode=1
exact_xcode=0
pub_get=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) offline=1 ;;
    --allow-unpinned-flutter-artifacts) allow_unpinned=1 ;;
    --merge-recorded-flutter-pins) merge_record=1 ;;
    --flutter-only) want_go=0 ;;
    --skip-flutter) want_flutter=0 ;;
    --skip-xcode-check) check_xcode=0 ;;
    --exact-xcode) exact_xcode=1 ;;
    --no-pub-get) pub_get=0 ;;
    -h|--help) usage; exit 0 ;;
    *) fuze_die "unknown option $1 (see --help)" ;;
  esac
  shift
done
[[ "$allow_unpinned" == "1" ]] || allow_unpinned=0

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the macOS build tools require a macOS host"
[[ -x /usr/bin/python3 ]] || fuze_die "/usr/bin/python3 is required (install the Xcode command line tools)"
fuze_require git curl shasum tar unzip

# Host architecture as the Flutter tool sees it: Apple silicon even when this
# shell runs under Rosetta (bin/internal/update_dart_sdk.sh does the same).
host_arch="$(fuze_host_arch)"
go_host="$(fuze_go_arch "$host_arch")"
if [[ "$host_arch" == arm64 ]]; then
  flutter_host="darwin-arm64"
else
  flutter_host="darwin-x64"
fi
record_file="$FUZE_ROOT/build/flutter-artifact-pins.$flutter_host.json"
downloads="$FUZE_TOOLCHAIN/downloads"

export FUZE_OFFLINE="$offline"
export PUB_CACHE="${PUB_CACHE:-$FUZE_TOOLCHAIN/pub-cache}"
export FLUTTER_SUPPRESS_ANALYTICS=true
export DART_SUPPRESS_ANALYTICS=true
export GIT_TERMINAL_PROMPT=0
export GOTOOLCHAIN=local
if [[ "$offline" == 1 ]]; then
  export GOPROXY=off GOSUMDB=off
fi
# These would select another engine build or storage host than the pinned one.
unset FLUTTER_STORAGE_BASE_URL FLUTTER_PREBUILT_ENGINE_VERSION FLUTTER_REALM

# fuze_flutter_artifacts <command> ...: verified Flutter cache artifacts.
#   sync <flutter root> <host> <dart|all> <offline> <allow unpinned> <downloads> <record file>
#   digest <directory>
#   merge <record file> <pins file>
fuze_flutter_artifacts() {
  /usr/bin/python3 -I - "$FUZE_PINS" "$@" <<'PY'
import hashlib, json, os, re, shutil, subprocess, sys

DENYLIST_DEFAULT = ()


def die(message):
    sys.stderr.write("error: " + message + "\n")
    sys.exit(1)


def warn(message):
    sys.stderr.write("warning: " + message + "\n")


def log(message):
    sys.stderr.write("==> " + message + "\n")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_lines(root):
    # "<sha256>  <relative path>" for every regular file, as the Windows
    # Get-FuzeArtifactTreeDigest computes it (paths lower-cased, '/'
    # separators). Symbolic links (framework bundles) are listed as
    # "symlink:<target>  <relative path>" and must stay inside the tree; a
    # tree without links therefore has the same digest as on Windows.
    root = os.path.abspath(root)
    if os.path.islink(root):
        raise ValueError("an artifact tree cannot be a symbolic link: " + root)
    if not os.path.isdir(root):
        raise ValueError("missing artifact tree: " + root)
    lines = []
    pending = [root]
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                relative = os.path.relpath(entry.path, root).replace(os.sep, "/").lower()
                if entry.is_symlink():
                    target = os.readlink(entry.path)
                    resolved = os.path.normpath(os.path.join(os.path.dirname(entry.path), target))
                    if os.path.isabs(target) or not (resolved == root or resolved.startswith(root + os.sep)):
                        raise ValueError("symbolic link leaving the artifact tree: " + entry.path)
                    lines.append("symlink:" + target + "  " + relative)
                elif entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                elif entry.is_file(follow_symlinks=False):
                    lines.append(sha256_file(entry.path) + "  " + relative)
                else:
                    raise ValueError("unsupported file type in an artifact tree: " + entry.path)
    return lines


def tree_digest(root):
    lines = tree_lines(root)
    if not lines:
        raise ValueError("an artifact tree cannot be empty: " + root)
    lines.sort()
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def tree_problem(path, expected):
    if not os.path.lexists(path):
        return "missing"
    try:
        actual = tree_digest(path)
    except (OSError, ValueError) as error:
        return str(error)
    if actual != expected:
        return "different contents (tree digest %s)" % actual
    return None


def valid_relative(path):
    parts = path.split("/")
    return bool(path) and not path.startswith("/") and "\\" not in path and ":" not in path \
        and ".." not in parts and "." not in parts and "" not in parts


def remove_tree(path):
    if os.path.islink(path):
        die("a pinned artifact tree cannot be a symbolic link: " + path)
    if os.path.isdir(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        die("a pinned artifact tree must be a directory: " + path)


class Context(object):
    def __init__(self, downloads, offline, allow_unpinned):
        self.downloads = downloads
        self.offline = offline
        self.allow_unpinned = allow_unpinned
        self.recorded_hashes = {}
        self.recorded_trees = {}

    def validate_archive(self, artifact):
        name = artifact["name"]
        expected = artifact.get("hash")
        if artifact.get("algorithm", "SHA256") != "SHA256":
            die("unsupported hash algorithm for " + name)
        if expected is None and not self.allow_unpinned:
            die("the Flutter artifact %s has no pinned hash yet. Record it on a trusted Mac "
                "with --allow-unpinned-flutter-artifacts (see docs/development.md)." % name)
        if not valid_relative(name) or "/" in name:
            die("invalid artifact name: " + name)
        if expected is not None and not re.fullmatch("[0-9a-f]{64}", expected):
            die("invalid SHA-256 for " + name)

    def fetch(self, artifact):
        self.validate_archive(artifact)
        name = artifact["name"]
        expected = artifact.get("hash")
        path = os.path.join(self.downloads, name)
        if os.path.isfile(path) and not os.path.islink(path):
            actual = sha256_file(path)
            if expected is None or actual == expected:
                if expected is None:
                    self.recorded_hashes[name] = actual
                return path
            if self.offline:
                die("offline bootstrap: %s does not match its pinned hash" % path)
        elif self.offline:
            die("offline bootstrap is missing " + path)
        url = artifact["url"]
        if not url.startswith("https://"):
            die("refusing a non-HTTPS artifact URL: " + url)
        os.makedirs(self.downloads, exist_ok=True)
        partial = path + ".partial"
        if os.path.lexists(partial):
            os.remove(partial)
        log("Downloading " + name)
        subprocess.check_call(["/usr/bin/curl", "--fail", "--location", "--proto", "=https",
                               "--proto-redir", "=https", "--tlsv1.2", "--retry", "3", "--silent",
                               "--show-error", "--output", partial, url])
        actual = sha256_file(partial)
        if expected is not None and actual != expected:
            os.remove(partial)
            die("checksum mismatch for %s (expected %s, got %s)" % (url, expected, actual))
        os.replace(partial, path)
        if expected is None:
            warn("%s is not pinned; measured SHA-256 %s" % (name, actual))
            self.recorded_hashes[name] = actual
        return path

    @staticmethod
    def remove_url_stem(artifact, staging):
        # Before it extracts an archive, the Flutter tool's ArtifactUpdater
        # deletes <destination>/<last URL segment without its extension>,
        # whatever that entry is. darwin-x64*/gen_snapshot.zip therefore
        # removes the gen_snapshot binary that artifacts.zip installed just
        # before it; the tree would not match the Flutter cache otherwise.
        segment = artifact["url"].split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        stem = os.path.splitext(segment)[0]
        if not valid_relative(stem) or "/" in stem:
            die("cannot derive the replaced entry from the URL of " + artifact["name"])
        path = os.path.join(staging, stem)
        if os.path.islink(path) or os.path.isfile(path):
            os.remove(path)
        elif os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.lexists(path):
            die("unsupported file type in an artifact tree: " + path)

    def extract_group(self, artifacts, staging):
        # Extracts the verified archives of one destination, in the Flutter
        # tool's order, into a new directory, then removes the files the tool
        # deletes after extraction.
        if os.path.lexists(staging):
            die("artifact staging directory already exists: " + staging)
        os.makedirs(staging)
        for artifact in artifacts:
            archive = self.fetch(artifact)
            prefix = artifact.get("prefix", "")
            kind = artifact.get("format", "zip")
            if kind == "zip":
                if prefix:
                    if len(artifacts) != 1:
                        die("a prefixed archive must be alone in its destination: " + artifact["name"])
                    unpack = staging + ".unpack"
                    remove_tree(unpack)
                    os.makedirs(unpack)
                    try:
                        subprocess.check_call(["/usr/bin/unzip", "-o", "-q", archive, "-d", unpack])
                        top = prefix.rstrip("/")
                        # The Flutter tool unzips such an archive into its
                        # cache, so a file beside the prefix (the Dart SDK
                        # archive licence) stays outside the tree. Only the
                        # regular files the entry names are accepted there.
                        outside = artifact.get("outside_prefix", [])
                        if not isinstance(outside, list) or not all(
                                isinstance(name, str) and valid_relative(name) and "/" not in name
                                and name != top for name in outside):
                            die("invalid outside_prefix list for " + artifact["name"])
                        entries = sorted(os.listdir(unpack))
                        extra = [name for name in entries if name != top]
                        if (not valid_relative(top) or "/" in top or top not in entries
                                or not os.path.isdir(os.path.join(unpack, top))
                                or os.path.islink(os.path.join(unpack, top))
                                or any(name not in outside for name in extra)
                                or any(os.path.islink(os.path.join(unpack, name))
                                       or not os.path.isfile(os.path.join(unpack, name)) for name in extra)):
                            die("%s does not hold exactly the directory %s" % (artifact["name"], prefix))
                        os.rmdir(staging)
                        os.rename(os.path.join(unpack, top), staging)
                    finally:
                        remove_tree(unpack)
                else:
                    self.remove_url_stem(artifact, staging)
                    subprocess.check_call(["/usr/bin/unzip", "-o", "-q", archive, "-d", staging])
            elif kind == "tgz":
                if prefix:
                    die("a prefix is not supported for the tgz artifact " + artifact["name"])
                self.remove_url_stem(artifact, staging)
                subprocess.check_call(["/usr/bin/tar", "-x", "-z", "-f", archive, "-C", staging])
            else:
                die("unsupported artifact format for %s: %s" % (artifact["name"], kind))
            for excluded in artifact.get("exclude", []):
                if not valid_relative(excluded):
                    die("invalid excluded path for %s: %s" % (artifact["name"], excluded))
                path = os.path.join(staging, excluded)
                if os.path.isfile(path) and not os.path.islink(path):
                    os.remove(path)
            names = set(artifact.get("remove_basenames", DENYLIST_DEFAULT))
            if names:
                for directory, _, files in os.walk(staging):
                    for name in files:
                        path = os.path.join(directory, name)
                        if name in names and os.path.isfile(path) and not os.path.islink(path):
                            os.remove(path)

    def measure_unpinned(self, destination, members, target):
        # A tree without a pinned digest that the Flutter tool installed
        # itself (precache) is never replaced by the listed archives: they are
        # only extracted beside it for comparison. The digest is recorded when
        # they reproduce the tree exactly; otherwise the tree stays unpinned
        # (a strict bootstrap keeps refusing it) and the archive list of the
        # destination must be corrected.
        try:
            current = tree_digest(target)
        except (OSError, ValueError) as error:
            die("the Flutter cache tree %s cannot be measured (%s)." % (destination, error))
        if self.offline:
            for artifact in members:
                if not os.path.isfile(os.path.join(self.downloads, artifact["name"])):
                    warn("%s is not in the offline downloads; %s stays unpinned." % (artifact["name"], destination))
                    return
        staging = os.path.join(os.path.dirname(target), "." + os.path.basename(target) + ".fuze-compare")
        remove_tree(staging)
        try:
            try:
                self.extract_group(members, staging)
                rebuilt = tree_digest(staging)
                rebuilt_lines = set(tree_lines(staging))
            except (OSError, ValueError, subprocess.CalledProcessError) as error:
                warn("the listed archives of %s could not be extracted for comparison (%s); "
                     "the tree stays unpinned." % (destination, error))
                return
        finally:
            remove_tree(staging)
        if rebuilt != current:
            warn("the listed archives of %s do not reproduce the tree installed by the Flutter tool "
                 "(tree digest %s, archives give %s); it stays unpinned. Correct its entries in "
                 "flutter_artifacts (docs/development.md)." % (destination, current, rebuilt))
            # The entries ("<sha256 or symlink:target>  <path>") on one side
            # only, to show what the archive list misses or adds.
            installed_lines = set(tree_lines(target))
            for label, lines in (("only in the Flutter tree", installed_lines - rebuilt_lines),
                                 ("only in the archives", rebuilt_lines - installed_lines)):
                for line in sorted(lines, key=lambda item: item.split("  ", 1)[-1])[:40]:
                    warn("  %s %s: %s" % (destination, label, line))
                if len(lines) > 40:
                    warn("  %s %s: %d more" % (destination, label, len(lines) - 40))
            return
        self.recorded_trees[destination] = current

    def sync(self, artifacts, cache_root, digests):
        groups = []
        index = {}
        for artifact in artifacts:
            self.validate_archive(artifact)
            destination = artifact["destination"]
            if not valid_relative(destination):
                die("invalid pinned artifact destination: " + destination)
            if destination not in index:
                index[destination] = len(groups)
                groups.append((destination, []))
            groups[index[destination]][1].append(artifact)
        for destination, members in groups:
            if destination not in digests:
                die("no pinned tree digest for the artifact destination " + destination)
            expected = digests[destination]
            target = os.path.join(cache_root, destination)
            needs_archive_hash = any(a.get("hash") is None for a in members)
            self.recorded_trees.pop(destination, None)
            for artifact in members:
                self.recorded_hashes.pop(artifact["name"], None)
            if expected is not None:
                problem = tree_problem(target, expected)
                if problem is None:
                    if needs_archive_hash:
                        self.measure_unpinned(destination, members, target)
                    else:
                        # A verified tree is sufficient without the original
                        # downloads. Do not silently keep a contradictory
                        # archive for the next cold/offline installation.
                        for artifact in members:
                            if os.path.lexists(os.path.join(self.downloads, artifact["name"])):
                                self.fetch(artifact)
                    continue
                if problem != "missing":
                    warn("Replacing %s with its pinned archives (%s)." % (destination, problem))
            elif not self.allow_unpinned:
                die("the Flutter cache tree %s has no pinned digest yet (see docs/development.md)." % destination)
            elif os.path.isdir(target) and not os.path.islink(target):
                self.measure_unpinned(destination, members, target)
                continue
            else:
                warn("%s has no pinned tree digest; building it from the downloaded archives." % destination)
            staging = os.path.join(os.path.dirname(target), "." + os.path.basename(target) + ".fuze-staging")
            remove_tree(staging)
            try:
                self.extract_group(members, staging)
                actual = tree_digest(staging)
                if expected is not None and actual != expected:
                    die("the pinned archives of %s do not produce its pinned tree (tree digest %s); "
                        "refresh flutter_artifact_trees." % (destination, actual))
                remove_tree(target)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.rename(staging, target)
            finally:
                remove_tree(staging)
            verified = expected if expected is not None else actual
            problem = tree_problem(target, verified)
            if problem is not None:
                die("the artifact tree %s could not be verified (%s)." % (destination, problem))
            if expected is None or needs_archive_hash:
                self.recorded_trees[destination] = actual


def host_artifacts(pins, flutter_root, host):
    engine = pins["flutter"]["engine"]
    internal = os.path.join(flutter_root, "bin", "internal")
    with open(os.path.join(internal, "engine.version")) as stream:
        if stream.read().strip() != engine:
            die("the pinned Flutter checkout does not name the pinned engine revision")
    sets = pins["flutter_artifacts"]
    if host not in sets:
        die("no Flutter artifact pins for the host " + host)
    universal = list(sets["universal"])
    host_list = list(sets[host])
    # Mirror FlutterSdk, MacOSEngineArtifacts and FontSubsetArtifacts in the
    # pinned SDK's flutter_cache.dart. Several ZIPs populate one directory,
    # in order. A matching tree alone can hide a missing archive entry.
    base = "https://storage.googleapis.com/flutter_infra_release/flutter/%s/" % engine
    universal_urls = {
        "artifacts/engine/common": [base + "flutter_patched_sdk.zip", base + "flutter_patched_sdk_product.zip"],
        "pkg/sky_engine": [base + "sky_engine.zip"],
        "pkg/flutter_gpu": [base + "flutter_gpu.zip"],
    }
    for destination, version_file in (("artifacts/material_fonts", "material_fonts.version"),
                                      ("artifacts/gradle_wrapper", "gradle_wrapper.version")):
        with open(os.path.join(internal, version_file)) as stream:
            universal_urls[destination] = ["https://storage.googleapis.com/" + stream.read().strip()]
    # Both hosts use the darwin-x64 cache paths and desktop frameworks.
    host_urls = {
        "dart-sdk": [base + "dart-sdk-" + host + ".zip"],
        "artifacts/engine/darwin-x64": [
            base + host + "/artifacts.zip", base + "darwin-x64/framework.zip",
            base + "darwin-x64/gen_snapshot.zip", base + host + "/font-subset.zip",
        ],
    }
    for mode in ("profile", "release"):
        folder = "darwin-x64-" + mode
        host_urls["artifacts/engine/" + folder] = [
            base + folder + "/" + name for name in ("framework.zip", "artifacts.zip", "gen_snapshot.zip")
        ]
    for group, members, expected in (("universal", universal, universal_urls), (host, host_list, host_urls)):
        actual = {}
        for artifact in members:
            actual.setdefault(artifact["destination"], []).append(artifact["url"])
        for destination in sorted(set(expected) | set(actual)):
            if actual.get(destination) != expected.get(destination):
                die("Flutter archive list or order differs from the pinned SDK for %s (%s)" % (destination, group))
        if set(pins["flutter_artifact_trees"][group]) != set(expected):
            die("Flutter artifact destinations and tree pins differ for " + group)
    return host_list + universal


def measurement_inputs(pins, host):
    # Archive ordering and extraction options are as significant as the URL.
    inputs = [[pins[key][group] for group in (host, "universal")]
              for key in ("flutter_artifacts", "flutter_artifact_trees")]
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode("utf-8")).hexdigest()


def write_record(path, pins, host, context):
    # The all pass measures the SDK again. Never mix hashes from this pass
    # with a tree left by a previous run, even for the same engine.
    if not context.recorded_hashes and not context.recorded_trees:
        return
    record = {"host": host, "engine": pins["flutter"]["engine"],
              "inputs": measurement_inputs(pins, host),
              "hashes": context.recorded_hashes, "trees": context.recorded_trees}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
    warn("unpinned Flutter artifacts were used; measured values written to " + path)
    warn("review them, then run tools/bootstrap-macos.sh --merge-recorded-flutter-pins")


def merge(record_path, pins_path):
    with open(record_path) as stream:
        record = json.load(stream)
    with open(pins_path) as stream:
        pins = json.load(stream)
    host = record["host"]
    if record.get("engine") != pins["flutter"]["engine"]:
        die("the recorded values belong to another engine revision")
    if record.get("inputs") != measurement_inputs(pins, host):
        die("the recorded values belong to another artifact manifest; measure again")
    changed = 0
    for group in (host, "universal"):
        trees = pins["flutter_artifact_trees"][group]
        for artifact in pins["flutter_artifacts"][group]:
            destination = artifact["destination"]
            if artifact.get("hash") is not None and trees[destination] is not None:
                continue
            value = record["trees"].get(destination, "")
            if not re.fullmatch("[0-9a-f]{64}", value) or trees[destination] not in (None, value):
                die("no matching measured tree for " + destination)
            if trees[destination] is None:
                trees[destination] = value
                changed += 1
            if artifact.get("hash") is None:
                digest = record["hashes"].get(artifact["name"], "")
                if not re.fullmatch("[0-9a-f]{64}", digest):
                    die("no measured hash for " + artifact["name"])
                artifact["hash"] = digest
                changed += 1
    with open(pins_path, "w") as stream:
        json.dump(pins, stream, indent=2, ensure_ascii=True)
        stream.write("\n")
    log("%d pinned values added for %s; review the diff of %s" % (changed, host, pins_path))


def main():
    pins_path, command = sys.argv[1], sys.argv[2]
    with open(pins_path) as stream:
        pins = json.load(stream)
    if command == "digest":
        print(tree_digest(sys.argv[3]))
        return
    if command == "merge":
        merge(sys.argv[3], pins_path)
        return
    if command != "sync":
        die("unknown command " + command)
    flutter_root, host, scope, offline, allow_unpinned, downloads, record_path = sys.argv[3:10]
    context = Context(downloads, offline == "1", allow_unpinned == "1")
    if context.allow_unpinned and os.path.lexists(record_path):
        os.remove(record_path)
    artifacts = host_artifacts(pins, flutter_root, host)
    digests = dict(pins["flutter_artifact_trees"]["universal"])
    digests.update(pins["flutter_artifact_trees"][host])
    if len({a["name"] for a in artifacts}) != len(artifacts):
        die("duplicate Flutter artifact name")
    for artifact in artifacts:
        context.validate_archive(artifact)
    for destination, digest in digests.items():
        if digest is None and context.allow_unpinned:
            continue
        if not digest or not re.fullmatch("[0-9a-f]{64}", digest):
            die("missing or invalid Flutter tree pin for " + destination)
    if scope == "dart":
        artifacts = [a for a in artifacts if a["destination"] == "dart-sdk"]
    context.sync(artifacts, os.path.join(flutter_root, "bin", "cache"), digests)
    if scope == "all" and context.allow_unpinned:
        write_record(record_path, pins, host, context)


main()
PY
}

# Serialize cache reads, staging and replacements together, even across
# checkouts that explicitly share FUZE_TOOLCHAIN. A failed or interrupted
# bootstrap releases the lock when its last file descriptor is closed.
mkdir -p "$FUZE_TOOLCHAIN"
exec 9>>"$FUZE_TOOLCHAIN/.bootstrap.lock"
/usr/bin/python3 -I -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX)'

if [[ "$merge_record" == "1" ]]; then
  [[ -f "$record_file" ]] || fuze_die "no recorded Flutter artifact values at $record_file"
  fuze_flutter_artifacts merge "$record_file"
  exit 0
fi

if [[ "$check_xcode" == "1" ]]; then
  if [[ "$exact_xcode" == "1" ]]; then
    bash "$FUZE_ROOT/tools/check-xcode.sh" --exact
  else
    bash "$FUZE_ROOT/tools/check-xcode.sh"
  fi
fi

mkdir -p "$downloads"

# The upstream tray_manager archive: the third_party/tray_manager fork is
# compared against it (third_party/tray_manager/FUZEVPN-PATCHES.md).
fuze_fetch "$(fuze_pin tray_manager_upstream.url)" "$(fuze_pin tray_manager_upstream.hash)" \
  "$downloads/$(fuze_pin tray_manager_upstream.name)"

go_version="$(fuze_pin go.version)"
goroot="$FUZE_TOOLCHAIN/go$go_version"

install_go() {
  local name url hash archive staging stamp
  name="$(fuze_pin "go.darwin.$go_host.name")"
  url="$(fuze_pin "go.darwin.$go_host.url")"
  hash="$(fuze_pin "go.darwin.$go_host.hash")"
  stamp="$goroot/.fuze-archive-sha256"
  if [[ -x "$goroot/bin/go" && -f "$stamp" && "$(cat "$stamp")" == "$hash" ]]; then
    :
  else
    archive="$downloads/$name"
    fuze_fetch "$url" "$hash" "$archive"
    staging="$FUZE_TOOLCHAIN/.go$go_version.fuze-staging"
    rm -rf "$staging"
    mkdir -p "$staging"
    tar -x -z -f "$archive" -C "$staging"
    [[ -x "$staging/go/bin/go" ]] || fuze_die "$name does not contain go/bin/go"
    if [[ -e "$goroot" ]]; then
      fuze_log "Replacing $goroot with the verified $name"
      rm -rf "$goroot"
    fi
    mv "$staging/go" "$goroot"
    rm -rf "$staging"
    printf '%s\n' "$hash" > "$stamp"
  fi
  local reported
  reported="$(GOTOOLCHAIN=local GOENV=off "$goroot/bin/go" version)"
  [[ "$reported" == "go version go$go_version darwin/$go_host" ]] \
    || fuze_die "unexpected Go toolchain in $goroot: $reported"
  fuze_log "Go $go_version ($go_host) at $goroot"
}

flutter_root="$FUZE_TOOLCHAIN/flutter"

prepare_flutter() {
  local repository tag commit engine version dart_version actual changed machine
  repository="$(fuze_pin flutter.repository)"
  tag="$(fuze_pin flutter.tag)"
  commit="$(fuze_pin flutter.commit)"
  engine="$(fuze_pin flutter.engine)"
  version="$(fuze_pin flutter.version)"
  dart_version="$(fuze_pin flutter.dart_version)"

  if [[ ! -d "$flutter_root/.git" ]]; then
    [[ "$offline" == "1" ]] && fuze_die "offline bootstrap is missing the Flutter checkout $flutter_root"
    [[ -e "$flutter_root" ]] && fuze_die "$flutter_root exists without Git metadata"
    fuze_log "Cloning Flutter $tag"
    git -c credential.helper= -c advice.detachedHead=false \
      clone --depth 1 --branch "$tag" "$repository" "$flutter_root"
  fi
  actual="$(git -C "$flutter_root" rev-parse HEAD)"
  [[ "$actual" == "$commit" ]] || fuze_die "pinned Flutter revision mismatch in $flutter_root (found $actual). Existing checkouts are never reset automatically."
  changed="$(git -C "$flutter_root" status --porcelain --untracked-files=no)"
  [[ -z "$changed" ]] || fuze_die "tracked Flutter sources are modified in $flutter_root"
  git -C "$flutter_root" ls-files --error-unmatch bin/internal/engine.version >/dev/null 2>&1 \
    || fuze_die "the pinned Flutter checkout does not track bin/internal/engine.version"
  [[ "$(tr -d '[:space:]' < "$flutter_root/bin/internal/engine.version")" == "$engine" ]] \
    || fuze_die "the pinned Flutter checkout does not name the pinned engine $engine"

  # The flutter script would otherwise download and run an unverified Dart
  # SDK whenever bin/cache/engine-dart-sdk.stamp differs from the engine.
  # Offline, repair every pinned tree from local archives before running
  # Flutter, which may otherwise start its own automatic downloads.
  local scope=dart
  [[ "$offline" == 1 ]] && scope=all
  fuze_flutter_artifacts sync "$flutter_root" "$flutter_host" "$scope" "$offline" "$allow_unpinned" "$downloads" "$record_file"
  printf '%s\n' "$engine" > "$flutter_root/bin/cache/engine-dart-sdk.stamp"

  local flutter="$flutter_root/bin/flutter"
  if [[ "$offline" == "1" ]]; then
    fuze_require_offline_flutter "$flutter_root"
    # Even --version --machine may fetch Git tags on a development branch.
    # The cache was populated by the last online bootstrap.
    machine="$(< "$flutter_root/bin/cache/flutter.version.json")"
  else
    "$flutter" config --no-analytics >/dev/null
    machine="$("$flutter" --version --machine)"
  fi
  /usr/bin/python3 -I - "$version" "$dart_version" "$engine" "$machine" <<'PY' || fuze_die "pinned Flutter, Dart or engine version mismatch; no other SDK is selected"
import json, sys
text = sys.argv[4]
data = json.loads(text[text.index("{"):text.rindex("}") + 1])
ok = (data.get("frameworkVersion") == sys.argv[1]
      and data.get("dartSdkVersion") == sys.argv[2]
      and data.get("engineRevision") == sys.argv[3])
sys.exit(0 if ok else 1)
PY
  if [[ "$offline" != "1" ]]; then
    "$flutter" precache --macos
    # Every cache tree the macOS build uses must now equal its pinned tree.
    fuze_flutter_artifacts sync "$flutter_root" "$flutter_host" all "$offline" "$allow_unpinned" "$downloads" "$record_file"
  fi
  fuze_log "Flutter $version (Dart $dart_version, engine ${engine:0:8}) at $flutter_root"

  if [[ "$pub_get" == "1" ]]; then
    local arguments=(pub get --enforce-lockfile)
    [[ "$offline" == "1" ]] && arguments=(--no-version-check "${arguments[@]}" --offline)
    (cd "$FUZE_ROOT" && "$flutter" "${arguments[@]}")
  fi
}

if [[ "$want_go" == "1" ]]; then
  install_go
fi
if [[ "$want_flutter" == "1" ]]; then
  prepare_flutter
fi

{
  printf '# Generated by tools/bootstrap-macos.sh. Use: source .toolchain/env.sh\n'
  printf 'export PATH=%q:%q:"$PATH"\n' "$flutter_root/bin" "$goroot/bin"
  printf 'export PUB_CACHE=%q\n' "$PUB_CACHE"
  printf 'export GOTOOLCHAIN=local\n'
  printf 'export FLUTTER_SUPPRESS_ANALYTICS=true\n'
  printf 'export DART_SUPPRESS_ANALYTICS=true\n'
  printf 'unset FLUTTER_STORAGE_BASE_URL FLUTTER_PREBUILT_ENGINE_VERSION FLUTTER_REALM\n'
} > "$FUZE_TOOLCHAIN/env.sh"

fuze_log "Toolchain ready. Next: source .toolchain/env.sh && tools/build-macos.sh"

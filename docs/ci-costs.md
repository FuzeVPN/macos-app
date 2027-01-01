# Cost of continuous integration

The repository is public, so its workflows run on GitHub-hosted standard
runners at no charge, macOS included. This guide covers:

- when each job runs;
- how to start the checks by hand;
- the limits that still apply;
- what the workflows would cost if the repository became private again;
- what is cached.

## When each job runs

`ci.yml` reads `github.event.repository.private` on every run, so making the
repository public or private needs no workflow change.

| Job | Public repository | Private repository |
| --- | --- | --- |
| Source checks: build scripts, pins and Xcode project (Linux) | push to `main`, version tag, pull request, manual run | same |
| Source checks: Flutter, application, Go engine arm64 (macOS) | push to `main`, version tag, pull request, manual run | not on pushes to `main` |
| Source checks: Go engine amd64 (`macos-15-intel`) | every event | version tag, manual run with **Also test the Go engine on Intel** |
| Network protection guide (Linux) | push to `main` or pull request changing the guide, native channel fixture, check or workflow, manual run | same |
| CodeQL: C code and workflows (Linux) | push and pull request to `main`, weekly, manual run | same |
| CodeQL: Go (`macos-15`) | push and pull request to `main`, weekly, manual run | weekly, manual run |
| CodeQL: Swift (`macos-15`) | weekly, manual run | same |
| Known vulnerabilities (`macos-15`) | weekly, manual run, push to `main` or pull request that changes a Go pin, the Xray patch or its selection | same |
| Release: build, then signing (`macos-15`) | version tag, when `MACOS_SIGNED_RELEASES` is `true` | same |

- Neither Source checks nor CodeQL runs for a change that only touches
  `docs/**`, `README.md`, `README.fr.md`, `CONTRIBUTING.md` or `SECURITY.md`.
  Version tags always run Source checks. The filter names the guides one by
  one rather than `**/*.md`: the DMG packages `LICENSING.md`,
  `THIRD_PARTY_NOTICES.md` and the notice files under `third_party/`, and the
  generated Xcode project lists the Markdown files under `macos/`.
- A push to a branch other than `main` starts nothing. Check such a branch
  through a pull request, or with a manual run on it.
- Pull requests from forks run the same jobs, after a maintainer approves
  their workflows when the setting in **Settings → Actions → General** asks
  for it. They do not keep the unsigned DMG as an artifact.

### Running the checks by hand

Open **Actions**, then **Source checks** and **Run workflow**. The same from a
terminal:

```sh
gh workflow run ci.yml --ref main
sleep 5
run_id="$(gh run list --workflow ci.yml --event workflow_dispatch --branch main \
  --limit 1 --json databaseId --jq '.[0].databaseId')"
gh run watch "$run_id" --exit-status
```

A manual run checks the tip of the branch on GitHub, so push the commit first.
A push to `main` does not cancel a manual run; a newer manual run on the same
branch does. The **Also test the Go engine on Intel** option matters only in a
private repository: in a public one the Intel job always runs.

## Limits that still apply

- The [usage limits](https://docs.github.com/en/actions/reference/limits) of
  GitHub Free: 20 concurrent jobs, 5 of them on macOS, and 6 hours per job. A
  full run of Source checks uses four macOS jobs and CodeQL a fifth, so
  another run started at the same time waits for free macOS slots.
- A repository may keep 10 GB of caches; these workflows used about 4.4 GB
  in December 2026.

`codeql.yml` uploads its results to code scanning when the repository is
public (or when the variable `FUZE_CODE_SCANNING` is `true`), and keeps them as
an artifact otherwise.

## If the repository becomes private again

GitHub then bills the minutes to the repository owner, at the prices of its
[Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
and [runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing)
pages (December 2026):

| Runner | Price per minute |
| --- | --- |
| Linux 2-core (`ubuntu-latest`) | $0.006 |
| macOS 3- or 4-core (`macos-15`, `macos-15-intel`) | $0.062 |

- Each job is rounded up to the whole minute.
- GitHub Free includes $12 of Actions usage per month for private
  repositories, about 190 macOS minutes; GitHub Team includes $18.
- Dependabot's own update jobs do not count against that allowance. The
  checks that its pull requests trigger do count.
- Without a payment method, GitHub refuses jobs once the allowance is used up,
  until the next billing cycle starts, with the message "The job was not
  started because recent account payments have failed or your spending limit
  needs to be increased". This is GitHub's standard wording: no payment failed
  and nothing was charged.
- With a payment method, set an Actions budget in the organization's billing
  settings and select **Stop usage when budget limit is reached**
  ([budgets](https://docs.github.com/en/billing/how-tos/set-up-budgets)).

Durations measured in December 2026, and for CodeQL (Go) also in January 2027,
and what they would cost. Those of the Go engine predate the second
race-detector pass and the native Intel engine check.

| Job | Runner | Minutes | Cost |
| --- | --- | --- | --- |
| Build scripts, pins and Xcode project | `ubuntu-latest` | 1 | $0.01 |
| Flutter, analysis and translations | `macos-15` | 5 to 12 | $0.31 to $0.74 |
| Unsigned application and Swift tests (before `TunnelTests` was added) | `macos-15` | 6 to 7 | $0.37 to $0.43 |
| Go engine (arm64) | `macos-15` | 2 | $0.12 |
| Go engine (amd64) | `macos-15-intel` | 6 to 10 | $0.37 to $0.62 |
| CodeQL (C code and workflows) | `ubuntu-latest` | 6 to 15 | $0.04 to $0.09 |
| CodeQL (Go) | `macos-15` | 6 to 8 | $0.37 to $0.50 |
| CodeQL (Swift) | `macos-15` | not measured yet | |
| Known vulnerabilities | `macos-15` | 1 | $0.06 |
| Release, both jobs (Apple's notarization takes most of the difference) | `macos-15` | 14 to 43 | $0.87 to $2.67 |

| Event in a private repository | macOS minutes | Cost |
| --- | --- | --- |
| Push to `main`: Linux job and CodeQL | 0 | $0.04 to $0.10 |
| Manual run without Intel | 13 to 21 | $0.81 to $1.31 |
| Manual run with Intel, or a version tag (release workflow not included) | 19 to 31 | $1.18 to $1.93 |
| Pull request: macOS jobs without Intel, plus CodeQL | 13 to 21 | $0.85 to $1.40 |

The weekly runs of CodeQL (Go and Swift) and of Known vulnerabilities add their
macOS minutes. Remove their `schedule` triggers if the allowance is short.

In a private repository, check locally first, push grouped changes and start
one manual run for the macOS checks rather than one per fix. Merge or close
Dependabot's pull request before editing the files it updates: Dependabot
rebuilds its pull request when `main` changes one of them, and each new
version runs the checks again.

## What is cached

- `.toolchain/downloads` and the pub cache are kept between runs.
- Both passes of the Go engine job share the verified module cache in
  `.toolchain/go-modules`. The patched pass runs offline. The application
  job downloads its modules on every run.
- These are deliberately not cached: the Flutter SDK checkout with its
  precache artifacts, and build outputs such as the vcpkg binary cache.
- The release workflow caches nothing.
- A run restores caches saved on its own branch or tag, or on `main`. In a
  private repository the macOS jobs save theirs on `main` only during manual
  runs: after a change to `tools/dependency-pins.json`, `pubspec.lock`,
  `macos/engine/go.sum` or the vcpkg manifest reaches `main`, start one manual
  run there so that later pull requests and tags restore the new caches.

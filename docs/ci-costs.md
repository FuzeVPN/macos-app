# Cost of continuous integration

While the repository is private, GitHub bills the minutes its workflows use
to its owner, the FuzeVPN organization.
This guide covers:

- the prices;
- when each job runs;
- what a run costs;
- what used up the first monthly allowance;
- what was changed afterwards to spend less.

## Prices

The figures below come from GitHub's
[Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
and [runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing)
pages, as of December 2026:

| Runner | Price per minute |
| --- | --- |
| Linux 2-core (`ubuntu-latest`) | $0.006 |
| macOS 3- or 4-core (`macos-15`, `macos-15-intel`) | $0.062 |

- Each job is rounded up to the whole minute.
- GitHub charges the repository owner, not the person who starts a run.
  Since 19 December 2026 the owner is the FuzeVPN organization, on GitHub
  Free; before that, the repository belonged to a personal account.
- For private repositories, GitHub Free includes $12 of Actions usage per
  month, for an organization as for a personal account. GitHub Team includes
  $18, as does GitHub Pro for a personal account. On Free, $12 is about 190
  macOS minutes.
- Dependabot's own update jobs do not count against that allowance. The
  checks that its pull requests trigger do count.
- Without a payment method, GitHub refuses jobs once the allowance is used up,
  until the next billing cycle starts. A refused job fails at once with "The
  job was not started because recent account payments have failed or your
  spending limit needs to be increased". This is GitHub's standard wording:
  no payment failed and nothing was charged.
- In a public repository, standard hosted runners are free, macOS included,
  with no monthly cap.
  - The [usage limits](https://docs.github.com/en/actions/reference/limits)
    still apply: 20 concurrent jobs, 5 of them on macOS, and 6 hours per job
    on GitHub Free.
  - Code scanning results can be uploaded there too: `codeql.yml` uploads them
    when the repository is public (or when the variable `FUZE_CODE_SCANNING`
    is `true`), and keeps them as an artifact otherwise.
- Storage is not a concern here. The artifacts take about 57 MB and are kept
  7 to 14 days; the allowance is 500 MB on Free. The caches use about 3.2 GB
  of the 10 GB a repository may hold.

## When each job runs

`ci.yml` reads `github.event.repository.private` on every run, so making the
repository public or private needs no workflow change.

| Job | Private repository | Public repository |
| --- | --- | --- |
| Source checks: build scripts, pins and Xcode project (Linux) | push to `main`, version tag, pull request, manual run | same |
| Source checks: Flutter, application, Go engine arm64 (macOS) | version tag, pull request, manual run | also every push to `main` |
| Source checks: Go engine amd64 (`macos-15-intel`) | version tag, manual run with **Also test the Go engine on Intel** | every event |
| CodeQL (Linux) | push and pull request to `main`, weekly, manual run | same |
| Release (`macos-15`) | version tag, when `MACOS_SIGNED_RELEASES` is `true` | same |

- Neither Source checks nor CodeQL runs for a change that only touches
  `docs/**`, `README.md`, `README.fr.md`, `CONTRIBUTING.md` or `SECURITY.md`.
  Version tags always run Source checks.
- A push to a branch other than `main` starts nothing. Check such a branch
  through a pull request, or with a manual run on it
  (`gh workflow run ci.yml --ref <branch>`).

### Running the macOS checks by hand

To run them, open **Actions**, then **Source checks** and **Run workflow**. Tick
**Also test the Go engine on Intel** for the full set of checks. The same from
a terminal:

```sh
gh workflow run ci.yml --ref main -f intel_engine=true   # without -f: no Intel job
sleep 5
run_id="$(gh run list --workflow ci.yml --event workflow_dispatch --branch main \
  --limit 1 --json databaseId --jq '.[0].databaseId')"
gh run watch "$run_id" --exit-status
```

A manual run checks the tip of the branch on GitHub, so push the commit first.
A push to `main` does not cancel a manual run; a newer manual run on the same
branch does.

Run the full set before tagging a release. A version tag starts the release
workflow at the same time as these checks, and the release does not wait for
them. The tag then runs the same checks again, so a release costs two full
runs ($2.50 to $3.86) plus the release workflow.

## What a run costs

Durations measured in December 2026:

| Job | Runner | Minutes | Cost |
| --- | --- | --- | --- |
| Build scripts, pins and Xcode project | `ubuntu-latest` | 1 | $0.01 |
| Flutter, analysis and translations | `macos-15` | 5 to 12 | $0.31 to $0.74 |
| Unsigned application and Swift tests | `macos-15` | 7 | $0.43 |
| Go engine (arm64) | `macos-15` | 2 | $0.12 |
| Go engine (amd64) | `macos-15-intel` | 6 to 10 | $0.37 to $0.62 |
| CodeQL (both languages) | `ubuntu-latest` | 6 to 15 | $0.04 to $0.09 |
| Release | `macos-15` | not measured yet | |

What that gives in a private repository:

| Event | macOS minutes | Cost |
| --- | --- | --- |
| Push to `main`: Linux job and CodeQL | 0 | $0.04 to $0.10 |
| Manual run without Intel | 14 to 21 | $0.87 to $1.31 |
| Manual run with Intel, or a version tag (release workflow not included) | 20 to 31 | $1.25 to $1.93 |
| Pull request: macOS jobs without Intel, plus CodeQL | 14 to 21 | $0.91 to $1.40 |

The $12 Free allowance therefore covers about nine to thirteen manual runs
without Intel. Before these changes, every push to `main` cost $1.28 to $2.02: every macOS
job, the Intel one included, plus CodeQL.

A newer run of the same event on the same branch or tag cancels the older
one, which is still billed for the minutes it used.

## The first month

The first evening of CI, 18 and 19 December 2026, used the whole Free
allowance of the personal account that owned the repository then. The
organization's allowance is separate. The runs come to $12.62 at list price,
of which about $12.10 is jobs that actually ran and counted. At that time
`ci.yml` ran every job on every push to any branch.

| Cause | Runs | Cost |
| --- | --- | --- |
| Pushes to `main`: the initial import, five fixes for the first macOS failures and one documentation commit | 7 | $8.54 |
| Dependabot's pull request for actions: two versions, each checked for `push` and for `pull_request` | 4 | $3.00 |
| CodeQL: nine pushes to `main` and the two versions of the Dependabot pull request | 11 | $0.56 |
| Two more pushes to `main` after the allowance ran out | 2 | $0.51 |
| Dependabot update jobs (not counted against the allowance) | 2 | $0.01 |

- **The documentation commit** ran for 18 macOS minutes ($1.12) before the
  next push cancelled its run.
- **Dependabot** rebuilt its pull request because a push to `main` edited
  `codeql.yml`, a file the pull request also updates. Each version ran the
  checks twice, once per event.
- **The two pushes after the allowance ran out** were handled differently:
  - on the first (00:32 UTC), GitHub refused only the four macOS jobs; its
    Linux job and the CodeQL run of that push still ran;
  - on the second (00:41 UTC), every job was refused, Linux and CodeQL
    included.
- **The refused jobs** never got a runner. Their $0.50 comes from GitHub's job
  timestamps and was probably not billed.

## What changed on 19 December 2026

The workflows now follow the table in [When each job runs](#when-each-job-runs).
Compared with the first month:

- `ci.yml` checks pushes to `main` and version tags only. A pull request branch
  is checked once, through its `pull_request` event; that alone would have
  halved the Dependabot cost, from $3.00 to $1.50.
- Documentation-only changes start neither Source checks nor CodeQL. The
  filter names the guides one by one rather than `**/*.md`: the DMG packages
  `LICENSING.md`, `THIRD_PARTY_NOTICES.md` and the notice files under
  `third_party/`, and the generated Xcode project lists the Markdown files
  under `macos/`.
- In a private repository, the macOS jobs no longer run on pushes to `main`.
- In a private repository, the Intel engine job runs only for version tags and
  for manual runs that ask for it. It costs three to five times the arm64 engine job, and most of what
  it checks is covered elsewhere:
  - the application job already builds the engine with cgo for x86_64;
  - the arm64 job runs `go vet` without cgo for both darwin architectures.

  Only the amd64 `go test -race` and the patched Xray-core tests wait for those
  runs.
- Dependabot proposes action updates monthly instead of weekly.
- A push to `main` no longer cancels a manual run: the event is part of the
  concurrency group.

## What remains up to you

1. **Check locally, then push grouped changes.**
   - On a Mac, run the checks of [development](development.md#checks).
   - Without a Mac, run the Flutter checks, the cross-compiled `go vet` loop
     and `python3 tools/xcode/generate_project.py --check`.

   Then start one manual run for the macOS checks, rather than one per fix.
2. **Merge or close Dependabot's pull request before editing the files it
   updates.** Dependabot rebuilds its pull request when `main` changes one of
   them, and each new version runs the macOS checks again.
3. **Set an Actions budget if you add a payment method.**
   - Open the organization's billing settings
     (<https://github.com/organizations/FuzeVPN/settings/billing>), then
     **Budgets and alerts** and **New budget**.
   - Select **Stop usage when budget limit is reached**, so that GitHub stops
     jobs at that amount instead of billing more.
   - The included-usage alerts send an email at 90% and 100% of the allowance
     ([budgets](https://docs.github.com/en/billing/how-tos/set-up-budgets)).
4. **Make the repository public** to remove the cost of standard runners, as the
   FuzeVPN Windows repository already is. That is a decision for the
   organization. Check first that nothing private is in the history; the
   signing files are excluded by `.gitignore`. Every job, the Intel engine
   included, then runs on every push to `main`, every pull request and every
   version tag, at no charge.

## What is cached

- `.toolchain/downloads` and the pub cache are kept between runs.
- Go modules are cached only for `tools/build-engine.sh`, in the engine job.
  The plain `go` steps of that job, and the application job, download them on
  every run.
- These are deliberately not cached: the Flutter SDK checkout with its
  precache artifacts, and build outputs such as the vcpkg binary cache.
- The release workflow caches nothing.
- A run restores caches saved on its own branch or tag, or on `main`. In a
  private repository the macOS jobs save theirs on `main` only during manual
  runs. After a change to `tools/dependency-pins.json`, `pubspec.lock`,
  `macos/engine/go.sum` or the vcpkg manifest reaches `main`, start one manual
  run there: later pull requests and tags then restore the new caches.

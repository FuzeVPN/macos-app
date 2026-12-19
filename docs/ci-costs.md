# Cost of continuous integration

The repository is private, so GitHub bills the minutes its workflows use.
This guide gives the prices, what a run costs, what used up the first
monthly allowance and how to keep the cost down.

## Prices

From GitHub's [Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
and [runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing)
pages, December 2026:

| Runner | Price per minute |
| --- | --- |
| Linux 2-core (`ubuntu-latest`) | $0.006 |
| macOS 3- or 4-core (`macos-15`, `macos-15-intel`) | $0.062 |

- Each job is rounded up to the whole minute.
- For private repositories, a personal account on GitHub Free includes $12 of
  Actions usage per month, and GitHub Pro includes $18. On Free, that is about
  190 macOS minutes. Dependabot's own update jobs do not count against it.
  The checks that its pull requests trigger do count.
- Without a payment method, GitHub refuses jobs once the included amount is
  used up, and keeps refusing them until the next billing cycle. A refused job
  fails at once with "The job was not started because recent account payments
  have failed or your spending limit needs to be increased". That is GitHub's
  standard wording: no payment failed and nothing was charged.
- Standard hosted runners are free in public repositories.

## What a run costs

Durations of the runs of December 2026:

| Workflow and job | Runner | Trigger | Minutes | Cost |
| --- | --- | --- | --- | --- |
| Source checks: build scripts, pins and Xcode project | `ubuntu-latest` | every push and pull request | 1 | $0.01 |
| Source checks: Flutter, analysis and translations | `macos-15` | every push and pull request | 5 to 12 | $0.31 to $0.74 |
| Source checks: unsigned application and Swift tests | `macos-15` | every push and pull request | 7 | $0.43 |
| Source checks: Go engine (arm64) | `macos-15` | every push and pull request | 2 | $0.12 |
| Source checks: Go engine (amd64) | `macos-15-intel` | every push and pull request | 6 to 10 | $0.37 to $0.62 |
| CodeQL | `ubuntu-latest` | push and pull request to `main`, weekly | 6 to 15 | $0.04 to $0.09 |
| Release | `macos-15` | version tag | not measured yet | |

The one push to `main` that passed used 21 macOS minutes and 11 Linux
minutes, CodeQL included: $1.37. With the durations above, a passing push
uses 20 to 31 macOS minutes, which costs $1.30 to $2.00. The Free allowance
therefore covers six to nine pushes a month.

Two more points:

- A run that a newer push cancels is still billed for the minutes it used.
- `on: push` has no branch filter in `ci.yml`, so a pull request branch is
  checked twice: once for the `push` event and once for `pull_request`.
  `codeql.yml` already limits `push` to `main`.

## The first month

The first evening of CI, 18 and 19 December 2026, used the whole Free
allowance. The runs come to $12.62 at list price; about $12.10 of it was jobs
that actually ran and counted.

| Cause | Runs | Cost |
| --- | --- | --- |
| Pushes to `main`: the initial import, five fixes for the first macOS failures and one documentation commit | 7 | $8.54 |
| Dependabot's pull request for actions: two versions, each checked for `push` and for `pull_request` | 4 | $3.00 |
| CodeQL: nine pushes to `main` and the two versions of the Dependabot pull request | 11 | $0.56 |
| Two more pushes to `main` after the allowance ran out | 2 | $0.51 |
| Dependabot update jobs (not counted against the allowance) | 2 | $0.01 |

- The documentation commit ran for 18 macOS minutes ($1.12) before the next
  push cancelled its run.
- Dependabot rebuilt its pull request because a push to `main` edited
  `codeql.yml`, which the pull request also updates. Each version ran the
  checks twice.
- The two pushes made after the allowance ran out were handled differently.
  On the first (00:32 UTC), GitHub refused only the four macOS jobs; its Linux
  job and the CodeQL run of that push still ran. On the second (00:41 UTC),
  every job was refused, Linux and CodeQL included.
- The refused jobs never got a runner. Their $0.50 comes from GitHub's job
  timestamps and was probably not billed.

## Keeping the cost down

None of these changes is applied yet.

1. **Check locally, then push grouped changes.** Every push to `main` runs
   every macOS job, even for a documentation change. On a Mac, run the checks
   of [development](development.md#checks) before pushing. Without a Mac, run
   the Flutter checks, the cross-compiled `go vet` loop and
   `python3 tools/xcode/generate_project.py --check`; the rest needs a Mac or
   the macOS CI. Push related fixes together.
2. **Run `push` only for `main` and version tags in `ci.yml`**, as
   `codeql.yml` already does for `main`. Leave the `codeql.yml` filter as it
   is: a tag trigger there would add runs. A pull request branch is then
   checked only through its `pull_request` event. Here that would have halved
   the Dependabot cost, from $3.00 to $1.50.
3. **Skip documentation-only changes.** Add a `paths-ignore` filter for
   `docs/**` and the top-level guides only: `README.md`, `README.fr.md`,
   `CONTRIBUTING.md` and `SECURITY.md`. Do not use `**/*.md`. The DMG packages
   `LICENSING.md`, `THIRD_PARTY_NOTICES.md` and the notice files under
   `third_party/`, and the generated Xcode project lists the Markdown files
   under `macos/`.
4. **Run the macOS jobs only when needed:** on pull requests, on demand
   (`ci.yml` already accepts `workflow_dispatch`) and on version tags. Keep the
   Linux job on every push to `main`. Run the macOS jobs by hand before
   tagging: a tag starts the release workflow at the same time, and the release
   does not wait for these checks.
5. **Keep the Intel engine job (`macos-15-intel`) for releases and manual
   runs.** At 6 to 10 minutes ($0.37 to $0.62), it costs three to five times
   the arm64 engine job. Most of what it checks is covered elsewhere: the
   application job already builds the engine with cgo for x86_64, and the
   arm64 job runs `go vet` without cgo for both darwin architectures. Only the
   amd64 `go test -race` and the patched Xray-core tests would wait for a
   release or a manual run.
6. **Merge or close Dependabot's pull request before editing the files it
   updates.** Dependabot rebuilds its pull request when `main` changes one of
   them, and each new version runs the checks again. A monthly interval in
   `.github/dependabot.yml` also spaces out its action updates.
7. **If you add a payment method, set an Actions budget.** Open
   <https://github.com/settings/billing>, then **Budgets and alerts** and
   **New budget**. Select **Stop usage when budget limit is reached**: GitHub
   then stops jobs at that amount instead of billing more. The included-usage
   alerts send an email at 90% and 100% of the allowance
   ([budgets](https://docs.github.com/en/billing/how-tos/set-up-budgets)).
8. **Making the repository public** removes the cost of standard runners.
   That is a decision for the repository owner.

## What is cached

- `.toolchain/downloads` and the pub cache are cached between runs.
- Go modules are cached only for `tools/build-engine.sh`, in the engine job.
  The plain `go` steps of that job and the application job download them on
  every run.
- These are deliberately not cached: the Flutter SDK checkout with its
  precache artifacts, and build outputs such as the vcpkg binary cache.
- The release workflow caches nothing.

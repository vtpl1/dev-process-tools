# dev-process-tools

Process checks for AI-agent-driven development: each one enforces a rule of the software-development-guidelines enforcement map, so the rule fails CI instead of relying on goodwill.

**Version:** 0.5.1 (2026-12-23). Changes: [CHANGELOG.md](CHANGELOG.md). Code follows [vtpl1/coding-guidelines](https://github.com/vtpl1/coding-guidelines) v0.3.0.

## Checks

| Command | Rule | Fails when |
|---|---|---|
| `attribution --range BASE..HEAD` / `--text FILE` / `--commit-msg FILE` | PRC-20 | A commit message or PR text attributes work to an AI (co-author trailer, "generated with" footer, tool links) |
| `brief-paths BRIEF BASE HEAD` | PRC-03 | The branch changes a file outside the brief's `Allowed paths` row; a rename changes both its old and its new path |
| `test-weakening BASE HEAD` | PRC-11 | A test file is deleted, a skip or focus marker is added, or test assertions fall |
| `size [ROOT] [--tier lite\|full] [--report] [--explained]` | PRC-21 | A document passes a hard limit, a requirement row passes 60 words, or an always-loaded file passes its soft limit |
| `links [ROOT]` | PRC-21 | A relative link or a `§` section reference does not resolve |
| `suppressions [ROOT]` | GEN-7 | A `lint-suppressions.yaml` entry is incomplete, expired or names a missing path, or a ruff per-file ignore loosens the baseline without an entry |
| `ci --base REF [--merge --head REF] [--head-ref BRANCH] [--pr-text FILE] [--tier T] [--docs-root D] [--brief-dir D] [--skip-test-weakening] [--attest --pr N [--key KEY]]` | all of the above; PRC-06 | Any step of a pull request's process checks fails; this is the command `process-checks.yml` runs. With `--attest` the head ref, PR text and approval label come from the PR, and a passing run is signed and posted to it |
| `attest-verify --pr N --tier T [--allowed-signers FILE] [--docs-root D] [--brief-dir D] [--container-digest D]` | PRC-06 | The PR's current head has no valid attestation, or any input it binds no longer matches, or its steps are not the ones `ci` runs, or a step failed or skipped for a reason that no longer holds |
| `merge-gate --pr N --tier T [--merge] [--allowed-signers FILE] [--docs-root D] [--brief-dir D] [--container-digest D]` | PRC-04 | Any check of the merge rule fails: human approval of the head, code owners, attestation, verifier pass, up to date and mergeable, merge authority in the brief, critical-change controls, default-branch base. With `--merge` and every check passing, and the base unmoved, it merges |

Exit codes: `0` clean, `1` a check failed, `2` a check could not run. Python 3.12 or later, standard library only.

## Use in a repository

**In hosted CI (optional):** where GitHub Actions is available, call the reusable workflow, pinned to a tag.

```yaml
# .github/workflows/process.yml
on: pull_request
jobs:
  process:
    uses: vtpl1/dev-process-tools/.github/workflows/process-checks.yml@v0.5.1
    with:
      tier: full          # or lite
      tools-ref: v0.5.1   # same tag as in uses:
    secrets:
      tools-token: ${{ secrets.DEV_PROCESS_TOOLS_TOKEN }}
```

The workflow requires the `tools-token` secret even though this repository is public: give callers a `DEV_PROCESS_TOOLS_TOKEN` secret holding a token that can read it. The `brief-paths` step finds `docs/briefs/<task-id>.md` from a branch named `<prefix>/<task-id>-<slug>`; set `brief-dir` if briefs live elsewhere. The label `test-change-approved` (applied by a human) skips the test-weakening step.

**Locally and as a git hook:**

```sh
git clone --branch v0.5.1 https://github.com/vtpl1/dev-process-tools ../dev-process-tools
export PYTHONPATH=../dev-process-tools/src
python -m dev_process_tools attribution --range origin/main..HEAD
# .git/hooks/commit-msg:
#   PYTHONPATH=../dev-process-tools/src python -m dev_process_tools attribution --commit-msg "$1"
```

## Run a pull request's CI locally

The same command the reusable workflow runs, on the merge of the PR into its base, as GitHub checks it out:

```sh
export PYTHONPATH=../dev-process-tools/src
gh pr view <number> --json title,body --jq '.title + "\n\n" + .body' > pr.txt
git fetch origin
python -m dev_process_tools ci --merge --base origin/main --head origin/<branch> \
  --head-ref <branch> --pr-text pr.txt --tier lite
```

It prints one `PASS`, `FAIL` or `SKIP` line per step, with the commit checked and its base, and exits `1` on any failure. The merge is made in a temporary worktree that is removed afterwards; the repository's own checkout is not touched. Add `--skip-test-weakening` only when a human has applied the `test-change-approved` label. Without `--merge`, the steps run on the current checkout against `--base`.

## Attest a local run

No hosted runner is trusted; a human's signed attestation of a passing `ci --merge` run stands in for it (guidelines `process/source-control-and-release.md` §3.1).

```sh
python -m dev_process_tools ci --merge --base origin/main --head origin/<branch> --tier lite --attest --pr <number>
python -m dev_process_tools attest-verify --pr <number> --tier lite --container-digest <pinned digest>
```

`--attest` needs `--merge` and `--pr`, and runs only on a run with no failures, whose head is the PR head and whose base is the current tip of the PR's base branch. Every input that decides what is checked comes from the PR through `gh`: the head ref (to find the brief), the title and body (as PR text) and the `test-change-approved` label (to skip the test-weakening step); `--head-ref`, `--pr-text` and `--skip-test-weakening` are refused with `--attest`. It signs a canonical JSON payload (repository, PR, base and head, head ref, SHA-256 of the PR text, docs root, brief dir, whether the label was present, the date the lint exceptions were judged on, the `git merge-tree --write-tree` result, tools version, `DEV_CONTAINER_DIGEST` or `none`, tier, each step's name, result and, for a SKIP, its reason, signer, UTC time) with `ssh-keygen -Y sign -n dev-process-tools`, using `--key` or `git config user.signingkey`. The signer is the `gh` login. It posts the payload and signature as one PR comment and sets the `process` status of the head commit to success, linking to that comment.

`attest-verify` passes only if, at verify time, the same checks on the same inputs would give the same results. It takes the newest attestation comment for the PR's current head whose author is the signer the payload names, that signer is listed in the allowed signers file as committed in the PR's base commit (default `.github/allowed_signers`, lines of `<login> <public key>`), so a PR cannot add its own signer, and the signature verifies. Any other comment, such as a forged, copied, unsigned or unknown signer's one, is ignored and cannot block a valid attestation. Then the tier equals `--tier` and the recorded steps are the ones `ci` runs for it, in order; every step is PASS, or SKIP for an accepted reason (test weakening only for the approval reason while the PR carries the `test-change-approved` label; brief paths only when the head ref has no task ID or its brief is absent at the base commit and in the merge tree; never the PR text or any other step); the repository, PR number, head ref, PR text hash and label match the PR's, and docs root and brief dir equal `--docs-root` and `--brief-dir` (defaults `.` and `docs/briefs`); the base and merge tree match the PR as it is now, the tools version equals the running one, the digest equals `--container-digest` (default `none`), and no lint exception in the merge tree has expired by the verify date. A new commit or a moved base invalidates the attestation. Fetch the base and head first; the merge tree is computed locally. GitHub is reached only through `gh`, which must be logged in.

## Merge gate

The merge agent runs `merge-gate` before it merges (guidelines `process/source-control-and-release.md` §2.3):

```sh
python -m dev_process_tools merge-gate --pr <number> --tier lite --container-digest <pinned digest>          # report only
python -m dev_process_tools merge-gate --pr <number> --tier lite --container-digest <pinned digest> --merge  # merge if every check passes
```

It reports one line per check, each under PRC-04, and fails unless all eight hold:

1. **Human approval.** For some login, the newest submitted review is `APPROVED` and was made on the current head commit; that login is a principal in the allowed signers file and is not the PR author. A login not in that file is not human and never counts.
2. **Code owners.** For each changed path (a rename counts under both its old and its new path), the last matching rule of `CODEOWNERS` (`.github/`, the root or `docs/`) names an owner who approved under 1. A team owner `@org/team` is resolved through `gh api`; an e-mail owner cannot approve.
3. **Attestation.** `attest-verify` passes with the same options.
4. **Verifier.** No PR comment that names the head, by its full SHA or a prefix of 7 or more characters, has a verdict line other than a pass, whoever wrote it, even if a pass is newer. A verdict line is `Verdict`, with up to three words or cells before it and a note in brackets after it, then a colon, a table cell, the next line, or `is`, `was` or a dash before `Fail`; bold, headings and list items make no difference, and a quoted line (`>`) states no verdict. A pass is `Pass` or `Pass with minor findings`, alone or followed by a note in brackets or `, round <n>`. Verifiers should write exactly `**Verdict:** Fail`: other wording may be missed. And a comment with a line that is exactly `**Verdict:** Pass` or `**Verdict:** Pass with minor findings` outside a code block, and that names the full head SHA, was posted by a login listed in `.github/verifiers` that is neither the PR author nor an approver counted under 1. `.github/verifiers` lists one login per line; `#` starts a comment. A missing file, or one that lists no login, fails this check.
5. **Up to date and mergeable.** GitHub reports the PR `MERGEABLE`, and the attestation's base is the current tip of the base branch.
6. **Brief.** The brief `docs/briefs/<task-id>.md` (`--brief-dir`), found from the branch name, has a "Commit authority" row in which one part, between commas or semicolons, is exactly "merge agent merges after human approval". The template's unfilled row, with its ` / ` alternatives, grants nothing.
7. **Critical change.** The PR is critical when a brief table row whose label starts "Critical change" says anything but `no`, or a changed path matches a critical `CODEOWNERS` rule. A rule is critical when any line of the nearest comment block above it, with no blank line between, contains `CA-<number>`, so one such block covers the rules below it; a comment on a rule's own line covers that rule only:

   ```text
   # CA-10: CI and enforcement configuration
   /.github/ @org/process-owners
   /ruff.toml @org/process-owners
   ```

   A critical PR also needs at least two approvers under 1, one of whom is not the brief's author (the login GitHub links to the first commit of the brief on the base) and has posted an own attestation of the head that passes `attest-verify`. That run comes in addition to the change owner's, so two different allowed signers must each have a passing attestation. The brief's author is read from its history, so a shallow clone fails.
8. **Base branch.** The PR's base is the repository's default branch.

The allowed signers file, `.github/verifiers`, `CODEOWNERS` and the brief are read from the PR's base commit, so a PR cannot add its own approver, verifier, owner or merge authority. With `--merge` and every check passing it re-reads the PR, its reviews and comments, and the tip of the base branch; if anything changed since the checks, it does not merge and says so (exit 1). Otherwise it runs `gh pr merge <number> --merge --match-head-commit <head>` with a body of one `Approved-by: <login>` line per counted approver and `Attestation: <comment URL>`; with any failure it never merges. Without `--merge` it only reports.

## Development

```sh
python -m pip install --require-hashes -r requirements-dev.txt   # ruff and mypy, pinned with hashes
export PYTHONPATH=src
python -m ruff format --check src tests
python -m ruff check --ignore-noqa src tests
python -m mypy --config-file mypy.ini src tests
python -m unittest discover -s tests -t .
```

Lint configuration is the coding-guidelines baseline (`ruff-baseline.toml`, `mypy.ini`), unchanged; every exception is in `lint-suppressions.yaml`. Rules for agents working here: [AGENTS.md](AGENTS.md).

## Roadmap

| Version | Adds |
|---|---|
| 0.6.0 | `attest-verify` fails an attestation made with check code that differs from the verifier's (brief T-003) |
| 0.7.0 | Generalised from VRTCX `tools/docs`: ID register and claims (PRC-19), no-loss shortening check (PRC-22), index generation and freshness (PRC-23), ID lookup, task status from branches and PRs |
| 0.8.0 | Branch name and brief existence (PRC-01, PRC-02), test-author and implementer path rules (PRC-10), `CODEOWNERS` covers critical areas (PRC-08), `agent-config.yaml` validation (PRC-24), PR hand-off sections (PRC-18, PRC-30) |
| later | Ledger completeness (PRC-25), rework counting (PRC-26), brief load budget (PRC-29), verifier family check (PRC-09) |

## Versioning

Semantic versioning. A new check or a stricter check is MINOR; a fix is PATCH; removing or loosening a check is MAJOR. Every change is recorded in [CHANGELOG.md](CHANGELOG.md). Callers pin a tag and upgrade deliberately.

# Changelog

> Every change to a check, its rule or its behaviour, newest first. Versioning: [README](README.md#versioning).

## 0.5.1 (2026-12-23)

Fixes to `merge-gate` (PRC-04), closing the low findings of the 0.5.0 verification (PR #11).

- A fail also blocks as `**Verdict (round 2):** Fail`, `Verdict is Fail`, in a later table cell and after a symbol.
- A pass in a code block does not count. `Pass (0 failures)` and `Pass, round 2` no longer block.
- Extra spaces or bold inside a brief's row label no longer hide it.
- The brief grants merge only with the template's phrase "merge agent merges after human approval", unaltered.
- README: the exact verdict forms, the current tag in the examples, and hosted CI described as optional.

## 0.5.0 (2026-11-14)

Stricter `merge-gate` (PRC-04), closing the six findings of the T-002 verification (PR #8). It now has eight checks.

- Verifier: a pass counts only from a login listed in `.github/verifiers` of the base commit (one per line, `#` starts a comment) that is neither the PR author nor a counted approver. Any verdict line other than a pass in a comment naming the head blocks, whoever posted it and even under a newer pass. A missing or empty `.github/verifiers` fails the check.
- Changed paths are read with `git diff -z --no-renames --name-only` and split on NUL, so a rename counts under both its paths and a non-ASCII path is matched as committed. This is the shared helper, so `brief-paths` (PRC-03) now also reports the old path of a rename.
- New check "critical change": a PR whose brief's "Critical change" row says anything but `no`, or that changes a path under a `CODEOWNERS` rule that a comment marks `CA-<number>`, needs two counted approvers, one of them not the brief's author (the login GitHub links to the brief's first commit on the base) with an own attestation of the head that passes `attest-verify`, and passing attestations by two different signers.
- From the first verification of this release (PR #11): the "Critical change" label is matched by its start, so the guidelines' template row counts; `CA-<number>` is read from the whole comment block above a rule and from the rule's own line; a verdict other than a pass blocks in any layout and with a shortened or upper-case head SHA; finding the brief's author fails in a shallow clone.
- From the second verification: a submodule change counts even when `.gitmodules` ignores it; the PR author is read from the same API as comments, so an App cannot verify its own PR; any "Critical change" row that does not say `no` makes the PR critical; the unfilled "Commit authority" row grants nothing; the PR, reviews and comments are re-read just before merging; a report in the guidelines' template layout counts. Comments are read without `gh api --slurp`, which gh 2.46 lacks.
- New check "base branch": the PR's base must be the repository's default branch.
- With `--merge`, the base tip is re-read just before `gh pr merge`; if it moved since the checks, the gate does not merge and fails, saying so.
- `attest.verification` takes an optional signer, counting only that login's attestations.
- Roadmap: 0.6.0 is reserved for brief T-003 (attested check source); the VRTCX extraction moves to 0.7.0.

## 0.4.0 (2026-11-14)

- New `merge-gate --pr N --tier T [--merge]` (PRC-04): the merge agent's checks of guidelines `process/source-control-and-release.md` §2.3. It fails unless a login in the allowed signers file other than the PR author approved the current head as its newest review, a code owner (users, or teams resolved through `gh api`) of every changed path approved, `attest-verify` passes, the newest verification report naming the head records a pass, the PR is mergeable and the attestation's base is the current base, and the brief's "Commit authority" row says "merge agent merges". Signers, `CODEOWNERS` and the brief are read from the base commit. `--merge` merges with `gh pr merge --match-head-commit` only when every check passes, naming the approvers and the attestation in the merge commit body.
- `attest.verification` returns the attestation `attest-verify` judged along with its findings, so `merge-gate` reuses it.

## 0.3.0 (2026-11-14)

- New `ci --attest --pr N` (PRC-06): signs a passing `ci --merge` run with the human's SSH key, bound to the merge tree, tools version and container digest, posts it as a PR comment and sets the `process` commit status of the head. The head ref, PR text and `test-change-approved` label are read from the PR, never from flags; the payload records them, the PR text as a SHA-256, with docs root, brief dir, the run's date and each SKIP's reason.
- New `attest-verify --pr N` (PRC-06): passes only if, at verify time, the same checks on the same inputs would give the same results. It takes the newest attestation of the PR's current head whose author is its signer, listed in the allowed signers file of the PR's base commit, with a verifying signature; any other comment is ignored and cannot block it. The attestation must record the tier given by the required `--tier` and exactly the steps `ci` runs for it, no failed step and no SKIP whose reason does not still hold, no lint exception expired by the verify date, and match the PR's current repository, number, base, merge tree, head ref, PR text, `test-change-approved` label, the tools version, docs root, brief dir and container digest (`--container-digest`, default `none`).
- GitHub access goes through `gh` behind one interface; every subprocess call, including `gh` and `ssh-keygen`, now goes through the single runner in `git.py`.
- Roadmap: merge gate at 0.4.0; the VRTCX extraction moves to 0.5.0.

## 0.2.0 (2026-10-10)

- New `ci` command: every process check of a pull request in one command, with the same steps and skip rules as the reusable workflow. `--merge` checks the merge of the PR head into its base in a temporary worktree, as `actions/checkout` does for `pull_request`, so a PR can be checked locally when GitHub Actions cannot run.
- `process-checks.yml` now runs `python -m dev_process_tools ci`, so local and CI runs cannot drift apart.
- Roadmap: the VRTCX extraction moves to 0.3.0.

## 0.1.1 (2026-10-09)

- Fixed: `links` no longer reads links, `§` references or numbered headings inside fenced code blocks or inline code spans, so documented examples such as `[file](path) §n` are not reported as broken. Found by the first run on software-development-guidelines.

## 0.1.0 (2026-10-09)

- First release, moved from software-development-guidelines `tools/` and rebuilt as a package that meets coding-guidelines v0.3.0.
- Checks: `attribution` (PRC-20), `brief-paths` (PRC-03), `test-weakening` (PRC-11), `size` (PRC-21), `links` (PRC-21), new `suppressions` (GEN-7).
- Fixed while porting: commit messages are now read with git's `%x00` and `%x1e` escapes, because a literal NUL in an argument fails on Windows.
- Reusable workflow `process-checks.yml` for caller repositories; CI on Linux and Windows with Python 3.12 and 3.14.

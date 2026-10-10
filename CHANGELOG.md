# Changelog

> Every change to a check, its rule or its behaviour, newest first. Versioning: [README](README.md#versioning).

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

"""Command line: `python -m dev_process_tools <check> ...`.

Exit 1 on any FAIL finding, 2 if a check cannot run.
"""

import argparse
import datetime
import os
import sys
from collections.abc import Callable
from pathlib import Path

from dev_process_tools import (
    attest,
    attribution,
    brief_paths,
    ci,
    links,
    merge_gate,
    size,
    suppressions,
    weakening,
)
from dev_process_tools.findings import Finding, Level, ToolError, has_failures
from dev_process_tools.github import GhCli

__all__ = ["main"]

_EXIT_CHECK_FAILED = 1
_EXIT_CANNOT_RUN = 2

type Handler = Callable[[argparse.Namespace], list[Finding]]
type Subcommands = argparse._SubParsersAction[argparse.ArgumentParser]


class AttestUsageError(ToolError):
    """`ci --attest` was given without `--merge` and `--pr`, or with an input the PR decides."""


def _check_attest_usage(arguments: argparse.Namespace) -> None:
    if arguments.pr is None or not arguments.merge:
        message = "ci --attest needs --merge and --pr"
        raise AttestUsageError(message)
    given = [
        flag
        for flag, value in (
            ("--head-ref", arguments.head_ref),
            ("--pr-text", arguments.pr_text),
            ("--skip-test-weakening", arguments.skip_test_weakening),
        )
        if value
    ]
    if given:
        message = f"ci --attest takes {', '.join(given)} from the PR; do not pass it"
        raise AttestUsageError(message)


def _attribution(arguments: argparse.Namespace) -> list[Finding]:
    if arguments.range:
        return attribution.check_commits(arguments.range, arguments.repository)
    text_file: Path = arguments.text or arguments.commit_msg
    return attribution.check_text(text_file.read_text(encoding="utf-8"), text_file.as_posix())


def _brief_paths(arguments: argparse.Namespace) -> list[Finding]:
    return brief_paths.check(arguments.brief, arguments.base, arguments.head, arguments.repository)


def _weakening(arguments: argparse.Namespace) -> list[Finding]:
    return weakening.check(arguments.base, arguments.head, arguments.repository)


def _size(arguments: argparse.Namespace) -> list[Finding]:
    findings = size.check_tree(arguments.root, size.Tier(arguments.tier))
    if not arguments.explained:
        findings = [finding for finding in findings if finding.level is not Level.EXPLAINED]
    return [*size.size_report(arguments.root), *findings] if arguments.report else findings


def _links(arguments: argparse.Namespace) -> list[Finding]:
    return links.check_tree(arguments.root)


def _today() -> datetime.date:
    return datetime.datetime.now(datetime.UTC).date()


def _suppressions(arguments: argparse.Namespace) -> list[Finding]:
    return suppressions.check(arguments.root, _today())


def _ci(arguments: argparse.Namespace) -> list[Finding]:
    options = ci.CiOptions(
        base=arguments.base,
        head=arguments.head,
        head_ref=arguments.head_ref,
        pr_text=arguments.pr_text,
        tier=size.Tier(arguments.tier),
        docs_root=arguments.docs_root,
        brief_dir=arguments.brief_dir,
        skip_test_weakening=arguments.skip_test_weakening,
        today=_today(),
    )
    if not arguments.attest:
        return ci.run(arguments.repository, options, merge=arguments.merge)
    _check_attest_usage(arguments)
    request = attest.AttestRequest(
        number=arguments.pr,
        key=arguments.key,
        container_digest=os.environ.get("DEV_CONTAINER_DIGEST", ""),
        now=datetime.datetime.now(datetime.UTC),
    )
    github = GhCli(arguments.repository)
    with attest.pr_options(github.pull_request(arguments.pr), options) as pr_options:
        report = ci.report(arguments.repository, pr_options, merge=True)
        return [*report.findings, *attest.attest(report, request, github, arguments.repository)]


def _verify_request(arguments: argparse.Namespace) -> attest.VerifyRequest:
    return attest.VerifyRequest(
        number=arguments.pr,
        allowed_signers=arguments.allowed_signers,
        tier=size.Tier(arguments.tier),
        container_digest=arguments.container_digest,
        docs_root=arguments.docs_root,
        brief_dir=arguments.brief_dir,
        today=_today(),
    )


def _attest_verify(arguments: argparse.Namespace) -> list[Finding]:
    request = _verify_request(arguments)
    return attest.verify(request, GhCli(arguments.repository), arguments.repository)


def _merge_gate(arguments: argparse.Namespace) -> list[Finding]:
    request = merge_gate.GateRequest(_verify_request(arguments), merge=arguments.merge)
    return merge_gate.check(request, GhCli(arguments.repository), arguments.repository)


def _add_ci(commands: Subcommands) -> None:
    parser = commands.add_parser("ci", help="every process check of a PR, as process-checks.yml")
    parser.add_argument("--base", required=True, help="base branch or commit, e.g. origin/main")
    parser.add_argument("--head", default="HEAD", help="PR head; used with --merge")
    parser.add_argument("--merge", action="store_true", help="check the merge of head into base")
    parser.add_argument("--head-ref", default="", help="PR branch name; not with --attest")
    parser.add_argument("--pr-text", type=Path, help="PR title and body file; not with --attest")
    parser.add_argument("--tier", choices=[tier.value for tier in size.Tier], default="full")
    parser.add_argument("--docs-root", default=".")
    parser.add_argument("--brief-dir", default="docs/briefs")
    parser.add_argument(
        "--skip-test-weakening", action="store_true", help="human-approved; not with --attest"
    )
    parser.add_argument("--attest", action="store_true", help="PRC-06: sign and post a pass")
    parser.add_argument("--pr", type=int, help="pull request number; used with --attest")
    parser.add_argument("--key", default="", help="SSH key; default git config user.signingkey")
    parser.add_argument("--repository", type=Path, default=Path())
    parser.set_defaults(handler=_ci)


def _add_verify_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--pr", type=int, required=True, help="pull request number")
    parser.add_argument(
        "--allowed-signers",
        default=".github/allowed_signers",
        help="repository path, read from the PR's base commit",
    )
    parser.add_argument(
        "--tier", choices=[tier.value for tier in size.Tier], required=True, help="the ci tier"
    )
    parser.add_argument("--docs-root", default=".", help="the docs root ci uses")
    parser.add_argument("--brief-dir", default="docs/briefs", help="the brief dir ci uses")
    parser.add_argument(
        "--container-digest", default="", help="the pinned dev container digest; default none"
    )
    parser.add_argument("--repository", type=Path, default=Path())


def _add_attest_verify(commands: Subcommands) -> None:
    parser = commands.add_parser(
        "attest-verify", help="PRC-06: the PR's attestation is valid for it as it is now"
    )
    _add_verify_arguments(parser)
    parser.set_defaults(handler=_attest_verify)


def _add_merge_gate(commands: Subcommands) -> None:
    parser = commands.add_parser(
        "merge-gate", help="PRC-04: the PR meets every check of the merge rule"
    )
    _add_verify_arguments(parser)
    parser.add_argument("--merge", action="store_true", help="merge when every check passes")
    parser.set_defaults(handler=_merge_gate)


def _add_attribution(commands: Subcommands) -> None:
    parser = commands.add_parser("attribution", help="PRC-20: no AI attribution")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--range", help="commits to check, for example origin/main..HEAD")
    source.add_argument("--text", type=Path, help="file holding PR title and body")
    source.add_argument("--commit-msg", type=Path, help="commit message file (git commit-msg hook)")
    parser.add_argument("--repository", type=Path, default=Path())
    parser.set_defaults(handler=_attribution)


def _add_diff_checks(commands: Subcommands) -> None:
    paths = commands.add_parser("brief-paths", help="PRC-03: changes stay inside the brief")
    paths.add_argument("brief", type=Path)
    weak = commands.add_parser(
        "test-weakening", help="PRC-11: no deleted, skipped or thinned tests"
    )
    for parser, handler in ((paths, _brief_paths), (weak, _weakening)):
        parser.add_argument("base")
        parser.add_argument("head")
        parser.add_argument("--repository", type=Path, default=Path())
        parser.set_defaults(handler=handler)


def _add_document_checks(commands: Subcommands) -> None:
    sizes = commands.add_parser("size", help="PRC-21: document size limits")
    sizes.add_argument(
        "--tier", choices=[tier.value for tier in size.Tier], default=size.Tier.FULL.value
    )
    sizes.add_argument("--explained", action="store_true", help="also list explained exceptions")
    sizes.add_argument("--report", action="store_true", help="also list every file with its size")
    references = commands.add_parser(
        "links", help="PRC-21: relative links and section references resolve"
    )
    register = commands.add_parser(
        "suppressions", help="GEN-7: lint exceptions registered, complete and unexpired"
    )
    for parser, handler in ((sizes, _size), (references, _links), (register, _suppressions)):
        parser.add_argument("root", type=Path, nargs="?", default=Path())
        parser.set_defaults(handler=handler)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dev-process-tools", description=__doc__)
    commands = parser.add_subparsers(required=True, metavar="check")
    _add_attribution(commands)
    _add_diff_checks(commands)
    _add_document_checks(commands)
    _add_ci(commands)
    _add_attest_verify(commands)
    _add_merge_gate(commands)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one check, print its findings and return the exit code."""
    arguments = _parser().parse_args(argv)
    handler: Handler = arguments.handler
    try:
        findings = handler(arguments)
    except ToolError as error:
        sys.stderr.write(f"cannot run: {error}\n")
        return _EXIT_CANNOT_RUN
    failures = sum(finding.level is Level.FAIL for finding in findings)
    lines = [finding.render() for finding in findings]
    lines.append(f"{failures} failure(s), {len(findings) - failures} other finding(s)")
    sys.stdout.write("\n".join(lines) + "\n")
    return _EXIT_CHECK_FAILED if has_failures(findings) else 0


if __name__ == "__main__":
    sys.exit(main())

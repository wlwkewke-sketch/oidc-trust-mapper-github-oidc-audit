"""Command-line interface for oidc-trust-mapper."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from oidc_trust_mapper import __version__
from oidc_trust_mapper.checks import EXPLAIN, analyze
from oidc_trust_mapper.demo import write_demo
from oidc_trust_mapper.model import _clean
from oidc_trust_mapper.output import format_html, format_human, format_json
from oidc_trust_mapper.parse import ParseResult, parse_path

BANNER = "oidc-trust-mapper: offline analysis of local files only. No cloud calls are made."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidc-trust-mapper",
        description=(
            "Map who can assume each AWS/GCP/Azure role through GitHub OIDC. "
            "Point it at exported trust policies and/or a folder of GitHub "
            "workflow YAML; formats are auto-detected."
        ),
        epilog=(
            "Examples: oidc-trust-mapper demo | oidc-trust-mapper aws-export.json "
            ".github/workflows | oidc-trust-mapper --explain ANY-REPO. "
            "Exit codes: 0 = no findings needing attention, 1 = findings, "
            "2 = input or usage error. Finding codes: " + ", ".join(sorted(EXPLAIN))
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        metavar="INPUT",
        help=(
            "Trust export file/folder or workflow file/folder (auto-detected). "
            "Use the pseudo-command `demo` to generate a synthetic dataset. "
            "At least one input is required unless --demo or --explain is used."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate a synthetic demo dataset and analyse it (same as the `demo` pseudo-command)",
    )
    parser.add_argument(
        "--out",
        metavar="DIR",
        default="",
        help="Folder for demo data (default: a fresh temp folder). Only valid with demo.",
    )
    parser.add_argument(
        "--workflows",
        metavar="DIR",
        action="append",
        default=[],
        help="Extra workflow folder/file to scan. May be repeated.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit the full report as JSON on stdout",
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        default="",
        help="Write a self-contained HTML report to FILE (no CDN, works offline)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Never use ANSI colour, even on a TTY",
    )
    parser.add_argument(
        "--explain",
        metavar="CODE",
        default="",
        help=(
            "Explain one finding code (what it looks for, why, false positives, "
            "references) and exit"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show version and exit",
    )
    return parser


def _print_explain(code: str) -> int:
    entry = EXPLAIN.get(code.upper())
    if entry is None:
        print(f"error: unknown finding code '{_clean(code)}'", file=sys.stderr)
        print("available codes: " + ", ".join(sorted(EXPLAIN)), file=sys.stderr)
        return 2
    print(_clean(code.upper()))
    print(f"What it looks for: {entry['what']}")
    print(f"Why it matters: {entry['why']}")
    print(f"False positives / notes: {entry['false_positives']}")
    print(f"References: {entry['references']}")
    return 0


def _merge_into(total: ParseResult, extra: ParseResult) -> None:
    total.roles.extend(extra.roles)
    total.workflows.extend(extra.workflows)
    total.inputs.extend(extra.inputs)
    total.malformed.extend(extra.malformed)
    total.workflow_files += extra.workflow_files
    total.non_github_roles += extra.non_github_roles


def main(argv: Sequence[str] | None = None) -> int:
    # Report and evidence text can carry characters a cp1252 console cannot
    # encode (for example a snowman in a workflow client-id). Replace what
    # the console cannot represent instead of failing the whole run with a
    # UnicodeEncodeError.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, TypeError, ValueError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    print(BANNER, file=sys.stderr)

    if args.explain:
        return _print_explain(args.explain)

    inputs = list(args.inputs)
    demo = bool(args.demo)
    if inputs and inputs[0] == "demo":
        demo = True
        inputs = inputs[1:]
        if inputs:
            print(
                "error: `demo` takes no extra inputs (use --out DIR for its folder)",
                file=sys.stderr,
            )
            return 2
    if demo and inputs:
        print(
            "error: `demo` takes no extra inputs (use --out DIR for its folder)",
            file=sys.stderr,
        )
        return 2
    if args.out and not demo:
        print("error: --out is only valid together with demo", file=sys.stderr)
        return 2
    if demo and args.workflows:
        print("error: --workflows cannot be combined with demo", file=sys.stderr)
        return 2

    demo_dir: Path | None = None
    try:
        if demo:
            demo_dir = (
                Path(args.out)
                if args.out
                else Path(tempfile.mkdtemp(prefix="oidc-trust-mapper-demo-"))
            )
            written = write_demo(demo_dir)
            print(
                f"Demo dataset written to {demo_dir} ({len(written)} files)",
                file=sys.stderr,
            )
            inputs = [str(demo_dir)]
        elif not inputs and not args.workflows:
            print(
                "error: provide at least one INPUT (trust export or workflow folder), "
                "or run `oidc-trust-mapper demo`",
                file=sys.stderr,
            )
            return 2

        paths = [Path(p) for p in inputs] + [Path(p) for p in args.workflows]
        for path in paths:
            if not path.exists():
                print(f"error: input does not exist: {path}", file=sys.stderr)
                return 2

        # The same file/folder passed twice (for example as both a positional
        # input and --workflows) must only be counted once.
        unique_paths: list[Path] = []
        seen_paths: set[str] = set()
        for path in paths:
            try:
                key = str(path.resolve())
            except OSError:
                key = str(path)
            if key not in seen_paths:
                seen_paths.add(key)
                unique_paths.append(path)

        merged = ParseResult()
        for path in unique_paths:
            _merge_into(merged, parse_path(path))
    except Exception as exc:  # never leak a traceback to the user
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not merged.roles and not merged.workflows and not merged.workflow_files:
        print(
            "error: could not recognise any GitHub OIDC trust export "
            "(AWS/GCP/Azure JSON) or workflow YAML in the inputs.",
            file=sys.stderr,
        )
        for item in merged.inputs:
            print(f"  {item.path}: detected as {item.detected}", file=sys.stderr)
        for entry in merged.malformed:
            print(f"  {_clean(entry)}", file=sys.stderr)
        print(
            "hint: AWS `aws iam get-role` / get-account-authorization-details, "
            "a GCP workload-identity-pool provider export, an Azure federated "
            "credential export, or a folder of .yml/.yaml workflows all work.",
            file=sys.stderr,
        )
        return 2

    try:
        report = analyze(
            merged.roles,
            merged.workflows,
            merged.malformed,
            merged.inputs,
            merged.workflow_files,
        )

        if args.html:
            try:
                Path(args.html).write_text(format_html(report), encoding="utf-8")
            except OSError as exc:
                print(f"error: cannot write HTML report: {exc}", file=sys.stderr)
                return 2

        if args.json_output:
            print(format_json(report))
        else:
            use_color = not args.no_color and sys.stdout.isatty()
            print(format_human(report, use_color=use_color), end="")
    except Exception as exc:  # never leak a traceback to the user
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 1 if report.attention else 0


if __name__ == "__main__":
    raise SystemExit(main())

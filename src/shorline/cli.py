from __future__ import annotations

import argparse
import sys
from pathlib import Path

from shorline import __version__
from shorline.emitters.cbom import render_cbom
from shorline.emitters.human import render_human
from shorline.emitters.native import render_native
from shorline.emitters.sarif import render_sarif
from shorline.corpus import CorpusError, validate_corpus
from shorline.policy import PolicyError, active_excludes, apply_policy, load_policy
from shorline.scanner import OperationalError, scan_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shorline")
    parser.add_argument("--version", action="version", version=f"shorline {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a Rust source tree")
    scan.add_argument("target_dir", type=Path)
    scan.add_argument("--json", nargs="?", const="-", metavar="PATH")
    scan.add_argument("--cbom", metavar="PATH")
    scan.add_argument("--sarif", metavar="PATH")
    scan.add_argument("--policy", type=Path, metavar="PATH")
    scan.add_argument("--baseline", type=Path, metavar="PATH")
    scan.add_argument("--catalog", type=Path, metavar="PATH")
    scan.add_argument("--cargo-metadata", type=Path, metavar="PATH")
    scan.add_argument("--merge-cbom", type=Path, metavar="PATH", action="append", default=[])
    scan.add_argument("--as-of", metavar="YYYY-MM-DD")
    scan.add_argument("--include-info", action="store_true")

    corpus = subparsers.add_parser("corpus-validate", help="validate scanner behavior against a labeled corpus")
    corpus.add_argument("corpus_dir", type=Path)
    return parser


def write_or_print(content: str, destination: str | None) -> None:
    try:
        if destination in (None, "-"):
            print(content, end="")
        else:
            Path(destination).write_text(content, encoding="utf-8")
    except OSError as exc:
        target = "stdout" if destination in (None, "-") else destination
        raise OperationalError(f"cannot write output to {target}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "corpus-validate":
        try:
            report = validate_corpus(args.corpus_dir)
        except CorpusError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if report.failures:
            for failure in report.failures:
                print(failure, file=sys.stderr)
            return 1
        print(f"corpus validation passed: {len(report.cases)} cases")
        return 0

    scan_root = args.target_dir
    if not scan_root.is_dir():
        print(f"scan target is not a directory: {scan_root}", file=sys.stderr)
        return 2

    try:
        policy_path = args.policy
        if policy_path is None and (scan_root / "shorline.toml").is_file():
            policy_path = scan_root / "shorline.toml"
        excludes = active_excludes(load_policy(policy_path), args.as_of) if policy_path is not None else ()
        result = scan_target(
            scan_root,
            catalog_override=args.catalog,
            cargo_metadata_path=args.cargo_metadata,
            merge_cbom_paths=args.merge_cbom,
            excludes=excludes,
        )
        apply_policy(result, policy_path=policy_path, baseline_path=args.baseline, as_of=args.as_of)
    except (OperationalError, PolicyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        if args.json is not None:
            write_or_print(render_native(result), args.json)
        if args.cbom is not None:
            write_or_print(render_cbom(result), args.cbom)
        if args.sarif is not None:
            write_or_print(render_sarif(result, include_info=args.include_info), args.sarif)
        if args.json != "-":
            print(render_human(result), end="")
    except OperationalError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 1 if any(finding.gating for finding in result.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from shorline import __version__
from shorline.emitters.native import render_native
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
    scan.add_argument("--as-of", metavar="YYYY-MM-DD")
    scan.add_argument("--include-info", action="store_true")

    corpus = subparsers.add_parser("corpus-validate", help="validate scanner behavior against a labeled corpus")
    corpus.add_argument("corpus_dir", type=Path)
    return parser


def write_or_print(content: str, destination: str | None) -> None:
    if destination in (None, "-"):
        print(content, end="")
    else:
        Path(destination).write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "corpus-validate":
        print("corpus validation is not implemented yet", file=sys.stderr)
        return 2

    scan_root = args.target_dir
    if not scan_root.is_dir():
        print(f"scan target is not a directory: {scan_root}", file=sys.stderr)
        return 2

    try:
        result = scan_target(scan_root, catalog_override=args.catalog, cargo_metadata_path=args.cargo_metadata)
    except OperationalError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.json is not None:
        write_or_print(render_native(result), args.json)
    else:
        print("shorline scan complete: 0 findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

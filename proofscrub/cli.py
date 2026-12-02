"""Command-line interface for proofscrub."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .redactor import Redactor

FORMATS = ("auto", "json", "har", "xml", "text", "log")
SUFFIX_FORMAT = {
    ".har": "har",
    ".json": "json",
    ".xml": "xml",
    ".txt": "text",
    ".log": "log",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proofscrub",
        description="Redact secrets and PII from HAR, Burp, JSON, XML, and log evidence.",
    )
    parser.add_argument("input", nargs="?", help="input file; use - for stdin")
    parser.add_argument("-o", "--output", help="output file; default is stdout")
    parser.add_argument("-f", "--format", choices=FORMATS, default="auto")
    parser.add_argument("--map", dest="map_path", help="write placeholder fingerprints as JSON")
    parser.add_argument("--salt", default="", help="salt for deterministic fingerprints")
    parser.add_argument("--version", action="version", version=f"proofscrub {__version__}")
    return parser


def detect_format(path: Path | None, requested: str) -> str:
    if requested != "auto":
        return requested
    if path is None:
        return "text"
    return SUFFIX_FORMAT.get(path.suffix.lower(), "text")


def read_input(path: Path | None) -> str:
    try:
        raw = sys.stdin.buffer.read() if path is None else path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read input: {exc.strerror or exc}") from None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("input is not valid UTF-8; convert it before scrubbing") from None


def write_output(path: Path | None, content: str) -> None:
    if path is None:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
        return
    try:
        path.write_text(content + "\n", encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot write output: {exc.strerror or exc}") from None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.input and args.input != "-":
        input_path: Path | None = Path(args.input)
    else:
        input_path = None
    output_path = Path(args.output) if args.output else None
    map_path = Path(args.map_path) if args.map_path else None

    try:
        text = read_input(input_path)
        fmt = detect_format(input_path, args.format)
        result = Redactor(salt=args.salt).redact(text, fmt)
        write_output(output_path, result.text)
        if map_path:
            payload = {
                "fingerprints": result.fingerprints,
                "counts": result.counts,
                "salted": bool(args.salt),
            }
            map_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except ValueError as exc:
        print(f"proofscrub: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"proofscrub: {exc.strerror or exc}", file=sys.stderr)
        return 2

    print(f"proofscrub: {result.summary()}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

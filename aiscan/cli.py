"""Command line: aiscan PATH [--format text|json|sarif] [--output FILE] [--fail-on LEVEL]"""

import argparse
import sys
import tokenize
import warnings
from pathlib import Path

from .analyse import Analyser
from .output import FORMATS
from .rules import LEVELS, Finding

SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "site-packages"}


def python_files(paths: list[str]) -> list[Path]:
    files: set[Path] = set()
    for item in map(Path, paths):
        if item.is_dir():
            files |= {f for f in item.rglob("*.py") if not SKIP.intersection(f.relative_to(item).parts)}
        elif item.exists():
            files.add(item)
        else:
            raise FileNotFoundError(f"{item} does not exist")
    return sorted(files)


def scan(paths: list[str]) -> tuple[list[Finding], int, list[str]]:
    """Return the findings, how many files were read, and a note for each file that couldn't be."""
    findings, notes, count = [], [], 0
    for file in python_files(paths):
        try:
            with tokenize.open(file) as handle, warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                findings += Analyser(file.as_posix(), handle.read()).run()
            count += 1
        except (SyntaxError, UnicodeDecodeError, ValueError, RecursionError) as error:
            notes.append(f"Could not read {file}: {error}")
    return findings, count, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aiscan", description="Find security problems in Python apps that use language models.")
    parser.add_argument("paths", nargs="+", help="files or folders to scan")
    parser.add_argument("--format", choices=FORMATS, default="text")
    parser.add_argument("--output", help="write the results to this file")
    parser.add_argument("--fail-on", choices=[*LEVELS, "never"], default="low", help="lowest severity that fails the run")
    options = parser.parse_args(argv)

    try:
        findings, count, notes = scan(options.paths)
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        return 2
    report = FORMATS[options.format](findings, count)
    if options.output:
        Path(options.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    for note in notes:
        print(note, file=sys.stderr)
    if options.fail_on == "never":
        return 0
    worst = LEVELS.index(options.fail_on)
    return int(any(LEVELS.index(f.rule.severity) >= worst for f in findings))

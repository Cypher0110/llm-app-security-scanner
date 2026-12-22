"""Show results as text, JSON or SARIF, the format GitHub code scanning reads."""

import json

from . import __version__
from .rules import RULES, Finding


def text(findings: list[Finding], files: int) -> str:
    lines = []
    for f in findings:
        lines += [f"{f.path}:{f.line}:{f.column}  {f.rule_id}  {f.rule.severity}", f"  {f.rule.title}"]
        lines += [f"  Fix: {f.rule.fix}", ""]
    problems = f"{len(findings)} problem{'' if len(findings) == 1 else 's'}" if findings else "No problems"
    return "\n".join([*lines, f"{problems} found in {files} file{'' if files == 1 else 's'}."])


def as_json(findings: list[Finding], files: int) -> str:
    items = [
        {"path": f.path, "line": f.line, "column": f.column, "rule": f.rule_id, "severity": f.rule.severity,
         "title": f.rule.title, "fix": f.rule.fix}
        for f in findings
    ]
    return json.dumps({"files": files, "findings": items}, indent=2)


def sarif(findings: list[Finding], files: int) -> str:
    level = {"high": "error", "medium": "warning", "low": "note"}
    rules = [
        {"id": r.id, "shortDescription": {"text": r.title}, "help": {"text": r.fix},
         "defaultConfiguration": {"level": level[r.severity]}}
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": level[f.rule.severity],
            "message": {"text": f"{f.rule.title}. {f.rule.fix}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": f.line, "startColumn": f.column},
            }}],
        }
        for f in findings
    ]
    driver = {"name": "aiscan", "version": __version__, "rules": rules}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }, indent=2)


FORMATS = {"text": text, "json": as_json, "sarif": sarif}

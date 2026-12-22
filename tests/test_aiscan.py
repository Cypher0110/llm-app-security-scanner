import json
import re
from pathlib import Path

import pytest

from aiscan.analyse import Analyser
from aiscan.cli import main
from aiscan.rules import RULES

FIXTURES = Path(__file__).parent / "fixtures"
MODEL = "def ask(q):\n    return client.messages.create(messages=q).content[0].text\n"


def rules(source: str) -> list[str]:
    return [f.rule_id for f in Analyser("app.py", source).run()]


def test_every_marked_line_is_found_and_nothing_else():
    source = (FIXTURES / "vulnerable.py").read_text()
    expected = {(n, rule) for n, line in enumerate(source.splitlines(), 1) for rule in re.findall(r"# expect: (\w+)", line)}
    assert {(f.line, f.rule_id) for f in Analyser("v.py", source).run()} == expected
    assert {rule for _, rule in expected} == set(RULES) - {"SEC001"}


def test_safe_code_has_no_findings():
    assert rules((FIXTURES / "safe.py").read_text()) == []


KEYS = ["AKIA" + "Q7WERTYUIOPASDF2", "ghp" + "_" + "a1B2c3D4e5F6" * 3, "sk-" + "proj-" + "Zk39fjw0Q" * 4]


@pytest.mark.parametrize("key", KEYS)
def test_known_key_formats(key):  # keys are joined here so secret scanners don't flag this file
    assert rules(f'client = connect("{key}")') == ["SEC001"]


def test_named_secrets():
    assert rules('db_password = "' + "tR7#kQ9!mZ2x" + "pL" + '"') == ["SEC001"]
    assert rules('password = "changeme12345"\ntoken_url = "https://a.b/c1d2e3f4g5"\ntoken = "end of sentence 1"') == []


def test_import_alias():
    assert rules(MODEL + "from os import system as go\ngo(ask('x'))") == ["AI003"]


def test_flow_through_methods():
    source = MODEL + "class A:\n    def plan(self):\n        return ask('x')\n    def go(self):\n        exec(self.plan())\n"
    assert rules(source) == ["AI002"]


def test_flow_through_lists_and_branches():
    assert rules(MODEL + "parts = []\nif x:\n    parts.append(ask('x'))\nexec(' '.join(parts))") == ["AI002"]


def test_recursive_functions_finish():
    assert rules(MODEL + "def a(x):\n    return b(x)\ndef b(x):\n    return a(x) or x\nexec(b(ask('q')))") == ["AI002"]


def test_ignore_comment():
    line = MODEL + "exec(ask('x'))  # aiscan: ignore"
    assert rules(line) == rules(line + "[AI002]") == []
    assert rules(line + "[AI004]") == ["AI002"]


def test_exit_codes_and_formats(tmp_path, capsys):
    bad, good = str(FIXTURES / "vulnerable.py"), str(FIXTURES / "safe.py")
    assert main([good]) == 0
    assert main([bad]) == 1
    assert main([bad, "--fail-on", "never"]) == 0
    assert main(["missing.py"]) == 2
    capsys.readouterr()
    main([bad, "--format", "json"])
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 14
    main([bad, "--format", "sarif", "--output", str(tmp_path / "r.sarif")])
    run = json.loads((tmp_path / "r.sarif").read_text())["runs"][0]
    assert len(run["results"]) == 14 and len(run["tool"]["driver"]["rules"]) == len(RULES)


def test_broken_files_are_reported_not_fatal(tmp_path, capsys):
    (tmp_path / "broken.py").write_text("def (")
    (tmp_path / "fine.py").write_text("x = 1")
    assert main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert "1 file." in captured.out and "broken.py" in captured.err

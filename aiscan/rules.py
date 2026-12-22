"""The problems aiscan looks for, and how to fix each one."""

from dataclasses import dataclass

LEVELS = ("low", "medium", "high")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    fix: str


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    column: int
    rule_id: str

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]


_ALL = [
    Rule("AI001", "User input is placed in the system prompt", "high",
         "Keep the system prompt fixed and send user input in a separate user message."),
    Rule("AI002", "Model output is run as code", "high",
         "Don't run model output. Have the model choose from a fixed list of actions, or use an isolated sandbox."),
    Rule("AI003", "Model output reaches a system command", "high",
         "Map model output to a fixed list of allowed commands and arguments."),
    Rule("AI004", "Model output is used as a SQL query", "high",
         "Write the query yourself and pass values as parameters. If you must run generated SQL, use a read-only account."),
    Rule("AI005", "Model output is shown as raw HTML", "medium",
         "Escape model output or clean it with an HTML sanitiser before showing it."),
    Rule("AI006", "Model output chooses the URL to request", "medium",
         "Check the host against a list of allowed sites before making the request."),
    Rule("PY001", "User input is run as code", "high",
         "Parse the input instead, for example with ast.literal_eval or json.loads."),
    Rule("PY002", "User input reaches a shell command", "high", "Pass a list of arguments and leave shell=True out."),
    Rule("PY003", "User input is built into a SQL query", "high", "Use query parameters for values."),
    Rule("PY004", "Unsafe loading of stored data", "medium",
         "Use json, or yaml.safe_load. Pickle and yaml.load can run code hidden in the data."),
    Rule("SEC001", "Secret written in the code", "high",
         "Cancel this secret, create a new one and read it from an environment variable."),
]
RULES = {rule.id: rule for rule in _ALL}

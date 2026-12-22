"""Follow user input and model output through a Python file and report where they reach something risky.

Values carry labels: USER for anything a visitor controls and MODEL for anything a language model wrote.
Functions in the same file are linked by passing labels through their arguments and return values, and the
file is read again until nothing changes.
"""

import ast
import re

from .rules import Finding
from .secrets import is_known_key, is_named_secret

USER, MODEL = "user", "model"
Labels = frozenset[str]
NONE: Labels = frozenset()

MODEL_CALLS = (
    "completions.create", "messages.create", "responses.create", "completions.parse", "responses.parse",
    "generate_content", "litellm.completion", "litellm.acompletion", "ollama.chat", "ollama.generate",
)
MODEL_NAMES = re.compile(r"(^|_)(llm|chat_?model|chain)$", re.I)
ROUTES = {"get", "post", "put", "patch", "delete", "route", "websocket"}
REQUEST_PARTS = {"args", "form", "json", "get_json", "data", "values", "query_params", "cookies", "headers", "GET", "POST",
                 "body"}
CLEANERS = {"int", "float", "bool", "len", "isinstance", "hash", "literal_eval"}
SHELLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SUBPROCESS = {f"subprocess.{n}" for n in ("run", "call", "check_call", "check_output", "Popen")}
HTML = {"Markup", "HTMLResponse", "mark_safe", "render_template_string"}
WEB = re.compile(r"^(requests|httpx)\.(get|post|put|patch|delete|head)$|(^|\.)urlopen$")
QUERY = {"execute", "executemany", "executescript", "read_sql", "read_sql_query"}
IGNORE = re.compile(r"#\s*aiscan:\s*ignore(?:\[([\w, ]+)\])?")


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


class Analyser:
    def __init__(self, path: str, source: str):
        self.path, self.source = path, source
        self.tree = ast.parse(source, path)
        self.names: dict[str, str] = {}  # local name -> full import path
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.arguments: dict[tuple[str, str], Labels] = {}
        self.returns: dict[str, Labels] = {}
        self.findings: set[Finding] = set()
        self.scope = self.owner = ""
        self.env: dict[str, Labels] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                self.names |= {a.asname: a.name for a in node.names if a.asname}
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.names |= {a.asname or a.name: f"{node.module}.{a.name}" for a in node.names}

    def run(self) -> list[Finding]:
        self.collect(self.tree.body, "")
        for _ in range(8):
            before = (dict(self.arguments), dict(self.returns))
            self.env = {}
            self.scope = self.owner = ""
            self.block(self.tree.body)
            module = dict(self.env)
            for name, function in self.functions.items():
                self.function(name, function, module)
            if before == (self.arguments, self.returns):
                break
        self.secrets()
        return sorted(f for f in self.findings if not self.ignored(f))

    def collect(self, body: list[ast.stmt], owner: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                self.collect(node.body, f"{node.name}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[owner + node.name] = node
                self.collect(node.body, owner)

    def function(self, name: str, node: ast.FunctionDef | ast.AsyncFunctionDef, module: dict[str, Labels]) -> None:
        self.scope, self.owner = name, name.rpartition(".")[0]
        route = any(
            isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTES for d in node.decorator_list
        )
        self.env = dict(module)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            labels = self.arguments.get((name, arg.arg), NONE)
            if route and arg.arg not in ("self", "request", "db", "session"):
                kind = dotted(arg.annotation) if arg.annotation else ""
                if kind not in ("int", "float", "bool"):
                    labels |= {USER}
            self.env[arg.arg] = labels
        self.block(node.body)

    # Statements

    def block(self, body: list[ast.stmt]) -> None:
        for statement in body:
            self.statement(statement)

    def branches(self, *bodies: list[ast.stmt]) -> None:
        """Read every branch from the same starting point, then keep the labels from all of them."""
        start, merged = dict(self.env), {}
        for body in bodies:
            self.env = dict(start)
            self.block(body)
            for name, labels in self.env.items():
                merged[name] = merged.get(name, NONE) | labels
        self.env = merged

    def statement(self, node: ast.stmt) -> None:
        match node:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                return
            case ast.ClassDef():
                self.block([s for s in node.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))])
            case ast.Assign():
                labels = self.value(node.value)
                for target in node.targets:
                    self.assign(target, labels)
            case ast.AnnAssign() if node.value:
                self.assign(node.target, self.value(node.value))
            case ast.AugAssign():
                self.assign(node.target, self.value(node.target) | self.value(node.value))
            case ast.Return() if node.value:
                self.returns[self.scope] = self.returns.get(self.scope, NONE) | self.value(node.value)
            case ast.If():
                self.value(node.test)
                self.branches(node.body, node.orelse)
            case ast.For() | ast.AsyncFor():
                self.assign(node.target, self.value(node.iter))
                self.branches(node.body + node.body, [])
                self.block(node.orelse)
            case ast.While():
                self.value(node.test)
                self.branches(node.body + node.body, [])
                self.block(node.orelse)
            case ast.With() | ast.AsyncWith():
                for item in node.items:
                    labels = self.value(item.context_expr)
                    if item.optional_vars:
                        self.assign(item.optional_vars, labels)
                self.block(node.body)
            case ast.Try() | ast.TryStar():
                self.branches(node.body + node.orelse, *(node.body + h.body for h in node.handlers))
                self.block(node.finalbody)
            case ast.Match():
                self.value(node.subject)
                self.branches(*(case.body for case in node.cases), [])
            case _:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self.value(child)

    def assign(self, target: ast.AST, labels: Labels) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = labels
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, labels)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, labels)
        elif isinstance(target, (ast.Subscript, ast.Attribute)) and (name := dotted(target.value)):
            self.env[name] = self.env.get(name, NONE) | labels

    # Values

    def value(self, node: ast.AST | None) -> Labels:
        if node is None:
            return NONE
        if isinstance(node, ast.Name):
            return self.env.get(node.id, NONE)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Attribute):
            if node.attr in REQUEST_PARTS and dotted(node.value) in ("request", "self.request"):
                return frozenset({USER})
            if self.full(node) == "sys.argv":
                return frozenset({USER})
            return self.value(node.value)
        if isinstance(node, ast.Compare):
            for child in ast.iter_child_nodes(node):
                self.value(child)
            return NONE
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                self.assign(generator.target, self.value(generator.iter))
            parts = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
            return self.join(parts)
        if isinstance(node, ast.NamedExpr):
            labels = self.value(node.value)
            self.assign(node.target, labels)
            return labels
        if isinstance(node, ast.IfExp):
            self.value(node.test)
            return self.value(node.body) | self.value(node.orelse)
        if isinstance(node, ast.Lambda):
            return NONE
        if isinstance(node, ast.Dict):
            self.system_message(node)
        return self.join(ast.iter_child_nodes(node))

    def join(self, nodes) -> Labels:
        return frozenset().union(*(self.value(n) for n in nodes))

    def full(self, node: ast.AST) -> str:
        """The dotted name with import aliases replaced, so `import subprocess as sp` still matches."""
        first, dot, rest = dotted(node).partition(".")
        return self.names.get(first, first) + dot + rest

    def call(self, node: ast.Call) -> Labels:
        name = self.full(node.func)
        short = name.rpartition(".")[2]
        arguments = [self.value(a) for a in node.args]
        keywords = {k.arg: self.value(k.value) for k in node.keywords}
        receiver = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else NONE
        self.sinks(node, name, short, arguments, keywords)

        # list.append(x) and similar put x's labels on the list
        if isinstance(node.func, ast.Attribute) and short in ("append", "extend", "insert", "update", "add"):
            target = dotted(node.func.value)
            self.env[target] = self.env.get(target, NONE).union(*arguments)

        if any(name.endswith(c) for c in MODEL_CALLS) or self.calls_model(node):
            return frozenset({MODEL})
        if name == "input":
            return frozenset({USER})
        if short in CLEANERS:
            return NONE
        local = self.local(node)
        if local:
            self.pass_arguments(local, node, arguments, keywords)
            return self.returns.get(local, NONE)
        return receiver.union(*arguments, *keywords.values())

    def calls_model(self, node: ast.Call) -> bool:
        if not (isinstance(node.func, ast.Attribute) and node.func.attr in ("invoke", "ainvoke", "predict", "run")):
            return False
        return bool(MODEL_NAMES.search(dotted(node.func.value).rpartition(".")[2]))

    def local(self, node: ast.Call) -> str | None:
        name = dotted(node.func)
        if name.startswith("self.") and self.owner:
            name = f"{self.owner}.{name[5:]}"
        return name if name in self.functions else None

    def pass_arguments(self, name: str, node: ast.Call, arguments: list[Labels], keywords: dict) -> None:
        spec = self.functions[name].args
        names = [a.arg for a in (*spec.posonlyargs, *spec.args)]
        if names[:1] == ["self"]:
            names = names[1:]
        pairs = [*zip(names, arguments, strict=False), *((k, v) for k, v in keywords.items() if k)]
        for argument, labels in pairs:
            key = (name, argument)
            self.arguments[key] = self.arguments.get(key, NONE) | labels

    # Risky places

    def report(self, node: ast.AST, rule: str) -> None:
        self.findings.add(Finding(self.path, node.lineno, node.col_offset + 1, rule))

    def flag(self, node: ast.AST, labels: Labels, model: str | None, user: str | None) -> None:
        if model and MODEL in labels:
            self.report(node, model)
        if user and USER in labels:
            self.report(node, user)

    def system_message(self, node: ast.Dict) -> None:
        fields = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
        role = fields.get("role")
        if isinstance(role, ast.Constant) and role.value in ("system", "developer"):
            self.flag(node, self.value(fields.get("content")), None, "AI001")

    def sinks(self, node: ast.Call, name: str, short: str, arguments: list[Labels], keywords: dict) -> None:
        first = arguments[0] if arguments else NONE
        options = {k.arg: k.value for k in node.keywords}
        if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec"):
            self.flag(node, first, "AI002", "PY001")
        elif name in SHELLS:
            self.flag(node, first, "AI003", "PY002")
        elif name in SUBPROCESS:
            command = first | keywords.get("args", NONE)
            self.flag(node, command, "AI003", "PY002" if is_true(options.get("shell")) else None)
        elif short in QUERY:
            self.flag(node, first | keywords.get("sql", NONE), "AI004", "PY003")
        elif short in HTML:
            self.flag(node, first | keywords.get("content", NONE), "AI005", None)
        elif WEB.search(name):
            self.flag(node, first | keywords.get("url", NONE), "AI006", None)
        elif name in ("pickle.load", "pickle.loads", "dill.load", "dill.loads", "yaml.unsafe_load"):
            self.report(node, "PY004")
        elif name == "yaml.load":
            loader = dotted(options.get("Loader") or (node.args[1] if len(node.args) > 1 else node))
            if "SafeLoader" not in loader:
                self.report(node, "PY004")
        if short == "SystemMessage":
            self.flag(node, first | keywords.get("content", NONE), None, "AI001")
        elif short in ("create", "parse", "generate_content", "GenerativeModel", "Agent"):
            prompts = (keywords.get(k, NONE) for k in ("system", "instructions", "system_instruction"))
            self.flag(node, NONE.union(*prompts), None, "AI001")

    def secrets(self) -> None:
        for node in ast.walk(self.tree):
            pairs: list[tuple[str, ast.AST | None]] = []
            if isinstance(node, ast.Assign):
                pairs = [(dotted(t), node.value) for t in node.targets]
            elif isinstance(node, ast.AnnAssign):
                pairs = [(dotted(node.target), node.value)]
            elif isinstance(node, ast.keyword):
                pairs = [(node.arg or "", node.value)]
            elif isinstance(node, ast.Dict):
                pairs = [(str(k.value), v) for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and is_known_key(node.value):
                self.report(node, "SEC001")
            for name, item in pairs:
                if isinstance(item, ast.Constant) and isinstance(item.value, str) and is_named_secret(name, item.value):
                    self.report(item, "SEC001")

    def ignored(self, finding: Finding) -> bool:
        lines = self.source.splitlines()
        match = IGNORE.search(lines[finding.line - 1]) if finding.line <= len(lines) else None
        return bool(match) and (not match.group(1) or finding.rule_id in re.split(r"[,\s]+", match.group(1)))

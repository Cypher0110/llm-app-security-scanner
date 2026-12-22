# LLM app security scanner

`aiscan` reads Python code and finds places where user input or a language model's output can cause harm, such as a model's reply being run as code. It has no dependencies and never runs the code it scans.

```text
$ aiscan app.py
app.py:12:5  AI003  high
  Model output reaches a system command
  Fix: Map model output to a fixed list of allowed commands and arguments.

1 problem found in 1 file.
```

## Run it

Needs Python 3.11 or later.

```bash
pip install .
aiscan path/to/your/app
```

See it work on code that is unsafe on purpose: `aiscan tests/fixtures/vulnerable.py`

| Option | What it does |
|---|---|
| `--format json` or `sarif` | Machine-readable results. GitHub code scanning reads SARIF. |
| `--output FILE` | Save the results to a file |
| `--fail-on high` | Exit with an error only for high severity. Also `medium`, `low` or `never`. |

To accept a finding, add `# aiscan: ignore[AI002]` to the end of the line.

## What it finds

| Rule | Problem | Severity |
|---|---|---|
| AI001 | User input is placed in the system prompt | High |
| AI002 | Model output is run as code | High |
| AI003 | Model output reaches a system command | High |
| AI004 | Model output is used as a SQL query | High |
| AI005 | Model output is shown as raw HTML | Medium |
| AI006 | Model output chooses the URL to request | Medium |
| PY001 to PY003 | User input reaches code, a shell command or a SQL query | High |
| PY004 | Unsafe loading with pickle or `yaml.load` | Medium |
| SEC001 | Password or API key written in the code | High |

It recognises calls to the OpenAI, Anthropic, Gemini, LiteLLM, Ollama and LangChain libraries, and web input from FastAPI and Flask.

## How it works

Searching for `eval(` alone reports a lot of safe code. This scanner follows the data instead. It labels each value that comes from a user or a model, then tracks the label through variables, string building, lists, branches, function calls and methods in the same file. It reports a problem only when a labelled value reaches a risky call. Converting a value with `int()` clears the label.

## Results

- **Test files:** it finds all 14 problems in `vulnerable.py` and reports nothing in `safe.py`, which has similar code written safely. I wrote these files alongside the scanner, so they show it works as designed, not how it does on unknown code.
- **Real libraries:** across 1,009 files in FastAPI, HTTPX, Uvicorn, pypdf, ReportLab and scikit-learn, it reported 53 lines, all PY004. Every one does load a pickle, but 48 are in scikit-learn's own tests and harmless there.

I haven't yet measured it on a collection of real AI apps with known problems.

## Use it in GitHub Actions

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: Cypher0110/llm-app-security-scanner@main
    with:
      path: src
      fail-on: high
```

## Limits

- It follows data within one file, not between files.
- It can't tell whether your own checking function makes a value safe, so it may report code that is fine.
- It doesn't test the model itself. A clean result doesn't mean an app is safe from prompt injection.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

MIT licence.

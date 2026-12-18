# pe-sentinel

Static Portable Executable (PE) triage helper built around `pe_analysis.py`. Uses `pefile` when available and falls back to a built-in `struct` parser so basic header and section inspection still works in minimal environments.

## Install

```bash
pip install -e .
# Optional full import/resource/signature parsing:
pip install -e ".[pefile]"
```

## Usage

```bash
pe-sentinel sample.exe
pe-sentinel --json sample.exe > report.json
```

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
mypy src
pytest -q
```

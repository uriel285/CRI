"""Portability guard: text file I/O must always declare its encoding.

Without ``encoding=``, Python uses the OS default (cp1252 on Windows, UTF-8 on Linux/macOS), so code that reads UTF-8 files
(emojis in the dashboard, accents in report text) passes on Linux and fails on Windows. This test scans every Python file and
every notebook code cell (AST-based, no regex) for ``Path.read_text/write_text`` and text-mode ``open`` calls lacking it.
"""
import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PY_FILES = [p for d in ("src", "dashboard", "tests") for p in sorted((ROOT / d).rglob("*.py")) if "__pycache__" not in p.parts]


def offending_calls(source: str) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        has_encoding = any(k.arg == "encoding" for k in node.keywords)
        if isinstance(f, ast.Attribute) and f.attr in ("read_text", "write_text") and not has_encoding:
            found.append((node.lineno, f.attr))
        elif isinstance(f, ast.Name) and f.id == "open" and not has_encoding:
            mode = ""
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                mode = str(node.args[1].value)
            mode = next((str(k.value.value) for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)), mode)
            if "b" not in mode:
                found.append((node.lineno, "open"))
    return found


@pytest.mark.parametrize("path", PY_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_python_files_declare_text_encoding(path):
    assert offending_calls(path.read_text(encoding="utf-8")) == [], f"{path.name}: text I/O without encoding='utf-8'"


@pytest.mark.parametrize("nb_path", sorted((ROOT / "notebooks").glob("*.ipynb")), ids=lambda p: p.name)
def test_notebook_code_cells_declare_text_encoding(nb_path):
    nb = json.loads(nb_path.read_text(encoding="utf-8"))
    bad = []
    for i, cell in enumerate(nb["cells"]):
        if cell["cell_type"] == "code":
            bad += [(i, *hit) for hit in offending_calls("".join(cell["source"]))]
    assert bad == [], f"{nb_path.name}: text I/O without encoding in cells {bad}"


def test_the_guard_itself_detects_violations():
    assert offending_calls("p.read_text()") == [(1, "read_text")]
    assert offending_calls("p.write_text(json.dumps(x))") == [(1, "write_text")]
    assert offending_calls("open('f.csv')") == [(1, "open")]
    assert offending_calls("p.read_text(encoding='utf-8'); open('f','rb'); open('f','w',encoding='utf-8')") == []


def test_repository_text_files_are_valid_utf8():
    """Every committed text file must decode as UTF-8 so it reads identically on every platform."""
    skip_dirs = {".venv", "__pycache__", ".git", ".pytest_cache", "claude-samples", "_sample_validation", "screenshots"}
    for path in ROOT.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".md", ".yaml", ".yml", ".toml", ".json", ".ipynb", ".txt", ".ini"} \
                and not (set(path.relative_to(ROOT).parts) & skip_dirs):
            path.read_bytes().decode("utf-8")

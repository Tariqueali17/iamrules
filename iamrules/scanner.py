"""Find, load and parse policy files."""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from .adapters import ADAPTERS, NotAPolicy, detect
from .data import Context
from .engine import Finding, analyze
from .model import Statement

SUFFIXES = {".json", ".yml", ".yaml", ".tf"}
SKIP_DIRS = {".git", ".terraform", "node_modules", "venv", ".venv", "__pycache__", "site-packages"}


def _skipped(path: Path, root: Path) -> bool:
    parts = path.relative_to(root).parts[:-1]
    return any(p in SKIP_DIRS or p.endswith(".dist-info") for p in parts)


def collect_files(path: str | Path) -> list[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted(f for f in p.rglob("*")
                      if f.is_file() and f.suffix.lower() in SUFFIXES and not _skipped(f, p))
    raise FileNotFoundError(f"no such file or directory: {p}")


def load_document(path: Path):
    suffix = path.suffix.lower()
    if suffix == ".tf":
        try:
            import hcl2
        except ImportError:
            raise ValueError("reading .tf files needs python-hcl2 (pip install python-hcl2)")
        with path.open(encoding="utf-8-sig") as fh:
            return {"__terraform__": hcl2.load(fh), "__dir__": str(path.parent)}
    text = path.read_text(encoding="utf-8-sig")
    if suffix == ".json":
        return json.loads(text)
    return yaml.safe_load(text)


def parse_files(path: str | Path, adapter: str = "auto") -> tuple[list[Statement], list[dict]]:
    """Parse every policy file under `path`. Returns (statements, notes).

    Notes are dicts {"file", "error"} and, for non-fatal problems, "level": "warning".
    In auto mode, files that are not policies (package.json, CI config, ...) are skipped silently.
    """
    root = Path(path)
    base = root if root.is_dir() else root.parent
    statements: list[Statement] = []
    notes: list[dict] = []
    for f in collect_files(root):
        rel = f.relative_to(base).as_posix()
        try:
            doc = load_document(f)
            name = detect(doc) if adapter == "auto" else adapter
            result = ADAPTERS[name](doc, rel)
            if isinstance(result, tuple):
                result, file_notes = result
                notes.extend(file_notes)
            statements.extend(result)
        except NotAPolicy:
            if adapter != "auto":
                notes.append({"file": rel, "error": "NotAPolicy: not a policy in this format"})
        except Exception as exc:  # keep scanning other files
            note = {"file": rel, "error": f"{type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}"}
            # YAML in a big repo is often templated config, not a policy: warn instead of failing
            if adapter == "auto" and f.suffix.lower() in (".yml", ".yaml"):
                note["level"] = "warning"
            notes.append(note)
    return statements, notes


def scan(path: str | Path, ctx: Context | None = None, adapter: str = "auto") -> tuple[list[Finding], list[dict], int]:
    """Parse and analyse. Returns (findings, notes, statement_count)."""
    statements, notes = parse_files(path, adapter)
    return analyze(statements, ctx), notes, len(statements)

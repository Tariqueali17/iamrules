"""Loads the community-maintained data files (lists used by rules R05, R07-R12)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DATA_DIR = Path(__file__).parent / "lists"


def _load(path: Path, key: str) -> list[str]:
    with path.open(encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    return [str(x).lower() for x in doc.get(key, [])]


@dataclass
class Data:
    escalation: list[str]
    sensitive: list[str]
    dataread: list[str]
    privileged_roles: set[str]
    broad_scopes: list[str]
    public_principals: set[str]
    restricting_tokens: list[str]


def load_data(data_dir: Path | str | None = None) -> Data:
    d = Path(data_dir) if data_dir else DATA_DIR
    return Data(
        escalation=_load(d / "escalation.yml", "actions"),
        sensitive=_load(d / "sensitive.yml", "actions"),
        dataread=_load(d / "dataread.yml", "actions"),
        privileged_roles=set(_load(d / "roles.yml", "privileged_roles")),
        broad_scopes=_load(d / "roles.yml", "broad_scope_patterns"),
        public_principals=set(_load(d / "principals.yml", "public_principals")),
        restricting_tokens=_load(d / "conditions.yml", "restricting_tokens"),
    )


@dataclass
class Context:
    """Run-time options shared by rules and scoring."""

    data: Data
    trusted_accounts: set[str] = field(default_factory=set)
    disabled: set[str] = field(default_factory=set)

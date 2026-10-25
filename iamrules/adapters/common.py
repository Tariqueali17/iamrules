"""Small helpers shared by the Azure and GCP adapters."""
from __future__ import annotations

import re
from functools import lru_cache

from ..data import load_data

GUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s*$", re.I)


def ci(d, *names, default=None):
    """Case-insensitive dict lookup (Azure CLI uses camelCase, PowerShell uses PascalCase)."""
    if not isinstance(d, dict):
        return default
    low = {str(k).lower(): v for k, v in d.items()}
    for n in names:
        if n.lower() in low and low[n.lower()] is not None:
            return low[n.lower()]
    return default


@lru_cache(maxsize=1)
def _broad_patterns() -> tuple:
    return tuple(re.compile(p) for p in load_data().broad_scopes)


def is_broad_scope(scope) -> bool:
    """True for scopes that cover many resources: root, organisation, folder, management group, subscription."""
    s = str(scope or "").strip().lower()
    return bool(s) and any(p.search(s) for p in _broad_patterns())


def definition_resources(scopes: list[str]) -> list[str]:
    """Resource scope of a role definition (Azure assignable scopes; GCP roles pass []).

    A role definition does not name resources; it applies to everything where it is granted. We treat a role
    that can be assigned at subscription level or above (or has no scope) as covering all resources ('*'),
    and keep narrower scopes (resource group, resource) as they are.
    """
    if not scopes or any(is_broad_scope(s) for s in scopes):
        return ["*"]
    return [str(s) for s in scopes]

"""Vendor-neutral statement model (paper Section 4.1)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def as_list(value: Any) -> list:
    """Return value as a list (None -> [], scalar -> [scalar])."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


@dataclass
class Statement:
    """One normalised grant: (effect, principals, actions, resources, conditions, scope).

    kind is one of:
      policy  - an ordinary permission statement
      trust   - a statement that lets a principal assume an identity
      binding - a role/scope assignment (role + scope instead of actions + resources)
      role_definition - an Azure role definition or GCP custom role; it has no resource of its own
                        (resources is a placeholder), so R03 does not apply to it
    """

    id: str
    source: str
    effect: str = "Allow"
    principals: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    conditions: dict = field(default_factory=dict)
    not_actions: bool = False
    not_resources: bool = False
    scope: str | None = None
    role: str | None = None
    kind: str = "policy"
    raw: dict = field(default_factory=dict)

    @property
    def is_allow(self) -> bool:
        return str(self.effect).lower() == "allow"

"""Input adapters: map a source format onto the neutral Statement model.

An adapter is a function (doc, source_name) -> list[Statement], or -> (list[Statement], list[note])
when it also wants to report warnings (see terraform.py).
"""
from __future__ import annotations

from . import aws, azure, gcp, native, terraform


class NotAPolicy(ValueError):
    """The file is valid JSON/YAML/HCL but not a policy we recognise (e.g. package.json)."""


ADAPTERS = {"native": native.parse, "aws": aws.parse, "azure": azure.parse, "gcp": gcp.parse, "terraform": terraform.parse}

NATIVE_KEYS = {"effect", "principals", "actions", "resources", "role", "scope", "kind",
               "conditions", "not_actions", "not_resources"}


def _looks_native(items) -> bool:
    """A native statement list: every item is an object using at least one native key."""
    return isinstance(items, list) and all(isinstance(i, dict) and NATIVE_KEYS & set(i) for i in items)


def detect(doc) -> str:
    """Pick an adapter name from the document's shape."""
    if isinstance(doc, list):
        # Azure/GCP are tested first: an Azure assignment also uses the key "scope", which the native format uses too.
        if doc and azure.matches(doc):
            return "azure"
        if doc and gcp.matches(doc):
            return "gcp"
        if doc and _looks_native(doc):
            return "native"
    elif isinstance(doc, dict):
        if "__terraform__" in doc:
            return "terraform"
        if "Statement" in doc or "PolicyDocument" in doc or any(k in doc for k in ("UserDetailList", "GroupDetailList", "RoleDetailList")):
            return "aws"
        if "statements" in doc and _looks_native(doc["statements"]):
            return "native"
        if gcp.matches(doc):
            return "gcp"
        if azure.matches(doc):
            return "azure"
    raise NotAPolicy("unrecognised policy format (AWS 'Statement', Azure role definition/assignment, GCP 'bindings', or native 'statements')")

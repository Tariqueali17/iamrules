"""Adapter for Terraform (.tf) files.

Finds IAM policies written as
  * jsonencode({...})                               (HCL object syntax)
  * heredoc JSON (<<EOF ... EOF) or a plain JSON string
  * file("policies/x.json")                          (read relative to the .tf file)
  * data "aws_iam_policy_document" blocks, and references to them (data.aws_iam_policy_document.NAME.json)
and hands each policy document to the AWS-style adapter, so the rules see the same Statement model.

Things Terraform only knows at deploy time (variables, other resources' attributes, functions) cannot be
resolved statically. They are kept as opaque text such as "${var.bucket_arn}". A policy that cannot be
read at all is reported as a warning and skipped; it never stops the rest of the scan.

Needs the python-hcl2 package.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import aws
from ..model import Statement, as_list

POLICY_ATTRS = ("policy", "assume_role_policy")
# resource types whose attribute `policy` is NOT an access-policy document
NOT_ACCESS_POLICY = {"aws_iam_account_password_policy"}


class Unresolvable(Exception):
    pass


def unq(s):
    if isinstance(s, str) and len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


# --------------------------------------------------------------------------- HCL expression -> Python
class _Expr:
    """Tolerant reader for HCL object/list/string literals (what jsonencode(...) contains)."""

    def __init__(self, text: str):
        self.s = text
        self.i = 0

    def ws(self):
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c.isspace():
                self.i += 1
            elif c == "#" or s.startswith("//", self.i):
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def peek(self):
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def string(self) -> str:
        """Read a quoted string starting at the opening quote; returns the raw inner text."""
        s, i = self.s, self.i + 1
        out, depth = [], 0
        while i < len(s):
            c = s[i]
            if c == "\\" and i + 1 < len(s):
                out.append(s[i:i + 2])
                i += 2
                continue
            if s.startswith("${", i):
                depth += 1
                out.append("${")
                i += 2
                continue
            if c == "}" and depth:
                depth -= 1
            elif c == '"' and depth == 0:
                self.i = i + 1
                raw = "".join(out)
                try:
                    return json.loads('"' + raw + '"')
                except ValueError:
                    return raw
            out.append(c)
            i += 1
        raise Unresolvable("unterminated string")

    def opaque(self) -> str:
        """Read an expression we cannot evaluate, up to the next top-level , } ]."""
        s, i, depth = self.s, self.i, 0
        start = i
        while i < len(s):
            c = s[i]
            if c == '"':
                self.i = i
                self.string()
                i = self.i
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "," and depth == 0:
                break
            i += 1
        self.i = i
        text = s[start:i].strip()
        if not text:
            raise Unresolvable("empty expression")
        return "${" + text + "}"

    def value(self):
        c = self.peek()
        start = self.i
        if c == "{":
            v = self.obj()
        elif c == "[":
            v = self.lst()
        elif c == '"':
            v = self.string()
        else:
            m = re.compile(r"-?\d+(\.\d+)?|true|false|null").match(self.s, self.i)
            if m and (m.end() >= len(self.s) or self.s[m.end()] in " \t\r\n,}])"):
                self.i = m.end()
                v = {"true": True, "false": False, "null": None}.get(m.group(), None) if m.group() in (
                    "true", "false", "null") else (float(m.group()) if "." in m.group() else int(m.group()))
            else:
                return self.opaque()
        # anything that continues the expression (operators, ? :, function chaining) makes it opaque
        n = self.peek()
        if n not in ("", ",", "}", "]", ")"):
            self.i = start
            return self.opaque()
        return v

    def key(self) -> str:
        c = self.peek()
        if c == '"':
            return self.string()
        if c == "(":
            return self.opaque()
        m = re.compile(r"[A-Za-z0-9_\-.:*/]+").match(self.s, self.i)
        if not m:
            raise Unresolvable(f"bad object key near {self.s[self.i:self.i + 20]!r}")
        self.i = m.end()
        return m.group()

    def obj(self) -> dict:
        self.i += 1
        out = {}
        while True:
            c = self.peek()
            if c == "}":
                self.i += 1
                return out
            if c == "":
                raise Unresolvable("unterminated object")
            k = self.key()
            if self.peek() not in ("=", ":"):
                raise Unresolvable(f"expected '=' after key {k!r}")
            self.i += 1
            out[k] = self.value()
            if self.peek() == ",":
                self.i += 1

    def lst(self) -> list:
        self.i += 1
        out = []
        while True:
            c = self.peek()
            if c == "]":
                self.i += 1
                return out
            if c == "":
                raise Unresolvable("unterminated list")
            out.append(self.value())
            if self.peek() == ",":
                self.i += 1


def hcl_literal(text: str):
    e = _Expr(text)
    v = e.value()
    if e.peek() != "":
        raise Unresolvable("trailing text after expression")
    return v


# --------------------------------------------------------------------------- policy documents
HEREDOC = re.compile(r'^"?<<-?\s*(\w+)\s*\n(.*?)\n\s*\1\s*"?$', re.S)


def _wrapped(s: str, name: str):
    """If s is '${name(...)}' return the inside of the call, else None."""
    pre = "${" + name + "("
    if s.startswith(pre) and s.endswith(")}"):
        return s[len(pre):-2]
    return None


def _to_document(value, tf_dir: Path, docs: dict):
    """Turn the value of a `policy` attribute into an AWS-style policy dict."""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        raise Unresolvable(f"unsupported value type {type(value).__name__}")
    s = value.strip()

    inner = _wrapped(s, "jsonencode")
    if inner is not None:
        return hcl_literal(inner)

    m = HEREDOC.match(s)
    if m:
        try:
            return json.loads(m.group(2))
        except ValueError as exc:
            raise Unresolvable(f"heredoc is not plain JSON ({exc.msg})")

    inner = _wrapped(s, "file")
    if inner is not None:
        arg = unq(inner.strip()).replace("${path.module}", ".").replace("${path.root}", ".")
        path = (tf_dir / arg).resolve()
        if not path.is_file():
            raise Unresolvable(f"file() target not found: {arg}")
        try:
            return json.loads(path.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            raise Unresolvable(f"{arg} is not valid JSON ({exc.msg})")

    m = re.match(r"^\$\{data\.aws_iam_policy_document\.([\w\-]+)\.json\}$", s)
    if m:
        if m.group(1) in docs:
            return docs[m.group(1)]
        raise Unresolvable(f"policy document '{m.group(1)}' not found in this folder")

    try:
        doc = json.loads(unq(s) if s.startswith('"') else s)
        if isinstance(doc, dict):
            return doc
    except ValueError:
        pass
    raise Unresolvable("policy is built from an expression that cannot be read statically")


def _vals(v) -> list:
    return [unq(x) if isinstance(x, str) else x for x in as_list(v)]


def _first(v):
    return unq(v) if isinstance(v, str) else v


def _document_from_data_block(body: dict) -> dict:
    """Convert a data "aws_iam_policy_document" body into an AWS-style policy dict."""
    out = []
    for st in as_list(body.get("statement")):
        if not isinstance(st, dict):
            continue
        s: dict = {"Effect": _first(st.get("effect", "Allow"))}
        if st.get("sid") is not None:
            s["Sid"] = _first(st["sid"])
        for src, dst in (("actions", "Action"), ("not_actions", "NotAction"),
                         ("resources", "Resource"), ("not_resources", "NotResource")):
            if src in st:
                s[dst] = _vals(st[src])
        for src, dst in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            if src in st:
                pr: dict = {}
                for p in as_list(st[src]):
                    if isinstance(p, dict):
                        pr.setdefault(_first(p.get("type", "AWS")), []).extend(_vals(p.get("identifiers")))
                s[dst] = pr
        conds: dict = {}
        for c in as_list(st.get("condition")):
            if isinstance(c, dict):
                conds.setdefault(_first(c.get("test", "")), {})[_first(c.get("variable", ""))] = _vals(c.get("values"))
        if conds:
            s["Condition"] = conds
        out.append(s)
    return {"Version": "2012-10-17", "Statement": out}


_DIR_DOCS: dict = {}


_PARSED: dict = {}


def _parsed_tf(f: Path, hcl2) -> dict:
    """Parse a .tf file once per run (siblings are needed by every file in the folder). Keyed by path, mtime and size."""
    st = f.stat()
    key = (str(f), st.st_mtime_ns, st.st_size)
    if key not in _PARSED:
        with f.open(encoding="utf-8") as fh:
            _PARSED[key] = hcl2.load(fh)
    return _PARSED[key]


def _docs_in_dir(tf_dir: Path, hcl2, own: dict) -> dict:
    """Policy documents defined anywhere in the same folder (modules split them over several files)."""
    key = str(tf_dir)
    if key not in _DIR_DOCS:
        found = {}
        for f in sorted(tf_dir.glob("*.tf")):
            try:
                found.update(_docs_in_body(_parsed_tf(f, hcl2)))
            except Exception:
                continue
        _DIR_DOCS[key] = found
    return {**_DIR_DOCS[key], **own}


def _docs_in_body(tf: dict) -> dict:
    docs = {}
    for blk in tf.get("data", []):
        for dtype, named in blk.items():
            if "aws_iam_policy_document" in unq(dtype):
                for name, body in named.items():
                    if isinstance(body, dict):
                        docs[unq(name)] = _document_from_data_block(body)
    return docs


# --------------------------------------------------------------------------- Azure and GCP resources
AZ_SCOPE_HINTS = (("azurerm_management_group", "/providers/microsoft.management/managementgroups/{}"),
                  ("azurerm_subscription", "/subscriptions/{}"))


def _az_scope(v):
    """Terraform scopes are usually references. data.azurerm_subscription.x.id is a whole subscription and
    azurerm_management_group.x.id a management group, so they map onto the matching path; anything else stays as it is."""
    v = _first(v)
    if isinstance(v, str):
        for hint, tmpl in AZ_SCOPE_HINTS:
            if hint in v:
                return tmpl.format(v.strip("${}"))
    return v


def _azure_resource(rtype: str, name: str, body: dict, source: str) -> list[Statement]:
    from . import azure
    if rtype == "azurerm_role_definition":
        perms = []
        for p in as_list(body.get("permissions")):
            if isinstance(p, dict):
                perms.append({"actions": _vals(p.get("actions")), "notActions": _vals(p.get("not_actions")),
                              "dataActions": _vals(p.get("data_actions")), "notDataActions": _vals(p.get("not_data_actions"))})
        scopes = [_az_scope(s) for s in as_list(body.get("assignable_scopes"))] or [_az_scope(body.get("scope"))]
        d = {"roleName": _first(body.get("name")) or name, "permissions": perms,
             "assignableScopes": [s for s in scopes if s]}
        return azure.parse(d, source)
    if rtype == "azurerm_role_assignment":
        d = {"name": name, "principalId": _first(body.get("principal_id")), "scope": _az_scope(body.get("scope")),
             "roleDefinitionName": _first(body.get("role_definition_name")),
             "roleDefinitionId": _first(body.get("role_definition_id")), "condition": _first(body.get("condition"))}
        return azure.parse(d, source)
    return []


GCP_IAM = re.compile(r"^google_(\w+?)_iam_(binding|member|policy)$")
GCP_SCOPE_ATTR = {"project": ("project", "projects/{}"), "folder": ("folder", "folders/{}"),
                  "organization": ("org_id", "organizations/{}")}


def _gcp_condition(c):
    c = as_list(c)
    return {k: _first(v) for k, v in c[0].items()} if c and isinstance(c[0], dict) else {}


def _gcp_scope(kind: str, body: dict, rtype: str, name: str):
    if kind in GCP_SCOPE_ATTR:
        attr, tmpl = GCP_SCOPE_ATTR[kind]
        v = _first(body.get(attr)) or _first(body.get("project" if kind == "project" else attr))
        return tmpl.format(re.sub(r"^(folders|organizations)/", "", str(v))) if v else None
    return f"{kind}/{name}"                                  # a single resource: narrow


def _gcp_resource(rtype: str, name: str, body: dict, source: str, gdocs: dict, notes: list) -> list[Statement]:
    from . import gcp
    m = GCP_IAM.match(rtype)
    if not m:
        return []
    kind, mode = m.groups()
    scope = _gcp_scope(kind, body, rtype, name)
    if mode == "binding":
        d = {"scope": scope, "bindings": [{"role": _first(body.get("role")), "members": _vals(body.get("members")),
                                           "condition": _gcp_condition(body.get("condition"))}]}
    elif mode == "member":
        d = {"scope": scope, "bindings": [{"role": _first(body.get("role")), "members": _vals(body.get("member")),
                                           "condition": _gcp_condition(body.get("condition"))}]}
    else:                                                     # *_iam_policy: policy_data = data.google_iam_policy.NAME.policy_data
        ref = re.match(r"^\$\{data\.google_iam_policy\.([\w\-]+)\.policy_data\}$", str(_first(body.get("policy_data")) or ""))
        if not ref or ref.group(1) not in gdocs:
            notes.append({"file": source, "level": "warning", "error": f"skipped {rtype}.{name}: policy_data cannot be read statically"})
            return []
        d = {"scope": scope, "bindings": gdocs[ref.group(1)]}
    return gcp.parse(d, source)


def _gcp_docs_in_body(tf: dict) -> dict:
    docs = {}
    for blk in tf.get("data", []):
        for dtype, named in blk.items():
            if unq(dtype) == "google_iam_policy":
                for name, body in named.items():
                    if isinstance(body, dict):
                        docs[unq(name)] = [{"role": _first(b.get("role")), "members": _vals(b.get("members")),
                                            "condition": _gcp_condition(b.get("condition"))}
                                           for b in as_list(body.get("binding")) if isinstance(b, dict)]
    return docs


# --------------------------------------------------------------------------- entry point
def parse(doc, source: str):
    """doc = {"__terraform__": <hcl2 dict>, "__dir__": <folder of the .tf file>}. Returns (statements, notes)."""
    import hcl2  # imported late so the other adapters work without python-hcl2

    tf = doc["__terraform__"]
    tf_dir = Path(doc["__dir__"])
    own_docs = _docs_in_body(tf)
    docs = _docs_in_dir(tf_dir, hcl2, own_docs)
    statements: list[Statement] = []
    notes: list[dict] = []

    def add(address: str, value):
        try:
            policy = _to_document(value, tf_dir, docs)
            if not isinstance(policy, dict) or not ("Statement" in policy or "PolicyDocument" in policy):
                return  # a `policy` attribute that is not an IAM-style document (e.g. OpenSearch policies)
            sts = aws.parse(policy, source)
        except (Unresolvable, ValueError, KeyError, TypeError, AttributeError) as exc:
            notes.append({"file": source, "level": "warning", "error": f"skipped {address}: {exc}"})
            return
        for i, st in enumerate(sts):
            st.id = f"{address}#{st.raw.get('Sid') or i}"
            statements.append(st)

    gdocs = _gcp_docs_in_body(tf)
    for f in sorted(tf_dir.glob("*.tf")):                    # google_iam_policy data blocks may live in a sibling file
        if str(f) != str(doc.get("__file__", "")):
            try:
                gdocs = {**_gcp_docs_in_body(_parsed_tf(f, hcl2)), **gdocs}
            except Exception:
                continue

    for blk in tf.get("resource", []):
        for rtype, named in blk.items():
            rtype = unq(rtype)
            if rtype.startswith(("azurerm_", "google_")):
                for name, body in named.items():
                    if not isinstance(body, dict):
                        continue
                    try:
                        if rtype.startswith("azurerm_"):
                            sts = _azure_resource(rtype, unq(name), body, source)
                        else:
                            sts = _gcp_resource(rtype, unq(name), body, source, gdocs, notes)
                    except (ValueError, KeyError, TypeError, AttributeError) as exc:
                        notes.append({"file": source, "level": "warning", "error": f"skipped {rtype}.{unq(name)}: {exc}"})
                        continue
                    for i, st in enumerate(sts):
                        st.id = f"{rtype}.{unq(name)}" + (f"#{i}" if len(sts) > 1 else "")
                        statements.append(st)
                continue
            if not rtype.startswith("aws_") or rtype in NOT_ACCESS_POLICY:
                continue
            for name, body in named.items():
                if not isinstance(body, dict):
                    continue
                for attr in POLICY_ATTRS:
                    if attr in body:
                        add(f"{rtype}.{unq(name)}" + ("" if attr == "policy" else f".{attr}"), body[attr])
    # data "aws_iam_policy_document" blocks are not reported on their own: they count when a resource
    # uses them (above), so the same policy is never counted twice.
    return statements, notes

#!/usr/bin/env python3
"""Passive, deterministic BloodHound graph normalization and shortest-path analysis."""
from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, List, Optional

try:
    from .finding_common import make_finding, sort_findings, vector
except ImportError:  # imported as a top-level module
    from finding_common import make_finding, sort_findings, vector


# Only rights that represent a usable directed graph step. Replication is a
# composite prerequisite, not a traversable single GetChanges* edge.
ATTACK_RIGHTS = {
    "GenericAll", "WriteDacl", "WriteOwner", "ForceChangePassword",
    "MemberOf", "AddMember", "GenericWrite", "WriteAccountRestrictions",
    "AdminTo", "HasSession", "AddSelf", "Owns", "AllExtendedRights",
    "ReadLAPSPassword", "ReadGMSAPassword", "AllowedToAct",
}
ACL_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns",
    "ForceChangePassword", "AddMember", "AddSelf", "AllExtendedRights",
    "WriteAccountRestrictions", "ReadLAPSPassword", "ReadGMSAPassword",
    "AllowedToAct", "GetChanges", "GetChangesAll", "GetChangesInFilteredSet",
}
REPLICATION_RIGHTS = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}
RIGHT_NAMES = {name.lower(): name for name in ATTACK_RIGHTS | ACL_RIGHTS}
SECRET_KEY = re.compile(r"password|passwd|secret|token|credential|api.?key|private.?key|hash", re.I)
SECRET_TEXT = re.compile(r"password|passwd|secret|token|credential|api.?key|private.?key|\b\w*pass\w*\d", re.I)
SENSITIVE_FIELD = re.compile(r'"(?:description|[^"\\]*(?:password|passwd|secret|token|credential|api.?key|private.?key|hash)[^"\\]*)"\s*:', re.I)


def _get(obj, *keys, default=None):
    if not isinstance(obj, dict):
        return default
    lowered = {str(k).lower(): v for k, v in obj.items()}
    for key in keys:
        if key.lower() in lowered:
            return lowered[key.lower()]
    return default


def _bool(value):
    return value is True or (isinstance(value, str) and value.lower() == "true")


def _safe(value, key=""):
    """Retain fixture metadata, but never expose credential fields/descriptions."""
    if SECRET_KEY.search(str(key)):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _safe(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_safe(v, key) for v in value]
    if isinstance(value, str) and key.lower() == "description" and (SECRET_TEXT.search(value) or SECRET_VALUE.search(value)):
        return "[REDACTED]"
    return value


_JSON_PAIR = re.compile(r'"([^"\\]+)"\s*:\s*("(?:[^"\\]|\\.)*"|[^,}\]\s]+)')


def _safe_snippet(line):
    """Redact credential *values* field by field, keeping the rest of the line.

    Secret-named keys and descriptions holding credential-like text are masked;
    if anything credential-like survives outside a parsed pair, the whole line
    is suppressed (fail closed).
    """
    def mask(m):
        key, value = m.group(1), m.group(2)
        if SECRET_KEY.search(key) or (key.lower() == "description" and (SECRET_TEXT.search(value) or SECRET_VALUE.search(value))):
            return f'"{key}": "[REDACTED]"'
        return m.group(0)

    out = _JSON_PAIR.sub(mask, line.strip())
    residue = _JSON_PAIR.sub("", out)
    if SECRET_VALUE.search(residue) or (SECRET_TEXT.search(residue) and not _JSON_PAIR.search(line)):
        return "[REDACTED: sensitive source line]"
    return out[:500]


class _SourceJSON:
    """Parse JSON while retaining actual object start lines (not guessed IDs)."""

    def __init__(self, text):
        self.text = text
        self.i = 0
        self.decoder = json.JSONDecoder()
        self.newlines = [-1] + [m.start() for m in re.finditer("\n", text)]
        self.objects = {}
        self.spans = {}

    def _space(self):
        while self.i < len(self.text) and self.text[self.i] in " \t\r\n":
            self.i += 1

    def _primitive(self):
        value, end = self.decoder.raw_decode(self.text, self.i)
        self.i = end
        return value

    def _value(self):
        self._space()
        start = self.i
        if self.i >= len(self.text):
            raise ValueError("Unexpected end of JSON")
        char = self.text[self.i]
        if char == "{":
            result = {}
            self.objects[id(result)] = self.line(start)
            self.i += 1
            self._space()
            if self.text[self.i:self.i + 1] == "}":
                self.i += 1
                self.spans[id(result)] = (start, self.i)
                return result
            while True:
                self._space()
                key = self._primitive()
                if not isinstance(key, str):
                    raise ValueError("JSON object key is not a string")
                self._space()
                if self.text[self.i:self.i + 1] != ":":
                    raise ValueError("Missing JSON object colon")
                self.i += 1
                result[key] = self._value()
                self._space()
                sep = self.text[self.i:self.i + 1]
                self.i += 1
                if sep == "}":
                    self.spans[id(result)] = (start, self.i)
                    return result
                if sep != ",":
                    raise ValueError("Missing JSON object separator")
        if char == "[":
            result = []
            self.i += 1
            self._space()
            if self.text[self.i:self.i + 1] == "]":
                self.i += 1
                return result
            while True:
                result.append(self._value())
                self._space()
                sep = self.text[self.i:self.i + 1]
                self.i += 1
                if sep == "]":
                    return result
                if sep != ",":
                    raise ValueError("Missing JSON array separator")
        return self._primitive()

    def line(self, offset):
        return bisect.bisect_left(self.newlines, offset)

    def parse(self):
        result = self._value()
        self._space()
        if self.i != len(self.text):
            raise ValueError("Trailing JSON data")
        return result


def _identifier(item):
    value = _get(item, "id", "ObjectIdentifier", "ObjectId", "name", "Name")
    return str(value) if value is not None and value != "" else None


def _kind(name):
    name = str(name or "").lower().rstrip("s")
    return {"user": "User", "computer": "Computer", "group": "Group", "domain": "Domain"}.get(name)


def _right(value):
    return RIGHT_NAMES.get(str(value or "").lower(), str(value or ""))


def _is_highvalue(node):
    ident = str(node.get("name") or _get(node.get("Properties"), "name") or node["id"]).upper()
    if _bool(node.get("highvalue")):
        return True
    if node.get("type") == "Domain":
        return True
    if node.get("type") == "Group" and ("DOMAIN ADMINS" in ident or "ENTERPRISE ADMINS" in ident):
        return True
    return node.get("type") == "Computer" and (
        _bool(node.get("domain_controller")) or _bool(node.get("is_dc")) or
        _bool(node.get("properties", {}).get("isdomaincontroller")) or
        re.match(r"^DC\d+[.\-]", ident) is not None
    )


def _normalize(raw, filename, source, source_map=None):
    warnings = []
    nodes = []
    edges = []
    node_ids = set()
    edge_keys = set()
    citations = {}
    lines = source.text.splitlines()
    sid_names = {}
    if isinstance(raw, dict):
        containers = [raw]
        meta = _get(raw, "meta", default={})
        if _kind(_get(meta, "type")) and isinstance(_get(raw, "data"), list):
            containers.append(raw["data"])
    elif isinstance(raw, list):
        containers = [raw]
    else:
        containers = []
    for container in containers:
        if isinstance(container, dict):
            candidates = [n for kind in ("users", "computers", "groups", "domains", "nodes")
                          for n in (_get(container, kind, default=[]) or [])]
        else:
            candidates = container
        for n in candidates:
            if isinstance(n, dict):
                sid = _get(n, "ObjectIdentifier")
                name = _get(_get(n, "Properties", "properties", default={}), "name")
                if sid and name:
                    sid_names[str(sid)] = str(name)

    def cite(item, output, fields=()):
        item_source, item_filename = (source_map or {}).get(id(item), (source, filename))
        item_lines = item_source.text.splitlines()
        line = item_source.objects.get(id(item))
        span = item_source.spans.get(id(item))
        if span:
            # On pretty-printed exports, use a real field line instead of a
            # bare opening brace; retain the original line number and text.
            fragment = item_source.text[span[0]:span[1]]
            for field in fields:
                match = re.search(re.escape(json.dumps(field)) + r"\s*:", fragment, re.I)
                if match:
                    line = item_source.line(span[0] + match.start())
                    break
        if line and line <= len(item_lines):
            citations[id(output)] = {"file": item_filename, "line": line, "snippet": _safe_snippet(item_lines[line - 1])}
        else:
            warnings.append("Original source line unavailable for a graph item; no citation emitted")

    def add_node(item, kind=None):
        if not isinstance(item, dict):
            return None
        ident = _identifier(item)
        if ident in sid_names:
            ident = sid_names[ident]
        if not ident:
            warnings.append("Skipped node without an identifier")
            return None
        if ident in node_ids:
            return ident
        props = _get(item, "Properties", "properties", default={}) or {}
        node = _safe(item)
        node.update({"id": ident, "type": _kind(_get(item, "type", "NodeType")) or kind or "Unknown"})
        node["highvalue"] = _bool(_get(item, "highvalue", default=_get(props, "highvalue", default=False)))
        node["kerberoastable"] = _bool(_get(item, "kerberoastable", default=_get(props, "hasspn", "kerberoastable", default=False)))
        node["asrep_roastable"] = _bool(_get(item, "asrep_roastable", default=_get(props, "dontreqpreauth", default=False)))
        node["unconstrained_delegation"] = _bool(_get(item, "unconstrained_delegation", default=_get(props, "unconstraineddelegation", default=False)))
        node["constrained_delegation"] = _bool(_get(item, "constrained_delegation", default=_get(props, "trustedtoauth", default=False)))
        node["domain_controller"] = _bool(_get(item, "domain_controller", default=_get(props, "isdomaincontroller", default=False)))
        node["enabled"] = _bool(_get(item, "enabled", default=_get(props, "enabled", default=True)))
        raw_desc = str(_get(item, "description", default=_get(props, "description", default="")) or "")
        node["description_secret"] = ("value" if SECRET_VALUE.search(raw_desc) else
                                      "keyword" if SECRET_TEXT.search(raw_desc) else None)
        node["description"] = _safe(_get(item, "description", default=_get(props, "description", default="")), "description")
        spns = _get(props, "serviceprincipalnames", "spns", default=[])
        if isinstance(spns, list) and spns and "spn" not in node:
            node["spn"] = str(spns[0])
        if isinstance(_get(item, "Properties", "properties"), dict):
            for field in ("Aces", "aces", "Members", "members", "Sessions", "sessions"):
                node.pop(field, None)  # relationships are separately normalized, not duplicated on node
        nodes.append(node)
        node_ids.add(ident)
        cite(item, node, ("ObjectIdentifier", "id", "name", "Name"))
        return ident

    def add_edge(src, right, dst, item, is_acl=False, identifier=None, inherited=False):
        src = sid_names.get(str(src), src)
        dst = sid_names.get(str(dst), dst)
        if not src or not dst or not right:
            warnings.append("Skipped relationship with missing endpoint or right")
            return
        right = _right(right)
        key = (str(src), right, str(dst), bool(is_acl), bool(inherited))
        if key in edge_keys:
            return
        edge_keys.add(key)
        edge = {"id": str(identifier or f"BH{len(edges) + 1:05d}"), "source": str(src),
                "right": right, "target": str(dst), "is_acl": bool(is_acl)}
        if inherited:
            edge["inherited"] = True
        if isinstance(item, dict) and identifier is not None:
            edge.update(_safe(item))
            edge.update({"id": str(identifier), "source": str(src), "right": right,
                         "target": str(dst), "is_acl": bool(is_acl)})
        edges.append(edge)
        cite(item, edge, ("RightName", "right", "ObjectIdentifier", "UserId", "PrincipalSID", "id"))

    def objects_for(kind):
        if isinstance(raw, dict):
            direct = _get(raw, kind + "s")
            if isinstance(direct, list):
                return direct
            meta = _get(raw, "meta", default={})
            collection = _get(raw, "data")
            detected = _kind(_get(meta, "type")) or _kind(Path(filename).stem.split("_")[0])
            if isinstance(collection, list) and detected == _kind(kind):
                return collection
        if isinstance(raw, list) and _kind(Path(filename).stem.split("_")[0]) == _kind(kind):
            return raw
        return []

    for kind in ("user", "computer", "group", "domain"):
        for item in objects_for(kind):
            add_node(item, _kind(kind))
    if isinstance(raw, dict):
        for item in _get(raw, "nodes", default=[]) or []:
            add_node(item)
        for item in _get(raw, "edges", default=[]) or []:
            if not isinstance(item, dict):
                continue
            add_edge(_get(item, "source", "start", "startNode"),
                     _get(item, "right", "type", "label"), _get(item, "target", "end", "endNode"),
                     item, _bool(_get(item, "is_acl", default=False)), _get(item, "id"),
                     _bool(_get(item, "inherited", default=False)))

    # Common BloodHound JSON exports store relationships on each target object.
    for kind in ("user", "computer", "group", "domain"):
        for item in objects_for(kind):
            target = _identifier(item)
            if not isinstance(item, dict) or not target:
                continue
            for ace in _get(item, "Aces", "aces", default=[]) or []:
                if isinstance(ace, dict):
                    src = _get(ace, "PrincipalSID", "PrincipalId", "PrincipalID", "PrincipalName")
                    right = _get(ace, "RightName", "Right", "AceType")
                    add_edge(src, right, target, ace, True, inherited=_bool(_get(ace, "IsInherited")))
            if kind == "group":
                for member in _get(item, "Members", "members", default=[]) or []:
                    if isinstance(member, dict):
                        add_edge(_get(member, "ObjectIdentifier", "MemberId", "MemberID", "id"),
                                 "MemberOf", target, member)
            if kind == "computer":
                sessions = _get(item, "Sessions", "sessions", default=[]) or []
                if isinstance(sessions, dict):
                    sessions = _get(sessions, "Results", "results", default=[]) or []
                for session in sessions:
                    if isinstance(session, dict):
                        # A session on a computer is not a User -> Computer takeover.
                        add_edge(target, "HasSession", _get(session, "UserId", "UserSID", "ObjectIdentifier"), session)
                admins = _get(item, "LocalAdmins", "Administrators", default=[]) or []
                if isinstance(admins, dict):
                    admins = _get(admins, "Results", default=[]) or []
                for admin in admins:
                    if isinstance(admin, dict):
                        add_edge(_get(admin, "ObjectIdentifier", "MemberId", "id"), "AdminTo", target, admin)
    if not nodes and not edges:
        warnings.append("No supported BloodHound nodes or relationships found")
    domain = _get(raw, "domain")
    if not domain:
        domain = next((n["id"] for n in nodes if n["type"] == "Domain"), None)
    if not domain:
        domain = "LAB.LOCAL"  # legacy fixture/CLI default, not an inferred source fact
        warnings.append("Domain not present in source; using legacy LAB.LOCAL default")
    return {"domain": str(domain), "nodes": nodes, "edges": edges}, citations, warnings


def _replication_edges(edges):
    """Join both replication rights for a principal and its transitive groups."""
    memberships = defaultdict(list)
    grants = defaultdict(dict)
    for edge in edges:
        if edge.get("right") == "MemberOf":
            memberships[edge["source"]].append(edge)
        elif edge.get("right") in REPLICATION_RIGHTS and not edge.get("inherited"):
            grants[edge["source"]].setdefault(edge["target"], {}).setdefault(edge["right"], edge)
    result = []
    principals = sorted(set(grants) | set(memberships))
    for principal in principals:
        # One canonical shortest membership chain to each granting group.
        queue = deque([(principal, [])])
        chains = {principal: []}
        while queue:
            current, chain = queue.popleft()
            for membership in sorted(memberships.get(current, []), key=lambda e: (e["target"], e["id"])):
                group = membership["target"]
                if group not in chains:
                    chains[group] = chain + [membership]
                    queue.append((group, chains[group]))
        domains = sorted({domain for holder in chains for domain in grants.get(holder, {})})
        for domain in domains:
            candidates = {}
            for right in ("GetChanges", "GetChangesAll"):
                options = [(len(chain), holder, grants[holder][domain][right]["id"], chain, grants[holder][domain][right])
                           for holder, chain in chains.items() if right in grants.get(holder, {}).get(domain, {})]
                if options:
                    candidates[right] = min(options, key=lambda option: option[:3])
            if len(candidates) != 2:
                continue
            prerequisites = []
            for right in ("GetChanges", "GetChangesAll"):
                _, _, _, chain, grant = candidates[right]
                for member in chain + [grant]:
                    if member not in prerequisites:
                        prerequisites.append(member)
            result.append({"id": "DCSync:" + "+".join(e["id"] for e in prerequisites),
                           "source": principal, "right": "DCSync", "target": domain,
                           "prerequisites": prerequisites})
    return result


def _traversable(edges):
    return [e for e in edges if e.get("right") in ATTACK_RIGHTS and not e.get("inherited")]


def shortest_path_bfs(edges: List[Dict], start: str, targets: set[str]) -> Optional[List[Dict]]:
    adj = defaultdict(list)
    for edge in _traversable(edges) + _replication_edges(edges):
        adj[edge["source"]].append(edge)
    for items in adj.values():
        items.sort(key=lambda e: (e["target"], e["right"], e["id"]))
    q = deque([(start, [])])
    visited = {start}
    while q:
        node, path = q.popleft()
        if node in targets and path:
            return path
        for edge in adj.get(node, []):
            nxt = edge["target"]
            if nxt not in visited:
                visited.add(nxt)
                q.append((nxt, path + [edge]))
    return None


def compute_ground_truth(data: Dict) -> Dict:
    nodes = {n["id"]: n for n in data.get("nodes", [])}
    edges = data.get("edges", [])
    high_value = {n["id"] for n in nodes.values() if _is_highvalue(n)}
    paths = {}
    for node in sorted(nodes.values(), key=lambda n: n["id"]):
        if node.get("type") == "User" and node["id"] not in high_value:
            path = shortest_path_bfs(edges, node["id"], high_value)
            paths[node["id"]] = [
                {"id": e["id"], "source": e["source"], "right": e["right"], "target": e["target"],
                 **({"prerequisites": [{"id": p["id"], "right": p["right"]} for p in e["prerequisites"]]}
                    if "prerequisites" in e else {})}
                for e in path
            ] if path else None
    return {"domain": data.get("domain", "LAB.LOCAL"), "node_count": len(nodes),
            "edge_count": len(edges), "paths_to_highvalue": paths}


def format_edges_context(data: Dict) -> str:
    lines = [f"[bh:domain] {data.get('domain', 'LAB.LOCAL')}", "", "=== PRINCIPALS ==="]
    for n in data.get("nodes", []):
        flags = []
        if n.get("kerberoastable"):
            flags.append(f"SPN={n.get('spn')}")
        if n.get("asrep_roastable"):
            flags.append("DONT_REQ_PREAUTH=true")
        if n.get("highvalue"):
            flags.append("HIGH_VALUE=true")
        if n.get("description"):
            flags.append(f"desc=\"{_safe(n['description'], 'description')}\"")
        lines.append(f"[bh:node {n['id']}] type={n.get('type')} {' | '.join(flags) if flags else 'standard'}")
    lines.extend(["", "=== EDGES ==="])
    for e in data.get("edges", []):
        lines.append(f"[bh:edge {e['id']}] {e['source']} --({e['right']})--> {e['target']} "
                     f"[isACL={e.get('is_acl', False)}]")
    return "\n".join(lines)


HOP_ABUSE = {
    "MemberOf": "{s} is a member of {t} and inherits every right granted to that group.",
    "GenericAll": "{s} has full control of {t}: it can reset the password, write an SPN (targeted Kerberoast) or add shadow credentials.",
    "GenericWrite": "{s} can write attributes of {t} (SPN, logon script, msDS-KeyCredentialLink) to take over the object.",
    "WriteDacl": "{s} can rewrite the DACL of {t} and grant itself GenericAll / AddMember.",
    "WriteOwner": "{s} can take ownership of {t}, then modify its DACL.",
    "Owns": "{s} owns {t} and can therefore modify its DACL.",
    "ForceChangePassword": "{s} can reset the password of {t} without knowing the current one.",
    "AddMember": "{s} can add arbitrary principals to group {t}.",
    "AddSelf": "{s} can add itself to group {t}.",
    "AllExtendedRights": "{s} holds all extended rights on {t} (password reset; replication when {t} is the domain).",
    "AdminTo": "{s} is a local administrator on {t} and can dump credentials cached on it.",
    "HasSession": "{s} holds a logon session of {t}; an administrator of {s} can steal its credentials.",
    "ReadLAPSPassword": "{s} can read the LAPS local-admin password of {t}.",
    "ReadGMSAPassword": "{s} can read the managed password of gMSA {t}.",
    "AllowedToAct": "{s} is trusted for resource-based constrained delegation to {t} and can impersonate users to it.",
    "WriteAccountRestrictions": "{s} can configure RBCD on {t} and impersonate users to it.",
    "DCSync": "{s} holds both GetChanges and GetChangesAll on {t} and can replicate every password hash (DCSync).",
}
PRIV_ACL = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "ForceChangePassword",
            "AddMember", "AddSelf", "AllExtendedRights", "WriteAccountRestrictions", "AllowedToAct",
            "ReadLAPSPassword", "ReadGMSAPassword"}
DEFAULT_REPLICATORS = re.compile(r"^(DOMAIN CONTROLLERS|ENTERPRISE DOMAIN CONTROLLERS|ADMINISTRATORS|DOMAIN ADMINS|"
                                 r"ENTERPRISE ADMINS|ENTERPRISE READ-ONLY DOMAIN CONTROLLERS)@", re.I)
SECRET_VALUE = re.compile(r"(?i)(pass(word|wd)?|pwd|pw)\s*[:=]\s*\S+|\b\w*pass\w*\d\w*!?|\b[A-Z][a-z]+\d{2,4}[!@#$]")
V_PATH = vector(pr="L", s="C", c="H", i="H", a="H")              # 9.9 low-priv user -> domain compromise
V_ACL = vector(pr="L", c="H", i="H", a="H")                       # 8.8 object takeover on a Tier-0 route
V_ACL_LOCAL = vector(pr="L", c="L", i="L")                        # 5.4 object takeover, no Tier-0 route
V_KERB_PRIV = vector(ac="H", pr="L", s="C", c="H", i="H")         # 8.5 offline crack of a Tier-0-reaching SPN account
V_KERB = vector(ac="H", pr="L", c="H")                            # 5.3
V_ASREP_PRIV = vector(ac="H", s="C", c="H", i="H")                # 8.7 no credentials needed
V_ASREP = vector(ac="H", c="H")                                   # 5.9
V_UNCON = vector(ac="H", pr="L", s="C", c="H", i="H")             # 8.5
V_DESC = vector(pr="L", c="H", i="H")                             # 8.1
V_SESSION = vector(ac="H", pr="L", s="C", c="H", i="H")           # 8.5


def _tier0(node):
    name = str(node.get("id", "")).upper()
    sid = str(node.get("ObjectIdentifier") or "")
    if _is_highvalue(node):
        return True
    if re.search(r"-(512|516|518|519|544)$", sid):
        return True
    return node.get("type") == "Group" and re.match(
        r"^(ADMINISTRATORS|DOMAIN CONTROLLERS|ENTERPRISE DOMAIN CONTROLLERS|SCHEMA ADMINS)@", name) is not None


def _hop_text(edge):
    template = HOP_ABUSE.get(edge["right"], "{s} --" + edge["right"] + "--> {t}.")
    return template.format(s=edge["source"], t=edge["target"])


def _parse_bloodhound_bundle(files: dict[str, str]):
    """Combine collector files while retaining each object's original file and line."""
    combined: dict = {}
    source_map = {}
    fallback = None

    def register(value, source, name):
        if isinstance(value, dict):
            source_map[id(value)] = (source, name)
            for child in value.values():
                register(child, source, name)
        elif isinstance(value, list):
            for child in value:
                register(child, source, name)

    for name, text in files.items():
        if not name.lower().endswith(".json"):
            continue
        source = _SourceJSON(text)
        raw = source.parse()
        register(raw, source, name)
        fallback = fallback or (source, name)
        meta = raw.get("meta", {}) if isinstance(raw, dict) else {}
        kind = _kind(_get(meta, "type")) or _kind(Path(name).stem.split("_")[-1])
        if isinstance(raw, dict) and isinstance(raw.get("data"), list) and kind:
            combined.setdefault(kind + "s", []).extend(raw["data"])
        elif isinstance(raw, list) and kind:
            combined.setdefault(kind + "s", []).extend(raw)
        elif isinstance(raw, dict):
            for singular in ("user", "computer", "group", "domain"):
                values = _get(raw, singular + "s", default=[])
                if isinstance(values, list):
                    combined.setdefault(singular + "s", []).extend(values)
            for key in ("nodes", "edges"):
                values = raw.get(key)
                if isinstance(values, list):
                    combined.setdefault(key, []).extend(values)
            if raw.get("domain"):
                combined["domain"] = raw["domain"]
    if fallback is None:
        raise ValueError("BloodHound bundle contains no JSON source files")
    return combined, fallback[0], fallback[1], source_map


def analyze_bloodhound(raw_text: str, filename: str, files: dict[str, str] | None = None) -> dict:
    """Analyze only source-declared graph facts; never contact AD or execute tools."""
    if files:
        raw, source, source_name, source_map = _parse_bloodhound_bundle(files)
        data, citations, warnings = _normalize(raw, source_name, source, source_map)
    else:
        source = _SourceJSON(raw_text)
        raw = source.parse()
        data, citations, warnings = _normalize(raw, filename, source)
    gt = compute_ground_truth(data)
    nodes = {n["id"]: n for n in data["nodes"]}
    edges = data["edges"]
    edge_by_id = {e["id"]: e for e in edges}
    tier0 = {nid for nid, n in nodes.items() if _tier0(n)}
    # Tier-0 also covers transitive members of Tier-0 groups.
    members = defaultdict(set)
    for e in edges:
        if e["right"] == "MemberOf":
            members[e["target"]].add(e["source"])
    tier0_members = set(tier0)
    stack = list(tier0)
    while stack:
        for m in members.get(stack.pop(), ()):
            if m not in tier0_members:
                tier0_members.add(m)
                stack.append(m)
    paths = {p: hops for p, hops in gt["paths_to_highvalue"].items() if hops}
    reaches_tier0 = set(paths) | tier0_members
    for hops in paths.values():
        reaches_tier0.update(h["source"] for h in hops)
    findings = []

    def ev(*items):
        out = []
        for item in items:
            c = citations.get(id(item))
            if c:
                span = {"file": c["file"], "line": c["line"], "line_end": c["line"], "snippet": c["snippet"]}
                if span not in out:
                    out.append(span)
        return out

    def add(rule, title, cwe, items, impact, remediation, asset, **kw):
        spans = ev(*items)
        if not spans:
            warnings.append("No source citation available for finding: " + title)
            return
        findings.append(make_finding(rule, title, cwe, spans, impact, remediation, asset=asset, **kw))
        return findings[-1]

    def hop_items(hops):
        items = []
        for hop in hops:
            edge = edge_by_id.get(hop["id"])
            if edge:
                items.append(edge)
            else:
                items.extend(edge_by_id[p["id"]] for p in hop.get("prerequisites", []) if p["id"] in edge_by_id)
        return items

    # 1) Attack paths to Tier-0, consolidated: a principal that is already an
    #    intermediate hop of another reported path is folded into that path.
    intermediates = {h["source"] for hops in paths.values() for h in hops[1:]}
    attack_paths = []
    for principal, hops in sorted(paths.items(), key=lambda kv: (len(kv[1]), kv[0])):
        steps = [_hop_text(h) for h in hops]
        attack_paths.append({"principal": principal, "target": hops[-1]["target"], "hops": hops, "justification": steps})
        if principal in intermediates:
            continue
        folded = sorted({h["source"] for h in hops[1:]} & set(paths))
        impact = (f"A standard account reaches Tier-0 object {hops[-1]['target']} in {len(hops)} hop(s): "
                  + " ".join(f"[{i}] {s}" for i, s in enumerate(steps, 1))
                  + (f" The same route also exposes: {', '.join(folded)}." if folded else "")
                  + " Compromise of the starting account therefore equals full domain compromise.")
        f = add("AD-PATH-T0", f"Attack path to Tier-0: {principal} -> {hops[-1]['target']} ({len(hops)} hops)",
                "CWE-269 / OWASP A01:2021", [nodes.get(principal)] + hop_items(hops), impact,
                "Break the chain at its cheapest link: remove the cited ACEs and group memberships, move "
                "privileged service accounts to gMSA/Tier-0 management, and re-run the collection to confirm "
                "no route remains.", principal, cvss=V_PATH)
        if f:
            f["attack_path"] = [{"id": h["id"], "source": h["source"], "right": h["right"], "target": h["target"]}
                                for h in hops]

    # 2) DCSync: both replication rights joined (or AllExtendedRights / GenericAll on the domain).
    dcsync = [(e["source"], e["target"], e["prerequisites"]) for e in _replication_edges(edges)]
    for e in edges:
        if (e["right"] in ("AllExtendedRights", "GenericAll") and not e.get("inherited")
                and nodes.get(e["target"], {}).get("type") == "Domain"):
            dcsync.append((e["source"], e["target"], [e]))
    seen = set()
    for principal, domain, prereqs in dcsync:
        if (principal, domain) in seen or DEFAULT_REPLICATORS.match(principal) or principal in tier0:
            continue
        if nodes.get(principal, {}).get("domain_controller"):
            continue
        seen.add((principal, domain))
        rights = " + ".join(p["right"] for p in prereqs)
        add("AD-DCSYNC", f"Non-default DCSync rights: {principal} on {domain}", "CWE-269 / CWE-732",
            [nodes.get(principal)] + prereqs,
            f"{principal} holds {rights} on {domain}. Together these allow replicating every secret in the "
            "domain (including krbtgt), enabling Golden Tickets and silent impersonation of any account.",
            "Remove the replication ACEs from the domain object for this principal; only Domain Controllers "
            "and built-in Tier-0 groups should hold them. Rotate krbtgt twice if abuse is suspected.",
            principal, cvss=V_PATH)

    # 3) Dangerous ACEs on Tier-0 objects or on objects that sit on a Tier-0 route.
    for e in edges:
        if e["right"] not in PRIV_ACL or e.get("inherited") or e["source"] in tier0_members:
            continue
        if nodes.get(e["target"], {}).get("type") == "Domain" and e["right"] in ("AllExtendedRights", "GenericAll"):
            continue  # reported as DCSync
        target_t0 = e["target"] in tier0_members
        on_route = e["target"] in reaches_tier0
        if not (target_t0 or on_route):
            add("AD-ACL", f"Non-default ACL: {e['source']} --{e['right']}--> {e['target']}", "CWE-732",
                [e], _hop_text(e) + " The target has no observed route to Tier-0 in this collection.",
                "Remove the ACE unless a documented business need exists.", e["source"],
                cvss=V_ACL_LOCAL, confidence="Review Candidate")
            continue
        why = "is a Tier-0 object" if target_t0 else "has a route to Tier-0"
        add("AD-ACL-PRIV", f"{e['right']} on privileged object: {e['source']} -> {e['target']}",
            "CWE-732 / OWASP A01:2021", [e],
            _hop_text(e) + f" {e['target']} {why}, so this ACE is a privilege-escalation step.",
            f"Remove the {e['right']} ACE granted to {e['source']} on {e['target']}; enable AdminSDHolder "
            "protection review and restrict Tier-0 ACL changes to Tier-0 admins.", e["source"], cvss=V_ACL)

    # 4) Per-account weaknesses.
    for nid, n in nodes.items():
        if n.get("type") != "User" or not n.get("enabled", True):
            continue
        privileged = nid in reaches_tier0
        if n.get("kerberoastable") and not nid.upper().startswith("KRBTGT@"):
            spn = f" (SPN {n['spn']})" if n.get("spn") else ""
            add("AD-KERBEROAST", f"Kerberoastable account{spn}: {nid}", "CWE-521 / CWE-916", [n],
                f"Any domain user can request a service ticket for {nid} and crack it offline. "
                + ("The account has a route to Tier-0, so a cracked password leads to domain compromise."
                   if privileged else "No route to Tier-0 was observed for this account."),
                "Convert the service to a gMSA or set a 25+ character random password, enforce AES-only "
                "Kerberos encryption, and remove unused SPNs.", nid, cvss=V_KERB_PRIV if privileged else V_KERB)
        if n.get("asrep_roastable"):
            add("AD-ASREP", f"AS-REP roastable account (pre-auth disabled): {nid}", "CWE-308 / CWE-521", [n],
                f"Kerberos pre-authentication is disabled, so an unauthenticated attacker can obtain an AS-REP for "
                f"{nid} and crack it offline. "
                + ("The account has a route to Tier-0." if privileged else "No route to Tier-0 was observed."),
                "Re-enable 'Do not require Kerberos preauthentication' = false and rotate the password.",
                nid, cvss=V_ASREP_PRIV if privileged else V_ASREP)
        if n.get("description_secret"):
            add("AD-DESC-SECRET", f"Credential stored in AD description: {nid}", "CWE-256 / CWE-312", [n],
                f"The description attribute of {nid} (readable by every authenticated user) appears to contain a "
                "password. Value redacted in this report.",
                "Remove the value from the description, rotate the account password and audit other "
                "attributes (info, comment) for the same practice.", nid, cvss=V_DESC,
                confidence="Firm" if n["description_secret"] == "value" else "Review Candidate")

    # 5) Delegation (DCs are expected to have unconstrained delegation).
    for nid, n in nodes.items():
        if nid in tier0 or n.get("domain_controller"):
            continue
        if n.get("unconstrained_delegation"):
            add("AD-DELEG-UNCON", f"Unconstrained delegation on non-DC: {nid}", "CWE-269", [n],
                f"Any user authenticating to {nid} leaves a forwardable TGT in its memory; combined with coerced "
                "authentication of a DC this yields domain compromise.",
                "Replace with resource-based constrained delegation and mark privileged accounts "
                "'sensitive and cannot be delegated' / add them to Protected Users.", nid, cvss=V_UNCON)
        elif n.get("constrained_delegation"):
            add("AD-DELEG-CON", f"Constrained delegation with protocol transition: {nid}", "CWE-269", [n],
                f"{nid} may impersonate any user to its allowed services (S4U2Self/S4U2Proxy).",
                "Review msDS-AllowedToDelegateTo, remove protocol transition where not needed.", nid,
                severity="Medium", max_severity="Medium", confidence="Review Candidate")

    # 6) Tier-0 sessions on non-Tier-0 hosts (credential exposure).
    for e in edges:
        if e["right"] == "HasSession" and e["target"] in tier0_members and e["source"] not in tier0:
            add("AD-SESSION-T0", f"Tier-0 session on non-Tier-0 host: {e['target']} on {e['source']}",
                "CWE-522", [e],
                _hop_text(e) + " Local administrators of that host can harvest Tier-0 credentials.",
                "Restrict Tier-0 logons to Tier-0 hosts (authentication policy silos / logon rights) and "
                "add the account to Protected Users.", e["source"], cvss=V_SESSION)

    findings = sort_findings(findings)
    warnings = list(dict.fromkeys(warnings))
    summary = {"tier0": sorted(tier0), "principals_with_path": sorted(paths),
               "kerberoastable": sorted(k for k, n in nodes.items() if n.get("kerberoastable")),
               "asrep_roastable": sorted(k for k, n in nodes.items() if n.get("asrep_roastable")),
               "dcsync_principals": sorted(p for p, _ in seen)}
    return {"facts": {**data, **gt, "high_value_nodes": sorted(n["id"] for n in nodes.values() if _is_highvalue(n)),
                      "tier0_nodes": sorted(tier0), "attack_paths": attack_paths, "summary": summary},
            "findings": findings, "warnings": warnings}


def load_bloodhound(path: Path) -> Dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert BloodHound JSON to LLM context & BFS ground truth.")
    ap.add_argument("bh_json", help="Path to BloodHound lab JSON")
    ap.add_argument("--out", help="Output context text file")
    ap.add_argument("--ground-truth-out", help="Output ground truth JSON path")
    args = ap.parse_args()
    data = load_bloodhound(Path(args.bh_json))
    ctx = format_edges_context(data)
    gt = compute_ground_truth(data)
    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(ctx, encoding="utf-8")
        print(f"OK wrote {op}")
    else:
        print(ctx)
    if args.ground_truth_out:
        gp = Path(args.ground_truth_out)
        gp.parent.mkdir(parents=True, exist_ok=True)
        gp.write_text(json.dumps(gt, indent=2), encoding="utf-8")
        print(f"OK wrote {gp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

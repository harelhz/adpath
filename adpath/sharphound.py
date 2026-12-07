"""SharpHound collection import (BloodHound CE v5/v6 and legacy BloodHound 4.x JSON),
plus an exporter used to produce realistic fixtures for testing.

SharpHound identifies everything by SID and stores relationships in several
places (ACEs, group Members, PrimaryGroupSID, LocalAdmins, Sessions,
delegation lists). The importer folds all of them into adpath's native
"control of A gives control of B" graph.
"""
from __future__ import annotations

import io
import itertools
import json
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

FILE_TYPES = ("certtemplates", "enterprisecas", "computers", "containers", "issuancepolicies", "ntauthstores",
              "domains", "groups", "rootcas", "aiacas", "users", "gpos", "ous")

WELL_KNOWN = {
    "S-1-1-0": "EVERYONE", "S-1-5-11": "AUTHENTICATED USERS", "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS",
    "S-1-5-32-544": "ADMINISTRATORS", "S-1-5-32-545": "USERS", "S-1-5-32-548": "ACCOUNT OPERATORS",
    "S-1-5-32-549": "SERVER OPERATORS", "S-1-5-32-550": "PRINT OPERATORS", "S-1-5-32-551": "BACKUP OPERATORS",
}
RID_NAMES = {"512": "DOMAIN ADMINS", "513": "DOMAIN USERS", "515": "DOMAIN COMPUTERS",
             "516": "DOMAIN CONTROLLERS", "518": "SCHEMA ADMINS", "519": "ENTERPRISE ADMINS",
             "526": "KEY ADMINS", "527": "ENTERPRISE KEY ADMINS"}
TIER0_RIDS = {"512", "516", "518", "519", "526", "527"}
TIER0_WELL_KNOWN = {"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-5-9"}
IGNORED_PRINCIPALS = {"S-1-5-10", "S-1-3-0", "S-1-5-18", "S-1-5-20"}  # SELF, CREATOR OWNER, SYSTEM, NETWORK SERVICE

# RightName on a target of a given type -> adpath relationship
ACE_MAP = {
    "User": {"GenericAll": "GenericAll", "GenericWrite": "GenericWrite", "WriteDacl": "WriteDacl",
             "WriteOwner": "WriteOwner", "Owns": "Owns", "ForceChangePassword": "ForceChangePassword",
             "AllExtendedRights": "ForceChangePassword", "AddKeyCredentialLink": "AddKeyCredentialLink",
             "WriteSPN": "WriteSPN", "ReadGMSAPassword": "ReadGMSAPassword"},
    "Group": {"GenericAll": "GenericAll", "GenericWrite": "AddMember", "WriteDacl": "WriteDacl",
              "WriteOwner": "WriteOwner", "Owns": "Owns", "AddMember": "AddMember", "AddSelf": "AddMember"},
    "Computer": {"GenericAll": "GenericAll", "GenericWrite": "GenericWrite", "WriteDacl": "WriteDacl",
                 "WriteOwner": "WriteOwner", "Owns": "Owns", "AddKeyCredentialLink": "AddKeyCredentialLink",
                 "AddAllowedToAct": "AddAllowedToAct", "ReadLAPSPassword": "ReadLAPSPassword",
                 "SyncLAPSPassword": "ReadLAPSPassword"},
    "Domain": {"GenericAll": "GenericAll", "WriteDacl": "WriteDacl", "WriteOwner": "WriteOwner", "Owns": "Owns",
               "AllExtendedRights": "DCSync", "DCSync": "DCSync"},
    "CertTemplate": {"Enroll": "Enroll", "AllExtendedRights": "Enroll", "GenericAll": "Enroll"},
}
REPLICATION = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}
PRINCIPAL_TYPES = {"User": "User", "Group": "Group", "Computer": "Computer", "LocalUser": "User",
                   "LocalGroup": "Group"}


# ------------------------------------------------------------------ reading
def read_collection(path: str | Path) -> tuple[dict[str, list[dict]], int]:
    """Read a SharpHound zip, a directory of JSON files, or a single JSON file."""
    p = Path(path)
    blobs: list[tuple[str, bytes]] = []
    if p.is_dir():
        blobs = [(f.name, f.read_bytes()) for f in sorted(p.glob("*.json"))]
    elif zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            blobs = [(n, z.read(n)) for n in z.namelist() if n.lower().endswith(".json")]
    else:
        blobs = [(p.name, p.read_bytes())]
    out: dict[str, list[dict]] = defaultdict(list)
    used = 0
    for name, raw in blobs:
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"{name}: not valid JSON ({exc})") from None
        if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
            continue
        kind = str((doc.get("meta") or {}).get("type", "")).lower()
        if kind not in FILE_TYPES:
            kind = next((k for k in FILE_TYPES if name.lower().endswith(k + ".json")), "")
        if kind:
            out[kind].extend(doc["data"])
            used += 1
    return out, used


def is_collection(path: str | Path) -> bool:
    p = Path(path)
    if p.is_dir() or zipfile.is_zipfile(p):
        return True
    try:
        head = p.read_bytes()[:4096].decode("utf-8-sig", "ignore")
    except OSError:
        return False
    return '"data"' in head and '"nodes"' not in head


# ---------------------------------------------------------------- helpers
def _sid(value) -> str:
    if isinstance(value, dict):
        value = value.get("ObjectIdentifier") or value.get("MemberId") or value.get("UserSID") or ""
    return str(value or "").upper()


def _split(sid: str) -> tuple[str, str]:
    """'ACME.LOCAL-S-1-5-11' -> ('ACME.LOCAL', 'S-1-5-11'); plain SIDs have no prefix."""
    i = sid.find("S-1-")
    return (sid[:i - 1], sid[i:]) if i > 0 else ("", sid)


def _rid(sid: str) -> str:
    core = _split(sid)[1]
    return core.rsplit("-", 1)[-1] if core.startswith("S-1-5-21-") else ""


def _results(value) -> list:
    if isinstance(value, dict):
        return value.get("Results") or []
    return value if isinstance(value, list) else []


def _age_days(pwdlastset, now: float) -> int | None:
    try:
        v = float(pwdlastset)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    if v > 1e15:                       # Windows FILETIME
        v = v / 1e7 - 11644473600
    elif v > 1e11:                     # milliseconds
        v /= 1000
    return max(0, int((now - v) // 86400))


def _is_tier0(sid: str, props: dict) -> bool:
    tags = str(props.get("system_tags") or "")
    return bool(props.get("highvalue") or props.get("isTierZero") or "admin_tier_0" in tags
                or _rid(sid) in TIER0_RIDS or _split(sid)[1] in TIER0_WELL_KNOWN)


# ----------------------------------------------------------------- import
class _Importer:
    def __init__(self, now: float):
        self.now = now
        self.nodes: dict[str, dict] = {}            # sid -> {type, name, props}
        self.edges: set[tuple[str, str, str]] = set()
        self.hints: dict[str, str] = {}
        self.dcs: dict[str, str] = {}               # dc sid -> domain name
        self.domain_names: dict[str, str] = {}      # domain sid -> name
        self.skipped: Counter = Counter()

    def obj(self, o: dict, kind: str) -> None:
        sid = _sid(o)
        if not sid:
            return
        props = o.get("Properties") or {}
        name = str(props.get("name") or sid).upper()
        p: dict = {}
        if kind == "User":
            p["enabled"] = props.get("enabled", True) is not False
            if (props.get("hasspn") or props.get("serviceprincipalnames")) and not name.startswith("KRBTGT@"):
                p["spn"] = True
            if props.get("dontreqpreauth"):
                p["dontreqpreauth"] = True
            age = _age_days(props.get("pwdlastset"), self.now)
            if age is not None:
                p["pwdlastset_days"] = age
        elif kind == "Computer":
            p["enabled"] = props.get("enabled", True) is not False
            if props.get("operatingsystem"):
                p["os"] = props["operatingsystem"]
            if props.get("haslaps"):
                p["haslaps"] = True
        elif kind == "CertTemplate":
            p.update(enrollee_supplies_subject=bool(props.get("enrolleesuppliessubject")),
                     client_auth=bool(props.get("authenticationenabled")),
                     manager_approval=bool(props.get("requiresmanagerapproval")),
                     authorized_signatures=int(props.get("authorizedsignatures") or 0))
        elif kind == "Domain":
            self.domain_names[sid] = name
            if props.get("machineaccountquota") is not None:
                p["machineaccountquota"] = int(props["machineaccountquota"])
        if kind == "Group" and _rid(sid) == "513":
            p["well_known"] = "domain_users"
        if _is_tier0(sid, props) and kind != "CertTemplate":
            p["tier0"] = True
        self.nodes[sid] = {"type": kind, "name": name, "props": p, "domain": str(props.get("domain") or "").upper()}

    def edge(self, src: str, dst: str, rel: str, hint: str | None = None) -> None:
        if not src or not dst or src == dst or _split(src)[1] in IGNORED_PRINCIPALS:
            return
        if hint:
            self.hints.setdefault(src, hint)
        self.edges.add((src, dst, rel))

    def relations(self, o: dict, kind: str) -> None:
        sid = _sid(o)
        node = self.nodes.get(sid)
        if node is None:
            return
        # ACEs
        rights: dict[str, set[str]] = defaultdict(set)
        types: dict[str, str] = {}
        for ace in o.get("Aces") or []:
            src = _sid(ace.get("PrincipalSID"))
            rights[src].add(ace.get("RightName", ""))
            types[src] = PRINCIPAL_TYPES.get(ace.get("PrincipalType"), "Group")
        for src, rs in rights.items():
            if kind == "Domain" and {"GetChanges", "GetChangesAll"} <= rs:
                self.edge(src, sid, "DCSync", types[src])
            for right in rs:
                rel = ACE_MAP.get(kind, {}).get(right)
                if kind == "Computer" and right == "AllExtendedRights" and node["props"].get("haslaps"):
                    rel = "ReadLAPSPassword"
                if rel:
                    self.edge(src, sid, rel, types[src])
                elif right not in REPLICATION:
                    self.skipped[f"{right} on {kind}"] += 1
        # Membership
        for m in o.get("Members") or []:
            self.edge(_sid(m), sid, "MemberOf", PRINCIPAL_TYPES.get(m.get("ObjectType") if isinstance(m, dict) else None, "User"))
        if o.get("PrimaryGroupSID"):
            self.edge(sid, _sid(o["PrimaryGroupSID"]), "MemberOf")
            self.hints.setdefault(_sid(o["PrimaryGroupSID"]), "Group")
        # Delegation
        for t in o.get("AllowedToDelegate") or []:
            self.edge(sid, _sid(t), "AllowedToDelegate")
            self.hints.setdefault(_sid(t), "Computer")
        if kind != "Computer":
            return
        for r in _results(o.get("LocalAdmins")):
            self.edge(_sid(r), sid, "AdminTo", PRINCIPAL_TYPES.get(r.get("ObjectType") if isinstance(r, dict) else None, "Group"))
        for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
            for r in _results(o.get(key)):
                user = _sid(r.get("UserSID") or r.get("UserId")) if isinstance(r, dict) else _sid(r)
                self.edge(sid, user, "HasSession")
                self.hints.setdefault(user, "User")
        for r in o.get("AllowedToAct") or []:
            self.edge(_sid(r), sid, "AllowedToAct", PRINCIPAL_TYPES.get(r.get("ObjectType") if isinstance(r, dict) else None, "User"))
        props = o.get("Properties") or {}
        if o.get("IsDC") or props.get("isdc") or _rid(_sid(o.get("PrimaryGroupSID"))) == "516":
            self.dcs[sid] = str(props.get("domain") or "").upper()
            node["props"]["tier0"] = True

    def placeholder(self, sid: str) -> None:
        prefix, core = _split(sid)
        kind = self.hints.get(sid, "Group")
        if core in WELL_KNOWN:
            name = WELL_KNOWN[core] + (f"@{prefix}" if prefix else "")
        elif _rid(sid) in RID_NAMES:
            dom_sid = core.rsplit("-", 1)[0]
            name = RID_NAMES[_rid(sid)] + (f"@{self.domain_names[dom_sid]}" if dom_sid in self.domain_names else "")
        else:
            name = sid
        props = {"tier0": True} if _is_tier0(sid, {}) else {}
        if _rid(sid) == "513":
            props["well_known"] = "domain_users"
        self.nodes[sid] = {"type": kind, "name": name, "props": props, "domain": ""}

    def finish(self, published: set[str] | None, source: str) -> tuple[dict, dict]:
        # Domain controllers control their domain.
        by_name = {v: k for k, v in self.domain_names.items()}
        for dc, dname in self.dcs.items():
            for dom in ([by_name[dname]] if dname in by_name else list(self.domain_names)):
                self.edges.add((dc, dom, "DomainController"))
        # Implicit groups: every domain user / computer is an Authenticated User and Everyone.
        referenced = {s for e in self.edges for s in e[:2]} | set(self.nodes)
        for dom_sid, dname in self.domain_names.items():
            du, dc_grp = f"{dom_sid}-513", f"{dom_sid}-515"
            for wk in ("S-1-5-11", "S-1-1-0"):
                for target in (f"{dname}-{wk}", wk):
                    if target in referenced:
                        for grp in (du, dc_grp):
                            if grp in referenced:
                                self.edges.add((grp, target, "MemberOf"))
            maq = self.nodes.get(dom_sid, {}).get("props", {}).get("machineaccountquota", 0)
            if maq and du in referenced:
                self.hints.setdefault(dc_grp, "Group")
                self.edges.add((du, dc_grp, "AddComputer"))
        for sid in {s for e in self.edges for s in e[:2]} - set(self.nodes):
            self.placeholder(sid)
        if published is not None:
            for sid, n in self.nodes.items():
                if n["type"] == "CertTemplate":
                    n["props"]["enabled"] = sid in published

        ids: dict[str, str] = {}
        used: set[str] = set()
        for sid, n in self.nodes.items():
            name = n["name"] if n["name"] not in used else f"{n['name']} ({sid})"
            used.add(name)
            ids[sid] = name
        nodes = [{"id": ids[s], "type": n["type"], "props": n["props"]} for s, n in self.nodes.items()]
        edges = [{"src": ids[s], "dst": ids[d], "rel": r, **({"builtin": True} if r == "DomainController" else {})}
                 for s, d, r in sorted(self.edges)]
        domain = next(iter(self.domain_names.values()), nodes[0]["id"] if nodes else "UNKNOWN")
        data = {"domain": domain, "source": source, "owned": [], "nodes": nodes, "edges": edges}
        stats = {
            "objects": dict(Counter(n["type"] for n in self.nodes.values())),
            "relationships": dict(Counter(r for _, _, r in self.edges).most_common()),
            "placeholders": len(set(self.nodes) - self._collected),
            "skipped": self.skipped.most_common(8),
        }
        return data, stats


def import_collection(path: str | Path, now: float | None = None) -> tuple[dict, dict]:
    """Convert a SharpHound collection into adpath's native environment dict."""
    files, used = read_collection(path)
    if not any(files.get(k) for k in ("users", "groups", "computers", "domains")):
        raise ValueError(f"{path}: no SharpHound users, groups, computers or domains data found")
    imp = _Importer(now or time.time())
    kinds = {"domains": "Domain", "users": "User", "groups": "Group", "computers": "Computer",
             "certtemplates": "CertTemplate"}
    for fkey, kind in kinds.items():
        for o in files.get(fkey, []):
            imp.obj(o, kind)
    imp._collected = set(imp.nodes)
    for fkey, kind in kinds.items():
        for o in files.get(fkey, []):
            imp.relations(o, kind)
    published = None
    if files.get("enterprisecas"):
        published = {_sid(t) for ca in files["enterprisecas"] for t in ca.get("EnabledCertTemplates") or []}
    for kind in ("gpos", "ous", "containers"):
        if files.get(kind):
            imp.skipped[f"{kind} (GPO/OU abuse not modelled)"] += len(files[kind])
    return imp.finish(published, f"SharpHound collection ({used} files)")


# ----------------------------------------------------------------- export
EXPORT_DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"
FIXED_RIDS = {"DOMAIN ADMINS": "512", "DOMAIN USERS": "513", "DOMAIN COMPUTERS": "515",
              "DOMAIN CONTROLLERS": "516", "ENTERPRISE ADMINS": "519"}
ACE_RELS = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "ForceChangePassword", "AddMember",
            "AddKeyCredentialLink", "WriteSPN", "ReadLAPSPassword", "ReadGMSAPassword", "AddAllowedToAct", "Enroll"}


def to_sharphound(native: dict, now: float | None = None) -> dict[str, dict]:
    """Render a native environment as SharpHound CE v6 JSON files (for fixtures and demos)."""
    now = now or time.time()
    nodes = {n["id"].upper(): n for n in native["nodes"]}
    domain = native["domain"].upper()
    D = EXPORT_DOMAIN_SID
    rids = itertools.count(1100)
    sid: dict[str, str] = {}
    for nid, n in nodes.items():
        base = nid.split("@")[0]
        if n["type"] == "Domain":
            sid[nid] = D
        elif n["type"] == "Group" and base in FIXED_RIDS:
            sid[nid] = f"{D}-{FIXED_RIDS[base]}"
        else:
            sid[nid] = f"{D}-{next(rids)}"
    du = f"{D}-513"

    aces, members, admins, sessions = (defaultdict(list) for _ in range(4))
    primary, dcs, delegate, act = {}, set(), defaultdict(list), defaultdict(list)
    for e in native["edges"]:
        s, d, r = e["src"].upper(), e["dst"].upper(), e["rel"]
        ref = {"ObjectIdentifier": sid[s], "ObjectType": nodes[s]["type"]}
        if r == "MemberOf":
            if sid[d] == du:
                primary[s] = du
            else:
                members[d].append(ref)
        elif r == "AdminTo":
            admins[d].append(ref)
        elif r == "HasSession":
            sessions[s].append({"UserSID": sid[d], "ComputerSID": sid[s]})
        elif r == "DomainController":
            dcs.add(s)
        elif r == "DCSync":
            aces[d] += [{"PrincipalSID": sid[s], "PrincipalType": nodes[s]["type"], "RightName": right,
                         "IsInherited": False} for right in ("GetChanges", "GetChangesAll")]
        elif r == "AllowedToDelegate":
            delegate[s].append({"ObjectIdentifier": sid[d], "ObjectType": "Computer"})
        elif r == "AllowedToAct":
            act[d].append(ref)
        elif r in ACE_RELS:
            aces[d].append({"PrincipalSID": sid[s], "PrincipalType": nodes[s]["type"], "RightName": r,
                            "IsInherited": False})
        else:
            raise ValueError(f"cannot export relationship {r!r}")

    def base_props(nid):
        return {"name": nid, "domain": domain, "domainsid": D}

    files: dict[str, list] = defaultdict(list)
    for nid, n in nodes.items():
        p = n.get("props", {})
        if n["type"] == "User":
            props = {**base_props(nid), "enabled": p.get("enabled", True), "hasspn": bool(p.get("spn")),
                     "serviceprincipalnames": [f"MSSQLSvc/{nid.split('@')[0].lower()}.{domain.lower()}:1433"]
                     if p.get("spn") else [],
                     "dontreqpreauth": bool(p.get("dontreqpreauth")), "admincount": bool(p.get("tier0"))}
            if "pwdlastset_days" in p:
                props["pwdlastset"] = int(now - p["pwdlastset_days"] * 86400)
            files["users"].append({"ObjectIdentifier": sid[nid], "Properties": props,
                                   "PrimaryGroupSID": primary.get(nid, du), "Aces": aces[nid],
                                   "AllowedToDelegate": delegate[nid], "SPNTargets": [], "HasSIDHistory": [],
                                   "IsDeleted": False, "IsACLProtected": False})
        elif n["type"] == "Group":
            files["groups"].append({"ObjectIdentifier": sid[nid],
                                    "Properties": {**base_props(nid), "highvalue": bool(p.get("tier0"))},
                                    "Members": members[nid], "Aces": aces[nid],
                                    "IsDeleted": False, "IsACLProtected": False})
        elif n["type"] == "Computer":
            empty = {"Results": [], "Collected": True, "FailureReason": None}
            files["computers"].append({
                "ObjectIdentifier": sid[nid],
                "Properties": {**base_props(nid), "enabled": p.get("enabled", True),
                               "operatingsystem": p.get("os", "Windows"), "haslaps": bool(p.get("haslaps"))},
                "PrimaryGroupSID": f"{D}-516" if nid in dcs else f"{D}-515", "IsDC": nid in dcs,
                "LocalAdmins": {**empty, "Results": admins[nid]}, "Sessions": {**empty, "Results": sessions[nid]},
                "PrivilegedSessions": empty, "RegistrySessions": empty, "RemoteDesktopUsers": empty,
                "AllowedToAct": act[nid], "AllowedToDelegate": delegate[nid], "Aces": aces[nid],
                "IsDeleted": False, "IsACLProtected": False})
        elif n["type"] == "Domain":
            props = {**base_props(nid), "functionallevel": "2016", "highvalue": True}
            if "machineaccountquota" in p:
                props["machineaccountquota"] = p["machineaccountquota"]
            files["domains"].append({"ObjectIdentifier": D, "Properties": props, "Aces": aces[nid],
                                     "Trusts": [], "Links": [], "ChildObjects": []})
        elif n["type"] == "CertTemplate":
            files["certtemplates"].append({
                "ObjectIdentifier": sid[nid],
                "Properties": {**base_props(nid), "enrolleesuppliessubject": bool(p.get("enrollee_supplies_subject")),
                               "authenticationenabled": bool(p.get("client_auth")),
                               "requiresmanagerapproval": bool(p.get("manager_approval")),
                               "authorizedsignatures": int(p.get("authorized_signatures", 0)), "schemaversion": 2},
                "Aces": aces[nid], "IsDeleted": False, "IsACLProtected": False})
    if files["certtemplates"]:
        files["enterprisecas"].append({
            "ObjectIdentifier": f"{D}-{next(rids)}",
            "Properties": {"name": f"{domain.split('.')[0]}-CA@{domain}", "domain": domain, "domainsid": D},
            "EnabledCertTemplates": [{"ObjectIdentifier": t["ObjectIdentifier"], "ObjectType": "CertTemplate"}
                                     for t in files["certtemplates"]],
            "Aces": []})
    return {kind: {"data": data, "meta": {"methods": 521215, "type": kind, "count": len(data), "version": 6}}
            for kind, data in files.items()}


def write_zip(native: dict, path: str | Path, now: float | None = None) -> None:
    stamp = time.strftime("%Y%m%d%H%M%S")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for kind, doc in to_sharphound(native, now).items():
            z.writestr(f"{stamp}_{kind}.json", json.dumps(doc))
    Path(path).write_bytes(buf.getvalue())

"""Generate a realistic, fictional AD environment with planted misconfigurations.

Everything here is synthetic. The planted weaknesses are ones commonly found
in real assessments:
  * a legacy GPO making Domain Users local admin on a workstation
  * a helpdesk account's credentials cached on that workstation
  * Helpdesk allowed to add members to IT-Support
  * an ADCS template vulnerable to ESC1, enrollable by IT-Support
  * a Kerberoastable SQL service account with a 4-year-old password,
    admin on a server where a Domain Admin left a session
  * Exchange Windows Permissions with WriteDacl on the domain
"""
from __future__ import annotations

import random

FIRST = ["A", "B", "C", "D", "E", "F", "G", "H", "J", "K", "L", "M", "N", "O", "P", "R", "S", "T", "V", "Y"]
LAST = ["SMITH", "GARCIA", "PATEL", "MULLER", "ROSSI", "KIM", "SILVA", "COHEN", "NOVAK", "BROWN", "LOPEZ",
        "WANG", "IVANOV", "DUBOIS", "JONES", "SATO", "AHMED", "LARSEN", "MORENO", "WEBER", "OKAFOR", "LEVI",
        "BERG", "COSTA", "HALL", "ITO", "KHAN", "NAGY", "PERES", "QUINN", "REYES", "TANAKA", "VOGEL", "YILMAZ"]
DEPTS = {"MARKETING": "MKT", "SALES": "SAL", "FINANCE": "FIN", "ENGINEERING": "ENG", "HR": "HR"}


def build(seed: int = 7, users_per_dept: int = 40) -> dict:
    rnd = random.Random(seed)
    D = "ACME.LOCAL"
    nodes: list[dict] = []
    edges: list[dict] = []
    taken: set[str] = set()

    def node(name, kind, **props):
        nid = f"{name}.{D}" if kind == "Computer" else name if kind == "Domain" else f"{name}@{D}"
        nodes.append({"id": nid, "type": kind, "props": props})
        return nid

    def edge(src, dst, rel, **kw):
        edges.append({"src": src, "dst": dst, "rel": rel, **kw})

    def user(name=None, **props):
        if name is None:
            base = name = f"{rnd.choice(FIRST)}.{rnd.choice(LAST)}"
            n = 1
            while name in taken:  # J.SMITH, J.SMITH2, ... like real directories
                n += 1
                name = f"{base}{n}"
        taken.add(name)
        props.setdefault("enabled", True)
        props.setdefault("pwdlastset_days", rnd.randint(5, 400))
        return node(name, "User", **props)

    dom = node(D, "Domain")
    du = node("DOMAIN USERS", "Group", well_known="domain_users")
    da = node("DOMAIN ADMINS", "Group", tier0=True)
    ea = node("ENTERPRISE ADMINS", "Group", tier0=True)
    it = node("IT-SUPPORT", "Group")
    helpdesk = node("HELPDESK", "Group")
    ewp = node("EXCHANGE WINDOWS PERMISSIONS", "Group")
    edge(da, dom, "GenericAll", builtin=True)
    edge(ea, dom, "GenericAll", builtin=True)
    edge(ewp, dom, "WriteDacl")

    # Domain controllers
    for dc in ("DC01", "DC02"):
        c = node(dc, "Computer", os="Windows Server 2022", tier0=True)
        edge(c, dom, "DomainController", builtin=True)
        edge(da, c, "AdminTo", builtin=True)

    # Admins
    admins = [user(n, pwdlastset_days=60) for n in ("R.KOWALSKI.ADM", "S.HADDAD.ADM")]
    for a in admins:
        edge(a, da, "MemberOf")
        edge(f"DC01.{D}", a, "HasSession")

    # Departments, staff and their workstations
    dept_members: dict[str, list[str]] = {}
    workstations: list[str] = []
    for dept, code in DEPTS.items():
        g = node(dept, "Group")
        members = [user() for _ in range(users_per_dept)]
        dept_members[dept] = members
        for m in members:
            edge(m, g, "MemberOf")
        for i in range(1, 13):
            ws = node(f"WS-{code}-{i:03d}", "Computer", os="Windows 11")
            workstations.append(ws)
            for m in rnd.sample(members, rnd.randint(1, 2)):
                edge(ws, m, "HasSession")

    foothold = user("M.CHEN")
    edge(foothold, f"MARKETING@{D}", "MemberOf")
    edge(f"WS-MKT-007.{D}", foothold, "HasSession")

    # IT staff
    hd_users = [user() for _ in range(4)] + [user("T.NGUYEN")]
    for h in hd_users:
        edge(h, helpdesk, "MemberOf")
    it_users = [user() for _ in range(6)]
    for u in it_users:
        edge(u, it, "MemberOf")
    for ws in workstations:
        edge(it, ws, "AdminTo")

    # Disabled leftovers (should be ignored by the engine)
    for _ in range(12):
        edge(user(enabled=False, pwdlastset_days=rnd.randint(400, 2000)), rnd.choice(list(DEPTS)) + f"@{D}", "MemberOf")

    every_user = [n["id"] for n in nodes if n["type"] == "User"]
    for u in every_user:
        edge(u, du, "MemberOf")

    # Servers
    sql = node("SRV-SQL01", "Computer", os="Windows Server 2019")
    web = node("SRV-WEB01", "Computer", os="Windows Server 2019")
    fs = node("SRV-FILE01", "Computer", os="Windows Server 2016")
    node("SRV-CA01", "Computer", os="Windows Server 2019", role="Enterprise CA")
    for s in (sql, web, fs):
        edge(it, s, "AdminTo")

    # --- planted chain 1: legacy GPO -> cached helpdesk creds -> ADCS ESC1
    edge(du, f"WS-MKT-007.{D}", "AdminTo")
    edge(f"WS-MKT-007.{D}", f"T.NGUYEN@{D}", "HasSession")
    edge(helpdesk, it, "AddMember")
    esc1 = node("WEBSERVER-LEGACY", "CertTemplate", enrollee_supplies_subject=True, client_auth=True,
                manager_approval=False, ca="ACME-CA")
    safe = node("USER", "CertTemplate", enrollee_supplies_subject=False, client_auth=True)
    edge(it, esc1, "Enroll")
    edge(du, safe, "Enroll")

    # --- planted chain 2: Kerberoast -> local admin -> Domain Admin session
    svc_sql = user("SVC_SQL", spn=True, pwdlastset_days=1460)
    edge(svc_sql, sql, "AdminTo")
    edge(sql, admins[0], "HasSession")

    # --- planted chain 3: Exchange service account -> WriteDacl on the domain
    svc_exch = user("SVC_EXCH", spn=True, pwdlastset_days=210)
    edge(svc_exch, ewp, "MemberOf")

    # --- engineering owns a build account that admins the file server
    svc_build = user("SVC_BUILD", pwdlastset_days=700)
    edge(f"ENGINEERING@{D}", svc_build, "GenericAll")
    edge(svc_build, fs, "AdminTo")
    edge(fs, it_users[0], "HasSession")

    # --- noise / low-impact findings
    edge(user("SVC_WEB", spn=True, pwdlastset_days=30), web, "AdminTo")
    user("LEGACY.SCANNER", dontreqpreauth=True, pwdlastset_days=2190)
    for target in rnd.sample(dept_members["HR"], 5):
        edge(f"HR@{D}", target, "ForceChangePassword")

    for u in (svc_sql, svc_exch, svc_build, f"SVC_WEB@{D}", f"LEGACY.SCANNER@{D}", foothold, *hd_users, *it_users):
        if not any(e["src"] == u and e["dst"] == du for e in edges):
            edge(u, du, "MemberOf")

    return {"domain": D, "owned": [foothold], "nodes": nodes, "edges": edges}

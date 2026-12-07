"""Directed graph of AD principals and the relationships an attacker can abuse.

Edge direction always means: "whoever controls `src` can gain control of `dst`".
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .techniques import TECHNIQUES, asrep_cost, is_esc1, kerberoast_cost

NODE_TYPES = {"User", "Group", "Computer", "Domain", "CertTemplate"}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    rel: str
    cost: int
    fixable: bool = True
    note: str = ""
    derived: bool = False


@dataclass
class Node:
    id: str
    type: str
    props: dict = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return self.props.get("enabled", True)

    @property
    def short(self) -> str:
        if self.type == "Domain":
            return self.id
        if self.type == "Computer":
            return self.id.split(".")[0]
        return self.id.split("@")[0]


class Graph:
    def __init__(self, domain: str, nodes: list[Node], edges: list[Edge], owned: list[str] | None = None):
        self.domain = domain
        self.nodes = {n.id: n for n in nodes}
        self.edges = edges
        self.owned = owned or []
        self.source = "adpath JSON"
        self.out: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        self.inc: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        for e in edges:
            self.out[e.src].append(e)
            self.inc[e.dst].append(e)

    # ---------------------------------------------------------------- loading
    @classmethod
    def load(cls, path: str | Path) -> "Graph":
        return cls.from_dict(json.loads(Path(path).read_text()))

    @classmethod
    def from_dict(cls, data: dict) -> "Graph":
        nodes = []
        for raw in data["nodes"]:
            if raw["type"] not in NODE_TYPES:
                raise ValueError(f"unknown node type {raw['type']!r} for {raw['id']}")
            nodes.append(Node(raw["id"].upper(), raw["type"], dict(raw.get("props", {}))))
        byid = {n.id: n for n in nodes}
        if len(byid) != len(nodes):
            raise ValueError("duplicate node ids")

        raw_edges = []
        for raw in data["edges"]:
            src, dst, rel = raw["src"].upper(), raw["dst"].upper(), raw["rel"]
            for end in (src, dst):
                if end not in byid:
                    raise ValueError(f"edge {src} -[{rel}]-> {dst} references unknown node {end}")
            if rel != "Enroll" and rel not in TECHNIQUES:
                raise ValueError(f"unknown relationship {rel!r}")
            raw_edges.append((src, dst, rel, raw))

        # Tier-0: flagged objects and everything that is (transitively) a member.
        # Their rights are the definition of domain control, never a "finding".
        tier0 = {n.id for n in nodes if n.props.get("tier0")}
        members: dict[str, list[str]] = {}
        for src, dst, rel, _ in raw_edges:
            if rel == "MemberOf":
                members.setdefault(dst, []).append(src)
        stack = list(tier0)
        while stack:
            for m in members.get(stack.pop(), ()):
                if m not in tier0:
                    tier0.add(m)
                    stack.append(m)

        edges: list[Edge] = []
        enrollments: list[tuple[str, str]] = []
        for src, dst, rel, raw in raw_edges:
            if rel == "Enroll":
                enrollments.append((src, dst))
                continue
            if not byid[dst].enabled:
                continue  # credentials of a disabled account are not usable
            builtin = raw.get("builtin", False) or (src in tier0 and rel != "MemberOf")
            cost = raw.get("cost", 0 if builtin else TECHNIQUES[rel].cost)
            edges.append(Edge(src, dst, rel, cost, fixable=not builtin and rel != "MemberOf"))

        # Derived edges: attacks that need no explicit ACL, only a property.
        # Roasting is available to any user of the account's own domain.
        domain_users = {n.id.split("@")[-1]: n.id for n in nodes if n.props.get("well_known") == "domain_users"}
        fallback = next(iter(domain_users.values()), None)
        for n in nodes:
            if n.type != "User" or not n.enabled:
                continue
            source = domain_users.get(n.id.split("@")[-1], fallback)
            if source is None:
                break
            if n.props.get("spn"):
                edges.append(Edge(source, n.id, "Kerberoast", kerberoast_cost(n.props), derived=True))
            if n.props.get("dontreqpreauth"):
                edges.append(Edge(source, n.id, "ASREPRoast", asrep_cost(n.props), derived=True))

        domains = [n.id for n in nodes if n.type == "Domain"]
        for src, tpl in enrollments:
            if byid[tpl].type == "CertTemplate" and is_esc1(byid[tpl].props):
                for d in domains:
                    edges.append(Edge(src, d, "ADCSESC1", TECHNIQUES["ADCSESC1"].cost,
                                      note=byid[tpl].short, derived=True))

        owned = [o.upper() for o in data.get("owned", [])]
        graph = cls(data.get("domain", domains[0] if domains else "UNKNOWN"), nodes, edges, owned)
        graph.source = data.get("source", "adpath JSON")
        return graph

    # --------------------------------------------------------------- queries
    def resolve(self, name: str) -> str:
        """Accept a full id ('M.CHEN@ACME.LOCAL') or a unique short name ('m.chen')."""
        key = name.upper()
        if key in self.nodes:
            return key
        matches = [n.id for n in self.nodes.values() if n.short.upper() == key]
        if len(matches) == 1:
            return matches[0]
        raise KeyError(f"no unique principal named {name!r}" + (f" (candidates: {matches})" if matches else ""))

    def targets(self) -> set[str]:
        return {n.id for n in self.nodes.values() if n.type == "Domain"}

    def tier0_users(self) -> set[str]:
        """Users that are (transitively) members of a group flagged tier0."""
        seen = {n.id for n in self.nodes.values() if n.props.get("tier0")}
        stack = list(seen)
        while stack:
            for e in self.inc[stack.pop()]:
                if e.rel == "MemberOf" and e.src not in seen:
                    seen.add(e.src)
                    stack.append(e.src)
        return {n for n in seen if self.nodes[n].type == "User"}

    def population(self) -> list[str]:
        """Enabled, non-privileged users: the accounts a phish could land on."""
        tier0 = self.tier0_users()
        return sorted(n.id for n in self.nodes.values()
                      if n.type == "User" and n.enabled and n.id not in tier0)

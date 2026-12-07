"""Path finding, exposure measurement and minimum-cut remediation planning."""
from __future__ import annotations

import heapq
import itertools
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .model import Edge, Graph

START = "__START__"
INF = float("inf")
GREEDY_LIMIT = 12

Path = list[Edge]


# ------------------------------------------------------------------ paths
def dijkstra(out: dict[str, list[Edge]], sources: set[str], targets: set[str],
             banned_edges: set[Edge] = frozenset(), banned_nodes: set[str] = frozenset()
             ) -> tuple[int, Path] | None:
    """Cheapest path from any source to any target. Ties are broken by fewer hops."""
    tick = itertools.count()
    best: dict[str, tuple[float, int]] = {}
    prev: dict[str, Edge] = {}
    heap = []
    for s in sources:
        if s not in banned_nodes:
            best[s] = (0, 0)
            heap.append((0, 0, next(tick), s))
    heapq.heapify(heap)
    while heap:
        cost, hops, _, node = heapq.heappop(heap)
        if (cost, hops) > best[node]:
            continue
        if node in targets:
            path = []
            while node not in sources:
                e = prev[node]
                path.append(e)
                node = e.src
            return cost, path[::-1]
        for e in out.get(node, ()):
            if e in banned_edges or e.dst in banned_nodes:
                continue
            cand = (cost + e.cost, hops + 1)
            if cand < best.get(e.dst, (INF, INF)):
                best[e.dst] = cand
                prev[e.dst] = e
                heapq.heappush(heap, (*cand, next(tick), e.dst))
    return None


def k_shortest(out: dict[str, list[Edge]], src: str, targets: set[str], k: int) -> list[tuple[int, Path]]:
    """Yen's algorithm: the k cheapest loopless paths, in order."""
    first = dijkstra(out, {src}, targets)
    if first is None:
        return []
    found = [first]
    candidates: list = []
    seen = {tuple(first[1])}
    tick = itertools.count()
    while len(found) < k:
        _, last = found[-1]
        last_nodes = [src] + [e.dst for e in last]
        for i in range(len(last)):
            root = last[:i]
            banned_edges = {p[i] for _, p in found if len(p) > i and p[:i] == root}
            spur = dijkstra(out, {last_nodes[i]}, targets, banned_edges, frozenset(last_nodes[:i]))
            if spur is None:
                continue
            path = root + spur[1]
            if tuple(path) in seen:
                continue
            seen.add(tuple(path))
            heapq.heappush(candidates, (sum(e.cost for e in path), len(path), next(tick), path))
        if not candidates:
            break
        cost, _, _, path = heapq.heappop(candidates)
        found.append((cost, path))
    return found


def distinct_paths(graph: Graph, owned: list[str], k: int = 3, pool: int = 30) -> list[tuple[int, Path]]:
    """Top-k attack paths that each use a substantially different route.

    A path is skipped if half or more of its abusable steps already appear in a
    shown path: that is a detour, not a new route.
    """
    out = dict(graph.out)
    out[START] = [Edge(START, o, "Owned", 0, fixable=False) for o in owned]
    shown: list[tuple[int, Path]] = []
    signatures: list[frozenset[Edge]] = []
    for cost, path in k_shortest(out, START, graph.targets(), pool):
        path = path[1:]  # drop the virtual START edge
        sig = frozenset(e for e in path if e.fixable)
        if any(len(sig & s) * 2 >= len(sig) for s in signatures):
            continue
        shown.append((cost, path))
        signatures.append(sig)
        if len(shown) == k:
            break
    return shown


# --------------------------------------------------------------- exposure
def can_reach_target(graph: Graph, banned: set[Edge] = frozenset()) -> set[str]:
    """Every node with at least one path to domain compromise."""
    seen = set(graph.targets())
    stack = list(seen)
    while stack:
        for e in graph.inc[stack.pop()]:
            if e not in banned and e.src not in seen:
                seen.add(e.src)
                stack.append(e.src)
    return seen


def exposed_users(graph: Graph, banned: set[Edge] = frozenset()) -> list[str]:
    reach = can_reach_target(graph, banned)
    return [u for u in graph.population() if u in reach]


# ------------------------------------------------------------ remediation
def min_cut(graph: Graph, sources: list[str]) -> list[Edge] | None:
    """Smallest set of fixable edges whose removal disconnects every source
    from domain compromise (Edmonds-Karp max-flow / min-cut, unit capacities).

    Returns None if some path consists only of unfixable edges.
    """
    BIG = 10 ** 9
    S, T = "__S__", "__T__"
    adj: dict[str, list[list]] = defaultdict(list)  # arc = [to, cap, rev_index, edge]

    def arc(u, v, cap, edge=None):
        adj[u].append([v, cap, len(adj[v]), edge])
        adj[v].append([u, 0, len(adj[u]) - 1, None])

    for e in graph.edges:
        arc(e.src, e.dst, 1 if e.fixable else BIG, e)
    for s in sources:
        arc(S, s, BIG)
    for t in graph.targets():
        arc(t, T, BIG)

    while True:
        parent = {S: None}
        queue = deque([S])
        while queue and T not in parent:
            u = queue.popleft()
            for i, a in enumerate(adj[u]):
                if a[1] > 0 and a[0] not in parent:
                    parent[a[0]] = (u, i)
                    queue.append(a[0])
        if T not in parent:
            break
        bottleneck, v = BIG, T
        while v != S:
            u, i = parent[v]
            bottleneck = min(bottleneck, adj[u][i][1])
            v = u
        if bottleneck >= BIG:
            return None
        v = T
        while v != S:
            u, i = parent[v]
            a = adj[u][i]
            a[1] -= bottleneck
            adj[v][a[2]][1] += bottleneck
            v = u

    reach = set(parent)
    return [a[3] for u in reach for a in adj[u]
            if a[3] is not None and a[3].fixable and a[0] not in reach]


@dataclass
class FixStep:
    edge: Edge
    exposed_after: int


def remediation_plan(graph: Graph) -> tuple[list[FixStep], bool]:
    """Min-cut fixes, ordered greedily so each step removes the most exposure.

    Returns (steps, complete). complete is False when some path cannot be cut.
    """
    users = exposed_users(graph)
    if not users:
        return [], True
    cut = min_cut(graph, users)
    if cut is None:
        return [], False
    steps, banned, remaining = [], set(), list(cut)
    if len(cut) <= GREEDY_LIMIT:
        # Exact greedy: O(cut^2) reachability passes.
        while remaining:
            scored = [(len(exposed_users(graph, banned | {e})), i, e) for i, e in enumerate(remaining)]
            after, _, best = min(scored)
            banned.add(best)
            remaining.remove(best)
            steps.append(FixStep(best, after))
        return steps, True
    # Large cuts: rank each fix by how many users depend on it alone
    # (everything else in the cut applied), then replay cumulatively. O(cut).
    cut_set = set(cut)
    alone = {e: len(exposed_users(graph, cut_set - {e})) for e in cut}
    for e in sorted(cut, key=lambda e: -alone[e]):
        banned.add(e)
        steps.append(FixStep(e, len(exposed_users(graph, banned))))
    return steps, True


# ------------------------------------------------------------ assessment
@dataclass
class Assessment:
    graph: Graph
    owned: list[str]
    paths: list[tuple[int, Path]]
    population: int
    exposed: int
    plan: list[FixStep]
    plan_complete: bool
    roastable: list[dict] = field(default_factory=list)
    esc1_templates: list[str] = field(default_factory=list)

    @property
    def compromised(self) -> bool:
        return bool(self.paths)


def rating(cost: int) -> str:
    return "Critical" if cost <= 5 else "High" if cost <= 9 else "Medium"


def assess(graph: Graph, owned: list[str], k: int = 3) -> Assessment:
    owned = [graph.resolve(o) for o in owned]
    users = exposed_users(graph)
    plan, complete = remediation_plan(graph)
    # "Privileged" = reaches the domain through its own rights, not merely by
    # being in Domain Users like everyone else.
    via_everyone = {e for e in graph.edges if e.rel == "MemberOf"
                    and graph.nodes[e.dst].props.get("well_known") == "domain_users"}
    own_reach = can_reach_target(graph, via_everyone)
    roastable = [
        {"user": e.dst, "attack": e.rel, "pwd_age_days": graph.nodes[e.dst].props.get("pwdlastset_days"),
         "leads_to_da": e.dst in own_reach}
        for e in graph.edges if e.rel in ("Kerberoast", "ASREPRoast")
    ]
    esc1 = sorted({e.note for e in graph.edges if e.rel == "ADCSESC1"})
    return Assessment(graph, owned, distinct_paths(graph, owned, k), len(graph.population()),
                      len(users), plan, complete, roastable, esc1)

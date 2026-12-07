"""Command line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .analyze import Assessment, assess, rating
from .demo import build
from .model import Graph
from .report import actions, fix_text, render
from .sharphound import import_collection, is_collection, write_zip
from .techniques import TECHNIQUES

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def print_summary(a: Assessment) -> None:
    g, n = a.graph, a.graph.nodes
    print(c(f"\n  {g.domain}", "1") + c(f"  ({len(g.nodes)} objects, {len(g.edges)} relationships, "
                                         f"from {g.source})", "2"))
    print(c("  foothold: ", "2") + ", ".join(n[o].short for o in a.owned) + "\n")
    if not a.paths:
        print(c("  No path to domain compromise from the foothold.\n", "32"))
    for i, (cost, path) in enumerate(a.paths, 1):
        r = rating(cost)
        color = "31;1" if r == "Critical" else "33;1"
        print(f"  {c(f'[{r}]', color)} path {i}: {len(actions(path))} actions, cost {cost}")
        for e in actions(path):
            t = TECHNIQUES[e.rel]
            print(f"     {c(e.rel.ljust(18), '36')} {n[e.src].short} -> {n[e.dst].short}"
                  + c(f"   {t.attack_id or ''}", "2"))
        print()
    pct = 100 * a.exposed / a.population if a.population else 0
    print(f"  Exposure: {c(f'{a.exposed}/{a.population}', '1')} standard users ({pct:.0f}%) can reach domain compromise")
    if a.plan:
        print(f"  Minimum fix set ({len(a.plan)} changes closes every path):")
        for i, s in enumerate(a.plan, 1):
            print(f"     {i}. {fix_text(a, s.edge)}" + c(f"   -> {s.exposed_after} exposed", "2"))
    elif a.exposed and not a.plan_complete:
        print(c("  Some paths use only built-in edges and cannot be cut by permission changes.", "33"))
    print()


def print_import_stats(stats: dict) -> None:
    objs = ", ".join(f"{v} {k.lower()}s" for k, v in stats["objects"].items())
    rels = ", ".join(f"{k} {v}" for k, v in stats["relationships"].items())
    print(c("\n  Imported SharpHound collection", "1"))
    print(f"     objects: {objs}")
    print(f"     relationships: {rels}")
    if stats["placeholders"]:
        print(c(f"     {stats['placeholders']} principals referenced but not collected (added as placeholders)", "2"))
    for what, n in stats["skipped"]:
        print(c(f"     skipped {n}x {what}", "2"))


def to_json(a: Assessment) -> dict:
    def edge(e):
        return {"src": e.src, "dst": e.dst, "rel": e.rel, "cost": e.cost,
                "attack_id": TECHNIQUES[e.rel].attack_id, "note": e.note}
    return {
        "domain": a.graph.domain, "owned": a.owned,
        "paths": [{"cost": cost, "rating": rating(cost), "edges": [edge(e) for e in p]} for cost, p in a.paths],
        "exposure": {"exposed": a.exposed, "population": a.population},
        "remediation": {"complete": a.plan_complete,
                        "steps": [{"edge": edge(s.edge), "action": fix_text(a, s.edge),
                                   "exposed_after": s.exposed_after} for s in a.plan]},
        "roastable": a.roastable, "esc1_templates": a.esc1_templates,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="adpath", description="Offline Active Directory attack path analyzer.")
    p.add_argument("--version", action="version", version=f"adpath {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate a fictional AD environment with planted misconfigurations")
    d.add_argument("-o", "--output", default="acme.json")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--format", choices=("native", "sharphound"), default="native",
                   help="'sharphound' writes a SharpHound CE v6 style zip")

    im = sub.add_parser("import", help="convert a SharpHound collection (zip, folder or JSON) to adpath JSON")
    im.add_argument("collection")
    im.add_argument("-o", "--output", default="environment.json")

    an = sub.add_parser("analyze", help="find attack paths and a minimum remediation plan")
    an.add_argument("graph", help="adpath JSON, or a SharpHound collection (zip, folder or JSON)")
    an.add_argument("--owned", action="append", help="compromised principal (repeatable); defaults to the file's 'owned'")
    an.add_argument("--html", help="write an HTML report here")
    an.add_argument("--json", help="write machine-readable results here")
    an.add_argument("-k", type=int, default=3, help="number of distinct paths to report (default 3)")

    args = p.parse_args(argv)
    if args.cmd == "demo":
        data = build(seed=args.seed)
        if args.format == "sharphound":
            write_zip(data, args.output)
        else:
            Path(args.output).write_text(json.dumps(data, indent=1))
        print(f"wrote {args.output}: {len(data['nodes'])} objects, {len(data['edges'])} relationships, "
              f"foothold {data['owned'][0]}")
        return 0

    if args.cmd == "import":
        try:
            data, stats = import_collection(args.collection)
        except (OSError, ValueError) as exc:
            print(f"adpath: error: {exc}", file=sys.stderr)
            return 2
        Path(args.output).write_text(json.dumps(data, indent=1))
        print_import_stats(stats)
        print(f"  wrote {args.output}\n")
        return 0

    try:
        if is_collection(args.graph):
            data, stats = import_collection(args.graph)
            print_import_stats(stats)
            graph = Graph.from_dict(data)
        else:
            graph = Graph.load(args.graph)
        owned = args.owned or graph.owned
        if not owned:
            p.error("no foothold: pass --owned USER or add an 'owned' list to the JSON")
        result = assess(graph, owned, args.k)
    except (OSError, ValueError, KeyError) as exc:
        print(f"adpath: error: {exc}", file=sys.stderr)
        return 2

    print_summary(result)
    if args.html:
        Path(args.html).write_text(render(result))
        print(f"  HTML report: {args.html}")
    if args.json:
        Path(args.json).write_text(json.dumps(to_json(result), indent=2))
        print(f"  JSON results: {args.json}")
    return 1 if result.paths else 0

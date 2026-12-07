import unittest

from adpath.analyze import assess, dijkstra, exposed_users, min_cut, remediation_plan
from adpath.demo import build
from adpath.model import Graph
from adpath.report import render

D = "LAB.LOCAL"


def g(nodes, edges, owned=()):
    return Graph.from_dict({
        "domain": D,
        "owned": list(owned),
        "nodes": [{"id": i, "type": t, "props": p} for i, t, p in nodes],
        "edges": [dict(src=s, dst=d, rel=r, **kw) for s, d, r, *rest in edges for kw in [rest[0] if rest else {}]],
    })


BASE = [
    (D, "Domain", {}),
    ("DOMAIN USERS@LAB", "Group", {"well_known": "domain_users"}),
    ("DOMAIN ADMINS@LAB", "Group", {"tier0": True}),
    ("ALICE@LAB", "User", {}),
    ("BOB@LAB", "User", {}),
    ("ADM@LAB", "User", {}),
    ("WS1", "Computer", {}),
    ("SRV1", "Computer", {}),
]
BASE_EDGES = [
    ("ALICE@LAB", "DOMAIN USERS@LAB", "MemberOf"),
    ("BOB@LAB", "DOMAIN USERS@LAB", "MemberOf"),
    ("ADM@LAB", "DOMAIN ADMINS@LAB", "MemberOf"),
    ("DOMAIN ADMINS@LAB", D, "GenericAll", {"builtin": True}),
]


class PathFinding(unittest.TestCase):
    def test_prefers_cheaper_route_over_fewer_hops(self):
        graph = g(BASE, BASE_EDGES + [
            ("ALICE@LAB", "ADM@LAB", "ForceChangePassword", {"cost": 9}),   # 1 hop, expensive
            ("ALICE@LAB", "WS1", "AdminTo"),                                  # 2 hops, cost 3
            ("WS1", "ADM@LAB", "HasSession"),
        ])
        cost, path = dijkstra(graph.out, {"ALICE@LAB"}, graph.targets())
        self.assertEqual([e.rel for e in path], ["AdminTo", "HasSession", "MemberOf", "GenericAll"])
        self.assertEqual(cost, 3)

    def test_no_path(self):
        graph = g(BASE, BASE_EDGES)
        self.assertIsNone(dijkstra(graph.out, {"ALICE@LAB"}, graph.targets()))

    def test_edges_into_disabled_accounts_are_ignored(self):
        nodes = BASE + [("OLD@LAB", "User", {"enabled": False})]
        graph = g(nodes, BASE_EDGES + [("ALICE@LAB", "OLD@LAB", "GenericAll"),
                                       ("OLD@LAB", "DOMAIN ADMINS@LAB", "MemberOf")])
        self.assertIsNone(dijkstra(graph.out, {"ALICE@LAB"}, graph.targets()))


class DerivedEdges(unittest.TestCase):
    def test_kerberoast_cost_depends_on_password_age(self):
        nodes = BASE + [("SVC_OLD@LAB", "User", {"spn": True, "pwdlastset_days": 900}),
                        ("SVC_NEW@LAB", "User", {"spn": True, "pwdlastset_days": 10})]
        graph = g(nodes, BASE_EDGES)
        costs = {e.dst: e.cost for e in graph.edges if e.rel == "Kerberoast"}
        self.assertEqual(costs, {"SVC_OLD@LAB": 3, "SVC_NEW@LAB": 6})

    def test_esc1_only_for_vulnerable_templates(self):
        nodes = BASE + [
            ("BAD", "CertTemplate", {"enrollee_supplies_subject": True, "client_auth": True}),
            ("APPROVAL", "CertTemplate", {"enrollee_supplies_subject": True, "client_auth": True,
                                          "manager_approval": True}),
            ("NOSUBJECT", "CertTemplate", {"client_auth": True}),
        ]
        graph = g(nodes, BASE_EDGES + [("BOB@LAB", t, "Enroll") for t in ("BAD", "APPROVAL", "NOSUBJECT")])
        esc1 = [e for e in graph.edges if e.rel == "ADCSESC1"]
        self.assertEqual([(e.src, e.dst, e.note) for e in esc1], [("BOB@LAB", D, "BAD")])

    def test_unknown_relationship_rejected(self):
        with self.assertRaises(ValueError):
            g(BASE, [("ALICE@LAB", "WS1", "Teleport")])


class Remediation(unittest.TestCase):
    def two_route_graph(self):
        return g(BASE, BASE_EDGES + [
            ("DOMAIN USERS@LAB", "WS1", "AdminTo"),
            ("WS1", "ADM@LAB", "HasSession"),
            ("ALICE@LAB", "SRV1", "AdminTo"),
            ("SRV1", "ADM@LAB", "HasSession"),
        ])

    def test_min_cut_finds_smallest_fix_set(self):
        graph = self.two_route_graph()
        self.assertEqual(sorted(exposed_users(graph)), ["ALICE@LAB", "BOB@LAB"])
        # Cutting WS1 and SRV1 separately takes 2 fixes; the shared ADM sessions
        # are also 2. Either way the minimum is 2 and the result must leave 0.
        cut = min_cut(graph, exposed_users(graph))
        self.assertEqual(len(cut), 2)
        self.assertEqual(exposed_users(graph, set(cut)), [])

    def test_plan_is_ordered_by_impact(self):
        steps, complete = remediation_plan(self.two_route_graph())
        self.assertTrue(complete)
        self.assertEqual([s.exposed_after for s in steps][-1], 0)
        self.assertEqual(steps[0].exposed_after, 1)  # first fix already saves Bob

    def test_uncuttable_path_reported(self):
        # Bob's only route is membership plus a built-in right: nothing fixable to cut.
        graph = g(BASE + [("NESTED", "Group", {})], BASE_EDGES + [
            ("BOB@LAB", "NESTED", "MemberOf"),
            ("NESTED", D, "DCSync", {"builtin": True}),
        ])
        steps, complete = remediation_plan(graph)
        self.assertFalse(complete)


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = Graph.from_dict(build())
        cls.result = assess(cls.graph, cls.graph.owned)

    def test_demo_finds_three_distinct_routes(self):
        finals = [p[-1].rel for _, p in self.result.paths]
        self.assertEqual(finals, ["ADCSESC1", "GenericAll", "WriteDacl"])
        self.assertEqual(self.result.paths[0][0], 5)

    def test_demo_plan_closes_every_path(self):
        self.assertEqual(self.result.exposed, self.result.population)
        self.assertEqual(len(self.result.plan), 3)
        self.assertEqual(self.result.plan[-1].exposed_after, 0)

    def test_roastable_flags(self):
        flags = {self.graph.nodes[r["user"]].short: r["leads_to_da"] for r in self.result.roastable}
        self.assertEqual(flags, {"SVC_SQL": True, "SVC_EXCH": True, "SVC_WEB": False, "LEGACY.SCANNER": False})

    def test_resolve_short_name(self):
        self.assertEqual(self.graph.resolve("m.chen"), "M.CHEN@ACME.LOCAL")

    def test_report_escapes_names(self):
        graph = g(BASE + [("<SCRIPT>@LAB", "User", {})], BASE_EDGES + [
            ("<SCRIPT>@LAB", "WS1", "AdminTo"), ("WS1", "ADM@LAB", "HasSession")])
        html = render(assess(graph, ["<SCRIPT>@LAB"]))
        self.assertNotIn("<SCRIPT>", html)
        self.assertIn("&lt;SCRIPT&gt;", html)


if __name__ == "__main__":
    unittest.main()

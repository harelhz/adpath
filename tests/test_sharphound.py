import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from adpath import analyze
from adpath.analyze import assess
from adpath.demo import build
from adpath.model import Graph
from adpath.sharphound import import_collection, is_collection, write_zip

NOW = 1_780_000_000
DOM = "S-1-5-21-111-222-333"


def sid(rid):
    return f"{DOM}-{rid}"


def collection(tmp: Path, files: dict, bom=False) -> Path:
    """Write SharpHound-style files into a zip, as SharpHound does."""
    path = tmp / "collection.zip"
    with zipfile.ZipFile(path, "w") as z:
        for kind, data in files.items():
            body = json.dumps({"data": data, "meta": {"type": kind, "count": len(data), "version": 6}})
            z.writestr(f"20261207_{kind}.json", ("﻿" if bom else "") + body)
    return path


def user(rid, name, **props):
    return {"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": [],
            "Properties": {"name": f"{name}@LAB.LOCAL", "domain": "LAB.LOCAL", "enabled": True, **props}}


def group(rid, name, members=(), aces=(), **props):
    return {"ObjectIdentifier": sid(rid), "Aces": list(aces),
            "Members": [{"ObjectIdentifier": sid(m), "ObjectType": "User"} for m in members],
            "Properties": {"name": f"{name}@LAB.LOCAL", "domain": "LAB.LOCAL", **props}}


def ace(principal, right, ptype="User"):
    return {"PrincipalSID": principal, "PrincipalType": ptype, "RightName": right, "IsInherited": False}


DOMAIN = {"ObjectIdentifier": DOM, "Properties": {"name": "LAB.LOCAL", "domain": "LAB.LOCAL"},
          "Aces": [ace(sid(512), "GenericAll", "Group")]}
BASE_GROUPS = [group(512, "DOMAIN ADMINS", members=[1000]), group(513, "DOMAIN USERS")]


class Importer(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def analyze(self, files, owned="ALICE", **kw):
        data, stats = import_collection(collection(self.tmp, files, **kw), now=NOW)
        graph = Graph.from_dict(data)
        return graph, assess(graph, [owned]), stats

    def test_dcsync_requires_both_replication_rights(self):
        dom = {**DOMAIN, "Aces": DOMAIN["Aces"] + [ace(sid(1001), "GetChanges"), ace(sid(1001), "GetChangesAll"),
                                                   ace(sid(1002), "GetChanges")]}
        files = {"domains": [dom], "groups": BASE_GROUPS,
                 "users": [user(1000, "ADM"), user(1001, "SYNC"), user(1002, "HALF"),
                           {**user(1003, "ALICE"), "Aces": []}]}
        graph, _, _ = self.analyze(files)
        dcsync = {graph.nodes[e.src].short for e in graph.edges if e.rel == "DCSync"}
        self.assertEqual(dcsync, {"SYNC"})

    def test_authenticated_users_esc1_and_well_known_placeholder(self):
        # Very common in real networks: an ESC1 template enrollable by Authenticated Users.
        tpl = {"ObjectIdentifier": "TPL-GUID-1", "Aces": [ace("LAB.LOCAL-S-1-5-11", "Enroll", "Group")],
               "Properties": {"name": "VULN@LAB.LOCAL", "enrolleesuppliessubject": True,
                              "authenticationenabled": True, "requiresmanagerapproval": False,
                              "authorizedsignatures": 0}}
        ca = {"ObjectIdentifier": "CA-1", "Properties": {"name": "CA@LAB.LOCAL"},
              "EnabledCertTemplates": [{"ObjectIdentifier": "TPL-GUID-1", "ObjectType": "CertTemplate"}]}
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS, "users": [user(1000, "ADM"), user(1003, "ALICE")],
                 "certtemplates": [tpl], "enterprisecas": [ca]}
        graph, result, _ = self.analyze(files)
        self.assertIn("AUTHENTICATED USERS@LAB.LOCAL", graph.nodes)
        rels = [e.rel for e in result.paths[0][1] if e.fixable]
        self.assertEqual(rels, ["ADCSESC1"])

    def test_unpublished_template_is_not_exploitable(self):
        tpl = {"ObjectIdentifier": "TPL-GUID-1", "Aces": [ace(sid(513), "Enroll", "Group")],
               "Properties": {"name": "VULN@LAB.LOCAL", "enrolleesuppliessubject": True,
                              "authenticationenabled": True}}
        ca = {"ObjectIdentifier": "CA-1", "Properties": {"name": "CA@LAB.LOCAL"}, "EnabledCertTemplates": []}
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS, "users": [user(1000, "ADM"), user(1003, "ALICE")],
                 "certtemplates": [tpl], "enterprisecas": [ca]}
        _, result, _ = self.analyze(files)
        self.assertEqual(result.paths, [])

    def test_machine_account_quota_and_rbcd(self):
        # Domain Users can create a computer (MAQ=10); Domain Computers may write RBCD on a server
        # where a Domain Admin is logged on.
        dom = {**DOMAIN, "Properties": {**DOMAIN["Properties"], "machineaccountquota": 10}}
        srv = {"ObjectIdentifier": sid(2000), "PrimaryGroupSID": sid(515),
               "Properties": {"name": "SRV.LAB.LOCAL", "enabled": True},
               "Aces": [ace(sid(515), "AddAllowedToAct", "Group")],
               "LocalAdmins": {"Results": [], "Collected": True},
               "Sessions": {"Results": [{"UserSID": sid(1000), "ComputerSID": sid(2000)}], "Collected": True}}
        files = {"domains": [dom], "groups": BASE_GROUPS, "users": [user(1000, "ADM"), user(1003, "ALICE")],
                 "computers": [srv]}
        _, result, _ = self.analyze(files)
        rels = [e.rel for e in result.paths[0][1] if e.fixable]
        self.assertEqual(rels, ["AddComputer", "AddAllowedToAct", "HasSession"])

    def test_legacy_v4_lists_bom_and_filetime(self):
        # BloodHound 4.x: LocalAdmins/Sessions are plain lists; files may carry a UTF-8 BOM;
        # pwdlastset may be a Windows FILETIME.
        filetime = int((NOW - 800 * 86400 + 11644473600) * 1e7)
        ws = {"ObjectIdentifier": sid(2001), "PrimaryGroupSID": sid(515), "Aces": [],
              "Properties": {"name": "WS1.LAB.LOCAL", "enabled": True},
              "LocalAdmins": [{"MemberId": sid(513), "MemberType": "Group"}],
              "Sessions": [{"UserId": sid(1000), "ComputerId": sid(2001)}]}
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS, "computers": [ws],
                 "users": [user(1000, "ADM"), user(1003, "ALICE"),
                           user(1004, "SVC", hasspn=True, pwdlastset=filetime)]}
        graph, result, _ = self.analyze(files, bom=True)
        self.assertEqual([e.rel for e in result.paths[0][1] if e.fixable], ["AdminTo", "HasSession"])
        self.assertEqual(graph.nodes["SVC@LAB.LOCAL"].props["pwdlastset_days"], 800)

    def test_krbtgt_and_disabled_are_not_roastable(self):
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS,
                 "users": [user(1000, "ADM"), user(1003, "ALICE"), user(502, "KRBTGT", hasspn=True),
                           user(1005, "OLD", hasspn=True, enabled=False)]}
        graph, _, _ = self.analyze(files)
        self.assertFalse([e for e in graph.edges if e.rel == "Kerberoast"])

    def test_tier0_rights_are_not_findings(self):
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS, "users": [user(1000, "ADM"), user(1003, "ALICE")]}
        graph, _, _ = self.analyze(files)
        da_edge = next(e for e in graph.edges if e.src == "DOMAIN ADMINS@LAB.LOCAL")
        self.assertFalse(da_edge.fixable)
        self.assertEqual(da_edge.cost, 0)

    def test_unsupported_rights_are_reported(self):
        files = {"domains": [DOMAIN], "groups": BASE_GROUPS,
                 "users": [user(1000, "ADM"), {**user(1003, "ALICE"), "Aces": [ace(sid(1000), "WriteGPLink")]}],
                 "gpos": [{"ObjectIdentifier": "GPO-1", "Properties": {}}]}
        _, _, stats = self.analyze(files)
        skipped = dict(stats["skipped"])
        self.assertEqual(skipped["WriteGPLink on User"], 1)
        self.assertIn("gpos (GPO/OU abuse not modelled)", skipped)

    def test_rejects_non_sharphound_input(self):
        path = self.tmp / "x.json"
        path.write_text(json.dumps({"hello": 1}))
        with self.assertRaises(ValueError):
            import_collection(path)


class RoundTrip(unittest.TestCase):
    """Export the demo to SharpHound format, import it back: analysis must be identical."""

    @staticmethod
    def summary(graph):
        r = assess(graph, ["M.CHEN"])
        n = graph.nodes
        return ([(c, [(e.rel, n[e.src].short, n[e.dst].short) for e in p if e.fixable]) for c, p in r.paths],
                r.population, r.exposed,
                [(s.edge.rel, n[s.edge.src].short, n[s.edge.dst].short, s.exposed_after) for s in r.plan])

    def test_round_trip(self):
        native = build()
        with tempfile.TemporaryDirectory() as tmp:
            z = Path(tmp) / "acme.zip"
            write_zip(native, z, now=NOW)
            self.assertTrue(is_collection(z))
            data, _ = import_collection(z, now=NOW)
        self.assertEqual(self.summary(Graph.from_dict(native)), self.summary(Graph.from_dict(data)))

    def test_large_cut_ordering_matches_greedy_result(self):
        graph = Graph.from_dict(build())
        with mock.patch.object(analyze, "GREEDY_LIMIT", 0):
            steps, complete = analyze.remediation_plan(graph)
        self.assertTrue(complete)
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[-1].exposed_after, 0)


if __name__ == "__main__":
    unittest.main()

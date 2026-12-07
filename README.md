# adpath

**Active Directory attack path analyzer that also calculates the *smallest* set of fixes that closes every path.**

Point it at a SharpHound collection and a compromised account. adpath finds the cheapest routes to domain
compromise, maps every step to MITRE ATT&CK, and then uses **max-flow / min-cut** to compute the minimal set
of changes that cuts off *every* standard user from Domain Admin.

Pure Python, zero dependencies, offline, single-file HTML report. 20,000-user domains analyze in under a second.

![adpath HTML report: summary metrics and the fastest attack route, each step mapped to MITRE ATT&CK with abuse, detection and fix](docs/report-overview.png)

```text
$ adpath analyze 20261207_BloodHound.zip --owned m.chen --html report.html

  Imported SharpHound collection
     objects: 1 domains, 231 users, 13 groups, 66 computers, 2 certtemplates

  [Critical] path 1: 4 actions, cost 5
     AdminTo            DOMAIN USERS -> WS-MKT-007   T1021.002
     HasSession         WS-MKT-007 -> T.NGUYEN   T1003.001
     AddMember          HELPDESK -> IT-SUPPORT   T1098.007
     ADCSESC1           IT-SUPPORT -> ACME.LOCAL   T1649
  ...
  Exposure: 217/217 standard users (100%) can reach domain compromise
  Minimum fix set (3 changes closes every path):
     1. Fix template WEBSERVER-LEGACY: turn off 'Supply in the request' or remove IT-SUPPORT's Enroll right   -> 217 exposed
     2. Remove the WriteDacl permission that EXCHANGE WINDOWS PERMISSIONS holds on ACME.LOCAL   -> 217 exposed
     3. Stop R.KOWALSKI.ADM logging on to SRV-SQL01 (admin tiering); add R.KOWALSKI.ADM to Protected Users   -> 0 exposed
```

## Why min-cut matters

Look at the exposure column above. The three routes back each other up, so **fixing one or two of them
protects nobody**. A typical findings list would have the team fix the "critical" ADCS issue first, report
progress, and still leave all 217 users one phish away from Domain Admin.

Attack-path tools answer *"how do I get to DA?"* adpath also answers the defender's question: *"what is the
least we can change so that nobody can?"*, and it's provably minimal.

![adpath remediation plan: three fixes from the minimum cut, where exposure stays at 217 of 217 users until the last one is applied](docs/report-remediation.png)

## Quick start

```bash
git clone https://github.com/harelhz/adpath && cd adpath

# Analyze a real SharpHound collection (zip, folder of JSON, or a single file)
python3 -m adpath analyze 20261207_BloodHound.zip --owned jdoe --html report.html

# Or try it with the bundled fictional environment
python3 -m adpath analyze examples/acme_sharphound.zip --owned m.chen --html report.html

python3 -m unittest discover -s tests      # 25 tests
```

Other commands:

```bash
python3 -m adpath import collection.zip -o env.json        # convert once, analyze many times
python3 -m adpath demo --format sharphound -o lab.zip      # generate a synthetic SharpHound collection
```

`analyze` exits with code `1` when any path to domain compromise exists, so it can gate a CI job.

## What it understands

| Source | Becomes |
|---|---|
| Group `Members`, `PrimaryGroupSID` | `MemberOf` (including implicit Authenticated Users / Everyone) |
| Computer `LocalAdmins`, `Sessions`, `PrivilegedSessions`, `RegistrySessions` | `AdminTo`, `HasSession` |
| ACEs: `GenericAll` `GenericWrite` `WriteDacl` `WriteOwner` `Owns` `ForceChangePassword` `AddMember` `AddSelf` `AllExtendedRights` | Object takeover edges, interpreted per target type |
| ACEs: `AddKeyCredentialLink`, `WriteSPN` | Shadow credentials, targeted Kerberoasting |
| ACEs: `ReadLAPSPassword`, `SyncLAPSPassword`, `ReadGMSAPassword` | Credential reads |
| `AllowedToDelegate`, `AllowedToAct`, ACE `AddAllowedToAct` | Constrained delegation and RBCD |
| Domain ACEs `GetChanges` + `GetChangesAll` | `DCSync` (only when one principal holds *both*) |
| `machineaccountquota > 0` | Any user can become Domain Computers |
| `hasspn`, `dontreqpreauth`, `pwdlastset` | Kerberoasting / AS-REP roasting, cheaper when the password is old |
| Cert templates + Enterprise CA `EnabledCertTemplates` | ADCS ESC1 (published templates only) |
| DCs (`IsDC` / primary group 516) | Control of the domain |

It reads BloodHound CE (v5/v6) and legacy BloodHound 4.x formats: UTF-8 BOMs, plain-list or `Results`
wrappers, epoch or FILETIME timestamps. Principals that are referenced but were not collected become named
placeholders (e.g. `AUTHENTICATED USERS@LAB.LOCAL`). Anything it can't model, such as GPO and OU abuse, is
**counted and reported, never silently dropped**.

Tier-0 is detected from well-known RIDs and SIDs (Domain/Enterprise/Schema/Key Admins, DCs, builtin
Administrators and Operators) plus `highvalue` / tier-zero tags. Rights *held by* tier-0 are treated as how
the domain works, not as findings, so the remediation plan never suggests "remove Domain Admins' rights on
the domain".

## How it works

| Stage | Algorithm | Why |
|---|---|---|
| Model | Directed graph: `A → B` means control of A gives control of B | One uniform model for every technique |
| Attack paths | Dijkstra + Yen's k-shortest paths with a route-diversity filter | The *cheapest* route, plus genuinely different alternatives instead of detours |
| Exposure | Reverse reachability from the domain | What share of ordinary users can reach DA |
| Remediation | Edmonds-Karp max-flow / min-cut, unit capacity per fixable edge | Smallest change set that disconnects every user from DA |
| Ordering | Greedy by users protected (linear ranking for large cuts) | Which fixes matter first, and when routes are redundant |

Each edge has a cost for operator effort and detection risk (`adpath/techniques.py`). Every technique
includes **abuse**, **detection** (Windows event IDs) and **remediation** text, so the same report serves the
red team and the blue team.

## Testing

- Unit tests for path finding, derived attacks, tier-0 handling and min-cut correctness.
- Importer tests for real-world collection quirks: DCSync rights pairs, ESC1 via Authenticated Users,
  unpublished templates, MachineAccountQuota → RBCD chains, legacy v4 lists, BOMs and FILETIMEs, krbtgt.
- **Round-trip test:** the demo environment is exported as a SharpHound CE collection, re-imported, and must
  produce *identical* paths, exposure and remediation plan.

## Roadmap

- [ ] More ADCS escalations (ESC3, ESC4, ESC8) and GPO abuse
- [ ] "What-if" mode: apply proposed changes and diff the exposure
- [ ] Weighted min-cut using an estimated cost per fix
- [ ] Cross-domain trusts

## Ethics

Built for authorized assessments, lab work and defensive review. The bundled environment is entirely
fictional.

## License

MIT

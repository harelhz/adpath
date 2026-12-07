"""Knowledge base: every relationship the engine can traverse.

`cost` is an operator-effort / detection-risk score: lower means easier and
quieter. Path cost is the sum of its edge costs, so the "shortest" path is the
one a careful red team would actually choose.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Technique:
    title: str
    cost: int
    attack_id: str | None
    attack_name: str | None
    abuse: str
    detect: str
    action: Callable[[str, str, str], str]  # (src, dst, note) -> remediation sentence


def _ace(rel: str) -> Callable[[str, str, str], str]:
    return lambda s, d, n: f"Remove the {rel} permission that {s} holds on {d}"


TECHNIQUES: dict[str, Technique] = {
    "MemberOf": Technique(
        "Group membership", 0, None, None,
        "Inherited: a member receives every right granted to the group.",
        "n/a",
        lambda s, d, n: f"Remove {s} from {d}",
    ),
    "AdminTo": Technique(
        "Local administrator", 1, "T1021.002", "SMB/Windows Admin Shares",
        "Authenticate to the host as a local administrator (e.g. Impacket wmiexec, PowerShell Remoting).",
        "4624 logon type 3 from an unusual source, followed by 7045 service install or WMI process creation.",
        lambda s, d, n: f"Remove {s} from the local Administrators group on {d} (deploy LAPS)",
    ),
    "HasSession": Technique(
        "Logged-on credentials", 2, "T1003.001", "OS Credential Dumping: LSASS Memory",
        "With admin on the host, extract the logged-on user's credential material from LSASS.",
        "Sysmon event 10 (process access) targeting lsass.exe; EDR credential-theft alerts.",
        lambda s, d, n: f"Stop {d} logging on to {s} (admin tiering); add {d} to Protected Users",
    ),
    "GenericAll": Technique(
        "Full control", 1, "T1098", "Account Manipulation",
        "Full control of the object: reset its password, add shadow credentials, or change membership.",
        "5136 directory-object modification on sensitive attributes; 4724 reset by an unexpected principal.",
        _ace("GenericAll"),
    ),
    "GenericWrite": Technique(
        "Write attributes", 2, "T1098", "Account Manipulation",
        "Write msDS-KeyCredentialLink (shadow credentials) or set an SPN for targeted Kerberoasting.",
        "5136 changes to msDS-KeyCredentialLink or servicePrincipalName.",
        _ace("GenericWrite"),
    ),
    "ForceChangePassword": Technique(
        "Password reset", 2, "T1098", "Account Manipulation",
        "Reset the target's password without knowing it (noisy: the real user gets locked out).",
        "4724 password reset performed by a non-helpdesk principal.",
        _ace("ForceChangePassword"),
    ),
    "AddMember": Technique(
        "Add group member", 1, "T1098.007", "Additional Local or Domain Groups",
        "Add an account you control to the group, inheriting its rights.",
        "4728 / 4732 / 4756 member added to a security-enabled group.",
        _ace("AddMember"),
    ),
    "WriteDacl": Technique(
        "Modify permissions", 2, "T1098", "Account Manipulation",
        "Grant yourself any right on the object (e.g. DCSync replication rights on the domain).",
        "5136 nTSecurityDescriptor change on the object.",
        _ace("WriteDacl"),
    ),
    "WriteOwner": Technique(
        "Take ownership", 3, "T1098", "Account Manipulation",
        "Become the object's owner, then rewrite its DACL.",
        "5136 owner change on the object.",
        _ace("WriteOwner"),
    ),
    "DCSync": Technique(
        "Directory replication", 1, "T1003.006", "OS Credential Dumping: DCSync",
        "Request password hashes for any account through directory replication.",
        "4662 with replication GUIDs from a non-DC account; DRSUAPI traffic from a workstation.",
        lambda s, d, n: f"Revoke replication (DCSync) rights from {s}",
    ),
    "DomainController": Technique(
        "Domain controller", 0, "T1003.003", "OS Credential Dumping: NTDS",
        "Administrative control of a DC is control of the domain (NTDS.dit, DCSync).",
        "Any interactive or remote admin logon to a DC by a non-tier-0 account.",
        lambda s, d, n: f"Restrict administration of {s} to tier-0 accounts",
    ),
    "Kerberoast": Technique(
        "Kerberoasting", 3, "T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting",
        "Any domain user can request a service ticket for the SPN and crack it offline.",
        "4769 requests with RC4 encryption (0x17), or a burst of SPN requests from one account.",
        lambda s, d, n: f"Rotate {d}'s password to 25+ random characters or convert it to a gMSA",
    ),
    "ASREPRoast": Technique(
        "AS-REP roasting", 3, "T1558.004", "Steal or Forge Kerberos Tickets: AS-REP Roasting",
        "Pre-authentication is disabled, so an AS-REP can be requested and cracked offline.",
        "4768 with pre-authentication type 0.",
        lambda s, d, n: f"Enable Kerberos pre-authentication on {d}",
    ),
    "Owns": Technique(
        "Object owner", 2, "T1098", "Account Manipulation",
        "As the object's owner, rewrite its DACL to grant yourself full control.",
        "5136 nTSecurityDescriptor change on the object.",
        lambda s, d, n: f"Change the owner of {d} from {s} to Domain Admins",
    ),
    "AddKeyCredentialLink": Technique(
        "Shadow credentials", 1, "T1098", "Account Manipulation",
        "Add a key to msDS-KeyCredentialLink and authenticate as the target with PKINIT (e.g. Certipy shadow).",
        "5136 change to msDS-KeyCredentialLink; 4768 PKINIT logon for an account that never used certificates.",
        _ace("AddKeyCredentialLink"),
    ),
    "WriteSPN": Technique(
        "Targeted Kerberoasting", 3, "T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting",
        "Set an SPN on the target, request a service ticket for it and crack it offline.",
        "5136 servicePrincipalName change followed by a 4769 request for that SPN.",
        _ace("WriteSPN"),
    ),
    "ReadLAPSPassword": Technique(
        "Read LAPS password", 1, None, None,
        "Read the computer's managed local administrator password and log on as local admin.",
        "4662 read of ms-Mcs-AdmPwd / msLAPS-Password by an unexpected principal (needs a SACL).",
        lambda s, d, n: f"Remove {s}'s right to read the LAPS password of {d}",
    ),
    "ReadGMSAPassword": Technique(
        "Read gMSA password", 1, None, None,
        "Retrieve the group-managed service account's password blob and use its NT hash.",
        "4662 read of msDS-ManagedPassword by an unexpected principal.",
        lambda s, d, n: f"Remove {s} from PrincipalsAllowedToRetrieveManagedPassword on {d}",
    ),
    "AllowedToDelegate": Technique(
        "Constrained delegation", 2, "T1558", "Steal or Forge Kerberos Tickets",
        "Use S4U2self / S4U2proxy to get a ticket to the target as any user, including an administrator.",
        "4769 with S4U transited services to sensitive hosts.",
        lambda s, d, n: f"Remove {d} from {s}'s constrained delegation targets; mark admins 'sensitive and cannot be delegated'",
    ),
    "AllowedToAct": Technique(
        "Resource-based delegation", 2, "T1558", "Steal or Forge Kerberos Tickets",
        "The target trusts this principal for RBCD: impersonate an administrator to it with S4U.",
        "4769 S4U2proxy requests to the host from the trusted account.",
        lambda s, d, n: f"Remove {s} from msDS-AllowedToActOnBehalfOfOtherIdentity on {d}",
    ),
    "AddAllowedToAct": Technique(
        "Configure RBCD", 3, "T1558", "Steal or Forge Kerberos Tickets",
        "Write msDS-AllowedToActOnBehalfOfOtherIdentity to trust an account you control, then impersonate "
        "an administrator with S4U.",
        "5136 change to msDS-AllowedToActOnBehalfOfOtherIdentity.",
        _ace("AddAllowedToAct"),
    ),
    "AddComputer": Technique(
        "Create machine account", 1, "T1136.002", "Create Account: Domain Account",
        "ms-DS-MachineAccountQuota lets any user create a computer account, which inherits Domain Computers' rights.",
        "4741 computer account created by a non-administrative user.",
        lambda s, d, n: "Set ms-DS-MachineAccountQuota to 0 and delegate domain joins to a dedicated group",
    ),
    "ADCSESC1": Technique(
        "ADCS ESC1", 1, "T1649", "Steal or Forge Authentication Certificates",
        "Enroll in a template that lets the requester choose the subject, request a certificate "
        "as a Domain Admin, then authenticate with PKINIT.",
        "4887 certificate issued where the requester differs from the certificate subject.",
        lambda s, d, n: f"Fix template {n}: turn off 'Supply in the request' or remove {s}'s Enroll right",
    ),
}


def kerberoast_cost(props: dict) -> int:
    """Old passwords crack far more often than recently rotated ones."""
    return 3 if props.get("pwdlastset_days", 0) >= 365 else 6


def asrep_cost(props: dict) -> int:
    return 3 if props.get("pwdlastset_days", 0) >= 365 else 5


def is_esc1(props: dict) -> bool:
    return (
        props.get("enrollee_supplies_subject", False)
        and props.get("client_auth", False)
        and not props.get("manager_approval", False)
        and not props.get("authorized_signatures", 0)
        and props.get("enabled", True)
    )

"""Stage 3: Audit-Checks gegen den Pearson-Lab-Tenant. Nur GET, nur nötige Felder."""
import os, json, requests
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

load_dotenv(".env")
GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph selbst
_cred = ClientSecretCredential(os.environ["PEARSON_TENANT_ID"],
                               os.environ["PEARSON_CLIENT_ID"],
                               os.environ["PEARSON_CLIENT_SECRET"])

# Legacy-Protokolle können kein MFA -> müssen blockiert sein
LEGACY_TYPES = {"exchangeActiveSync", "other"}
MODERN_CLIENTS = {"Browser", "Mobile Apps and Desktop clients", "Unknown"}  # Unknown = kein Legacy-Beleg
# Graph-App-Rechte, mit denen ein Service Principal den Tenant übernehmen kann
DANGEROUS = {"RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
             "Application.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
             "Group.ReadWrite.All", "GroupMember.ReadWrite.All",
             "Policy.ReadWrite.ConditionalAccess", "UserAuthenticationMethod.ReadWrite.All",
             "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Sites.ReadWrite.All"}


def _get(path, params=None):
    tok = _cred.get_token("https://graph.microsoft.com/.default").token
    url = path if path.startswith("http") else GRAPH + path
    r = requests.get(url, headers={"Authorization": f"Bearer {tok}"}, params=params, timeout=60)
    r.raise_for_status()
    return r.json()


def _get_all(path, params=None):
    data = _get(path, params)
    items = data.get("value", [])
    while "@odata.nextLink" in data:
        data = _get(data["@odata.nextLink"])
        items += data.get("value", [])
    return items


@lru_cache
def _role_names():
    return {t["id"]: t["displayName"] for t in _get_all("/directoryRoleTemplates")}


@lru_cache
def eligible():
    """PIM-eligible Rollen (in /directoryRoles unsichtbar)."""
    names, out = _role_names(), []
    for e in _get_all("/roleManagement/directory/roleEligibilityScheduleInstances"):
        o = _get(f"/directoryObjects/{e['principalId']}")
        out.append({"principalId": e["principalId"],
                    "type": o.get("@odata.type", "").split(".")[-1],
                    "name": o.get("displayName"),
                    "upn": o.get("userPrincipalName"),
                    "role": names.get(e["roleDefinitionId"], e["roleDefinitionId"])})
    return out


def check_legacy_auth(days=7):
    sd = _get("/policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled", False)
    blocking = []
    for p in _get_all("/identity/conditionalAccess/policies"):
        c, g = p.get("conditions") or {}, p.get("grantControls") or {}
        if (p.get("state") == "enabled"
                and LEGACY_TYPES & set(c.get("clientAppTypes") or [])
                and "block" in (g.get("builtInControls") or [])):
            blocking.append({"policy": p["displayName"],
                             "includeUsers": (c.get("users") or {}).get("includeUsers")})
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    signins = _get("/auditLogs/signIns",
                   {"$filter": f"createdDateTime ge {since}", "$top": "500"}).get("value", [])
    legacy = {}
    for s in signins:
        app = s.get("clientAppUsed") or ""
        if app and app not in MODERN_CLIENTS:
            legacy.setdefault(s.get("userPrincipalName"), set()).add(app)
    allowed = not sd and not blocking
    return {"check": "legacy_authentication",
            "severity": "hoch" if allowed else "ok",
            "security_defaults": sd,
            "blocking_ca_policies": blocking,
            "legacy_allowed": allowed,
            "signins_checked": len(signins), "days": days,
            "legacy_signins": [{"user": u, "clients": sorted(a)} for u, a in legacy.items()]}


def check_admins_without_mfa():
    regs = {r["id"]: r for r in _get_all("/reports/authenticationMethods/userRegistrationDetails")}
    elig = {}
    for e in eligible():
        if e["type"] == "user":
            elig.setdefault(e["principalId"], []).append(e["role"])
    admins = [r for uid, r in regs.items() if r.get("isAdmin") or uid in elig]
    findings = [{"user": a["userPrincipalName"], "name": a.get("userDisplayName"),
                 "methods": a.get("methodsRegistered", []),
                 "pim_eligible_roles": elig.get(a["id"], [])}
                for a in admins if not a.get("isMfaRegistered")]
    return {"check": "admins_without_mfa",
            "severity": "hoch" if findings else "ok",
            "admins_checked": len(admins),
            "pim_eligible_users": len(elig),
            "findings": findings}


def check_powerful_service_principals():
    findings = []
    for role in _get_all("/directoryRoles"):
        for m in _get_all(f"/directoryRoles/{role['id']}/members"):
            if m.get("@odata.type") == "#microsoft.graph.servicePrincipal":
                findings.append({"sp": m.get("displayName"), "kind": "admin_role_active",
                                 "detail": role["displayName"]})
    for e in eligible():
        if e["type"] == "servicePrincipal":
            findings.append({"sp": e["name"], "kind": "admin_role_eligible", "detail": e["role"]})
    graph_sp = _get_all("/servicePrincipals", {"$filter": f"appId eq '{GRAPH_APP_ID}'"})[0]
    values = {r["id"]: r["value"] for r in graph_sp.get("appRoles", [])}
    for a in _get_all(f"/servicePrincipals/{graph_sp['id']}/appRoleAssignedTo"):
        perm = values.get(a["appRoleId"], "")
        if a.get("principalType") == "ServicePrincipal" and perm in DANGEROUS:
            findings.append({"sp": a.get("principalDisplayName"), "kind": "graph_app_permission",
                             "detail": perm})
    return {"check": "powerful_service_principals",
            "severity": "hoch" if findings else "ok",
            "findings": findings}


CHECKS = (check_legacy_auth, check_admins_without_mfa, check_powerful_service_principals)


def run_all():
    report = {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "tenant": "Pearson-Lab (Contoso)", "checks": []}
    for fn in CHECKS:
        try:
            report["checks"].append(fn())
        except requests.HTTPError as e:
            report["checks"].append({"check": fn.__name__,
                                     "error": f"{e.response.status_code} {e.response.text[:200]}"})
    return report


if __name__ == "__main__":
    r = run_all()
    os.makedirs("reports/raw", exist_ok=True)
    with open("reports/raw/checks.json", "w") as f:
        json.dump(r, f, indent=2, ensure_ascii=False)
    print(json.dumps(r, indent=2, ensure_ascii=False))

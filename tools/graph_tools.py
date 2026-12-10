"""Graph-Tools: lesen Benutzer, Rollen und CA-Policies aus dem Lab-Tenant (nur GET)."""
import os
import requests
from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

load_dotenv()
GRAPH = "https://graph.microsoft.com/v1.0"
_cred = ClientSecretCredential(
    os.environ["PEARSON_TENANT_ID"],
    os.environ["PEARSON_CLIENT_ID"],
    os.environ["PEARSON_CLIENT_SECRET"],
)


def _get_all(path, params=None):
    """GET an Graph, folgt @odata.nextLink, bis alle Seiten geholt sind."""
    token = _cred.get_token("https://graph.microsoft.com/.default").token
    headers = {"Authorization": f"Bearer {token}"}
    url, items = f"{GRAPH}{path}", []
    while url:
        r = requests.get(url, headers=headers, params=params, timeout=30)
        r.raise_for_status()
        data = r.json()
        items.extend(data.get("value", []))
        url, params = data.get("@odata.nextLink"), None
    return items


def list_users():
    """Alle Benutzer, nur 4 Felder."""
    users = _get_all("/users", {
        "$select": "displayName,userPrincipalName,accountEnabled,userType",
        "$top": "999"})
    return [{"name": u["displayName"], "upn": u["userPrincipalName"],
             "enabled": u["accountEnabled"], "type": u.get("userType")}
            for u in users]


def get_role_members(role_name=None):
    """Aktive Admin-Rollen mit Mitgliedern; optional nur eine Rolle."""
    roles = _get_all("/directoryRoles", {"$select": "id,displayName"})
    result = []
    for role in roles:
        if role_name and role["displayName"].lower() != role_name.lower():
            continue
        members = _get_all(f"/directoryRoles/{role['id']}/members",
                           {"$select": "displayName,userPrincipalName"})
        result.append({"role": role["displayName"], "members": [
            {"name": m.get("displayName"), "upn": m.get("userPrincipalName"),
             "kind": m.get("@odata.type", "").split(".")[-1]}
            for m in members]})
    return result


def list_ca_policies():
    """Conditional-Access-Policies, nur die für ein Audit wichtigen Felder."""
    out = []
    for p in _get_all("/identity/conditionalAccess/policies"):
        c = p.get("conditions") or {}
        u = c.get("users") or {}
        out.append({
            "name": p["displayName"],
            "state": p["state"],
            "include_users": u.get("includeUsers"),
            "exclude_users": u.get("excludeUsers"),
            "include_roles": u.get("includeRoles"),
            "apps": (c.get("applications") or {}).get("includeApplications"),
            "client_app_types": c.get("clientAppTypes"),
            "grant": (p.get("grantControls") or {}).get("builtInControls"),
        })
    return out


if __name__ == "__main__":
    import json
    print("Benutzer:", len(list_users()))
    print(json.dumps(get_role_members("Global Administrator"), indent=2, ensure_ascii=False))
    print("CA-Policies:", json.dumps(list_ca_policies(), indent=2, ensure_ascii=False))
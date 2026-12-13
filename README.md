# Chat with Your Entra

KI-Agent, der die Konfiguration eines Microsoft-Entra-ID-Tenants live über Microsoft Graph liest, Risiken findet und erklärt, warum sie ein Risiko sind und wie man sie behebt. Getestet gegen die absichtlich verwundbare Umgebung [EntraGoat](https://github.com/Semperis/EntraGoat).

Cybersteps, Modul 3, Projekt 3 (Einzelprojekt) · Autor: Alperen Manan

## Ergebnis

- Live-Abfragen per Function Calling, z. B. „Who are the Global Admins?“
- 4 Audit-Checks: Legacy Authentication, Admins ohne MFA (inkl. PIM-eligible), Service Principals mit gefährlichen Rechten, Eskalationspfade über App-Besitz und Credentials
- Audit-Report gegen EntraGoat: beide Szenarien (S1 „Misowned and Dangerous“, S2 „Graph Me the Crown (and Roles)“) gefunden → [`reports/audit-report-entragoat.md`](reports/audit-report-entragoat.md)
- Reflexion: [`docs/reflexion.md`](docs/reflexion.md) · Checkliste: [`docs/audit-checklist.md`](docs/audit-checklist.md)

## Architektur

```
 Cybersteps-Tenant (Gehirn)      Lokale VM (Brücke)             Pearson-Lab-Tenant (Ziel)
 Azure AI Foundry          <-3-  Python-Skript          -1->  App chatentra-audit-reader
 gpt-5.4-mini (EU)         -4->  agent/ tools/ prompts/ <-2-  Entra ID, Microsoft Graph
                                        |5
                                        v
                                 reports/ (GitHub)
```

1. Skript holt per Client ID + Secret (Client Credentials) ein Graph-Token vom Lab-Tenant.
2. Skript liest per GET nur die nötigen Felder (Benutzer, Rollen, CA-Policies, MFA, App-Rechte, Besitzer).
3. Skript schickt kompaktes JSON + System-Prompt an `gpt-5.4-mini`, Anmeldung keyless per `az login`.
4. Die KI liefert Tool-Aufrufe (lokal ausgeführt) oder den fertigen Report zurück.
5. Der Report wird maskiert unter `reports/` abgelegt.

Die beiden Tenants sprechen nie direkt miteinander.

## Struktur

| Pfad | Inhalt |
|---|---|
| `agent/chat_basic.py` | Hello-World-Chat, keyless (Stage 0) |
| `agent/agent_basic.py` | Agent mit Uhrzeit-Tool (Stage 0) |
| `agent/entra_agent.py` | Entra-Agent mit Graph-Tools (Stage 2) |
| `agent/audit_agent.py` | erzeugt den Audit-Report (Stage 3 + 4) |
| `tools/graph_tools.py` | `list_users`, `get_role_members`, `list_ca_policies` |
| `tools/audit_checks.py` | Checks 1 bis 4, nur GET |
| `prompts/` | System-Prompts `system_agent.md`, `system_entra.md`, `system_audit.md` |
| `docs/` | Audit-Checkliste, Reflexion |
| `reports/` | Audit-Report EntraGoat (Rohdaten in `reports/raw/` werden nicht versioniert) |

## Voraussetzungen

- Python 3.12+ (entwickelt mit 3.14), Azure CLI
- Cybersteps: Foundry-Ressource mit Deployment `gpt-5.4-mini`, Rollen **Owner** (Anlegen) und **Foundry User** (Modell aufrufen)
- Lab-Tenant: App Registration (Single Tenant) mit diesen **Application**-Rechten und Admin Consent:

| Recht | Wofür |
|---|---|
| `User.Read.All` | Benutzer |
| `Directory.Read.All` | Rollen, Rollenmitglieder, App-Rollen, Besitzer |
| `Policy.Read.All` | Conditional Access, Security Defaults |
| `AuditLog.Read.All` | MFA-Registrierung, Sign-ins (Legacy Auth) |
| `RoleEligibilitySchedule.Read.Directory` | PIM-eligible Admins |

Alle Rechte sind nur lesend. Der Agent ändert nichts im Tenant.

## Setup

```bash
git clone https://github.com/Alpijohnson/Learningsteps-ChatEntra.git
cd Learningsteps-ChatEntra
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # danach echte Werte in .env eintragen
az login                      # Konto im Cybersteps-Tenant (für die KI)
```

`.env.example` (nur Platzhalter, die echte `.env` ist in `.gitignore`):

```
# Cybersteps-Tenant: das Gehirn (Azure OpenAI)
AOAI_ENDPOINT=https://<AOAI_RESOURCE_NAME>.openai.azure.com/
AOAI_DEPLOYMENT=<AOAI_DEPLOYMENT_NAME>

# Pearson-Lab-Tenant: das Ziel (ab Thread B)
PEARSON_TENANT_ID=<TENANT_ID_PEARSON>
PEARSON_CLIENT_ID=<CLIENT_ID_PEARSON>
PEARSON_CLIENT_SECRET=<CLIENT_SECRET>
```

## Nutzung

Aus dem Repo-Ordner starten:

```bash
python agent/chat_basic.py      # Test der KI-Verbindung
python agent/entra_agent.py     # Fragen an den Tenant, z. B. "Who are the Global Admins?"
python agent/audit_agent.py     # Audit-Report nach reports/raw/
```

## Sicherheit

- **Keyless zur KI:** Entra-Token per `az login`, kein API-Key auf der Platte
- **Least Privilege:** 5 Application-Leserechte, jedes begründet; im Code nur `requests.get`
- **Secrets nur in `.env`** (gitignored), Client Secret mit 90 Tagen Laufzeit
- **Datensparsam:** `$select`, nur Check-Ergebnisse an die KI, von Secrets/Zertifikaten nur die Anzahl
- **EU-Verarbeitung:** Deployment-Typ DataZoneStandard
- **Kostenbremsen:** kleines Modell, 10k Tokens/Min, `max_output_tokens`, max. 5 Tool-Runden
- **EntraGoat nur im Lab-Tenant**, nie im KI-Tenant; Report vor dem Commit maskiert
- Nur für Lab-/Test-Tenants gedacht. Tenant-Daten (Namen, Rollen) gehen an das Sprachmodell.

## Grenzen

- `directoryRoles` zeigt keine PIM-eligible Admins; der Abgleich Portal (9) zu Graph (7 Global Admins) ist nicht vollständig geklärt
- Menüpfade in den Empfehlungen der KI können falsch sein (siehe Reflexion)
- MCP-Server für Entra wurde nicht getestet

## Aufräumen

```bash
az group delete -n rg-chatentra    # Foundry-Ressource und Deployment im Cybersteps-Tenant
```
Im Lab-Tenant: Client Secret der App löschen (App registrations → App → Certificates & secrets).

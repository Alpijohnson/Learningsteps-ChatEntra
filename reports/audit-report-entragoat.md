# Audit-Report Entra ID (Lab)

## Zusammenfassung
- Legacy Authentication ist erlaubt und in den letzten 7 Tagen nicht genutzt worden; ohne MFA-Erzwingung bleibt das ein Risiko.
- MFA wird für niemanden erzwungen, und bei mehreren geprüften Administrationskonten ist keine MFA-Registrierung vorhanden.
- Mehrere mächtige Service Principals/App-Objekte haben sehr weitreichende Rechte; mindestens eine App hat einen nicht-administrativen Besitzer und damit einen klaren Eskalationspfad.

## Befunde

| Nr | Befund | Schwere | Betroffen (Anzahl/Namen) |
|---|---|---|---|
| 1 | Legacy Authentication erlaubt, keine aktive Nutzung in 7 Tagen | hoch | 0/0 aktive Legacy-Sign-ins; 70 Anmeldungen geprüft |
| 2 | MFA wird nicht erzwungen; mehrere Admins ohne MFA-Registrierung | hoch | 6/8 Admins ohne MFA-Methoden |
| 3 | Mächtige Service Principals mit weitreichenden Graph-Rechten | hoch | 4/4 SPs: ProvisioningHealthPME, MOD Demo Platform UnifiedApiConsumer, managedenvironments-ar-tenant-connector-ame, Corporate Finance Analytics |
| 4 | Kritischer Eskalationspfad über App-Besitz: non-admin Owner auf privilegierter App | kritisch | 1/1: Finance Analytics Dashboard → Besitzer David Martinez |
| 5 | Mächtige Apps mit Zertifikat, aber ohne Besitzer | hoch | 2/2: Corporate Finance Analytics, ExchangeOnlineApp-26-04-15-01 |

## Details

### 1. Legacy Authentication erlaubt, keine aktive Nutzung in 7 Tagen
- **Was gefunden:** `security_defaults=false`, keine blockierenden Conditional-Access-Policies, `legacy_allowed=true`, `signins_checked=70`, `days=7`, `legacy_signins=[]`.
- **Warum ein Risiko:** Wenn Legacy Auth erlaubt ist, kann ein gestohlenes Passwort für alte Protokolle reichen; diese Verfahren können kein MFA. Auch ohne aktuelle Nutzung bleibt die Angriffsfläche bestehen.
- **Behebung:**  
  1. **Entra ID → Security → Authentication methods → Policies**: Legacy-Protokolle soweit möglich deaktivieren bzw. nur gezielt zulassen.  
  2. **Entra ID → Conditional Access → Policies**: Eine Policy zum Blockieren von Legacy Authentication ergänzen.  
  3. Falls im Lab gewollt: Änderung vorsichtig testen, da dies EntraGoat beeinflussen kann.

### 2. MFA wird nicht erzwungen; mehrere Admins ohne MFA-Registrierung
- **Was gefunden:** `mfa_enforced=false`, `security_defaults=false`, keine CA-Policies mit MFA. Von 8 geprüften Admins haben nur **Allan Deyoung** und **MOD Administrator** MFA registriert. Für **EntraGoat Administrator S1**, **EntraGoat Administrator S2**, **Isaiah Langer**, **Lidia Holloway**, **Megan Bowen** und **Nestor Wilke** wurden keine Methoden gefunden.
- **Warum ein Risiko:** Ohne Erzwingung ist MFA faktisch optional. Ein kompromittiertes Kennwort reicht dann für Admin-Zugriffe.
- **Behebung:**  
  1. **Entra ID → Overview → Properties → Manage security defaults**: Security Defaults aktivieren, wenn das Lab dies zulässt.  
  2. Alternativ oder zusätzlich: **Entra ID → Conditional Access → Policies** und eine MFA-Policy für Administratoren erstellen.  
  3. **Entra ID → Users → [Benutzer] → Authentication methods**: fehlende MFA-Registrierung prüfen und nachziehen.  
  Hinweis: Im Lab kann das bestehende Prüfpfade verändern.

### 3. Mächtige Service Principals mit weitreichenden Graph-Rechten
- **Was gefunden:**  
  - **ProvisioningHealthPME**: `Policy.ReadWrite.ConditionalAccess`, `Mail.ReadWrite`, `User.ReadWrite.All`, `Directory.ReadWrite.All`, `Mail.Send`, `RoleManagement.ReadWrite.Directory`  
  - **MOD Demo Platform UnifiedApiConsumer**: `User.ReadWrite.All`  
  - **managedenvironments-ar-tenant-connector-ame**: `Policy.ReadWrite.ConditionalAccess`, `Mail.ReadWrite`, `User.ReadWrite.All`, `UserAuthenticationMethod.ReadWrite.All`, `Directory.ReadWrite.All`, `Mail.Send`, `RoleManagement.ReadWrite.Directory`  
  - **Corporate Finance Analytics**: `AppRoleAssignment.ReadWrite.All`
- **Warum ein Risiko:** Solche Rechte reichen je nach App zur Rechteausweitung bis hin zur Vergabe von Admin-Rechten. Bei `RoleManagement.ReadWrite.Directory` oder `AppRoleAssignment.ReadWrite.All` ist die Eskalation besonders kritisch.
- **Behebung:**  
  1. **Entra ID → Enterprise apps → [App] → Permissions**: nicht benötigte API-Berechtigungen entfernen.  
  2. **Entra ID → Enterprise apps → [App] → Owners**: Besitzer prüfen und auf das Nötigste beschränken.  
  3. **Entra ID → Enterprise apps → [App] → Security** bzw. Berechtigungsprüfung: nur erforderliche Freigaben belassen.  
  4. Für lab-typische Einträge wie **ProvisioningHealthPME** und **MOD Demo Platform UnifiedApiConsumer**: als **Lab-Infrastruktur, Eigentümer prüfen, nicht blind löschen** behandeln.

### 4. Kritischer Eskalationspfad über App-Besitz: non-admin Owner auf privilegierter App
- **Was gefunden:** **Finance Analytics Dashboard** hat die aktive Rolle **Privileged Authentication Administrator**. Die App hat einen Besitzer: **David Martinez** (`non_admin_owners=["David Martinez"]`), und der Besitzer ist kein Admin (`is_admin=false`).
- **Warum ein Risiko:** Pfad: **Benutzer David Martinez → besitzt die App → App hat privilegierte Rolle → Ergebnis: Benutzer kann über die App-Rechte privilegierte Aktionen ausführen**. Das ist ein direkter Eskalationspfad bis in administrative Funktionen.
- **Behebung:**  
  1. **Entra ID → Enterprise apps → Finance Analytics Dashboard → Owners**: nicht-administrative Besitzer entfernen oder auf Admins beschränken.  
  2. **Entra ID → Enterprise apps → Finance Analytics Dashboard → Permissions / Roles**: prüfen, ob die aktive Rolle wirklich benötigt wird.  
  3. Falls die App für das Lab gebraucht wird: Besitz und Rechte dokumentiert lassen, aber nicht überprovisionieren.

### 5. Mächtige Apps mit Zertifikat, aber ohne Besitzer
- **Was gefunden:**  
  - **Corporate Finance Analytics**: `certificates=1`, keine Besitzer  
  - **ExchangeOnlineApp-26-04-15-01**: `certificates=1`, keine Besitzer
- **Warum ein Risiko:** Wer das Zertifikat kennt oder besitzt, kann die App mit ihren Rechten nutzen. Ohne Besitzer ist die Verantwortlichkeit unklar, und das Zertifikat kann zum dauerhaften Zugriffspfad werden.
- **Behebung:**  
  1. **Entra ID → Enterprise apps → [App] → Owners**: verantwortliche Besitzer festlegen.  
  2. **Entra ID → App registrations → [App] → Certificates & secrets**: Zertifikatshaltung und Ablauf prüfen.  
  3. Nicht benötigte Zertifikate entfernen bzw. rotieren, wenn das Lab das zulässt.  
  4. **Corporate Finance Analytics** zusätzlich wegen `AppRoleAssignment.ReadWrite.All` besonders restriktiv behandeln.

## Grenzen dieser Prüfung
- Es wurde nur das geprüft, was im JSON enthalten ist; weitere Konfigurationen können unentdeckt geblieben sein.
- Für die markierten Service Principals mit `app_in_this_tenant=false` ist nicht ersichtlich, ob sie externe oder Plattform-Infrastruktur sind; Eigentümer und Zweck sollten geprüft werden.
- `legacy_allowed=true` zeigt nur, dass Legacy Auth erlaubt ist; `legacy_signins=[]` heißt, dass in den letzten 7 Tagen keine Legacy-Anmeldungen gefunden wurden.
- Die MFA-Prüfung sagt, ob Methoden registriert bzw. MFA erzwungen wurde; sie beweist nicht, dass kein anderer Schutz existiert, der im JSON nicht enthalten ist.
- Änderungen im Lab können EntraGoat beeinflussen; deshalb hier nur Empfehlungen, keine Maßnahmen durchgeführt.
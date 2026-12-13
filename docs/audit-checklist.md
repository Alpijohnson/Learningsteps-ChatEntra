# Audit-Checkliste Entra ID (Stage 3)

Quelle: Microsoft Learn, Stand 13.12.2026. Spalte „Agent“: ✅ = automatisch von `tools/audit_checks.py` geprüft, ◐ = teilweise, ○ = noch manuell.

| Nr | Prüfpunkt (Microsoft-Empfehlung) | Warum | Agent | Lab-Ergebnis 13.12. |
|---|---|---|---|---|
| 1 | Legacy Authentication blockieren (Security Defaults oder CA-Policy) | Legacy-Protokolle können kein MFA, Einfallstor für Password Spraying | ✅ | **Risiko:** SD aus, 0 CA-Policies |
| 2 | MFA für alle Administratoren | Gestohlenes Admin-Passwort = Tenant-Übernahme | ✅ | **Risiko:** 5 von 7 Admins ohne MFA-Methode |
| 3 | MFA wird erzwungen, nicht nur registriert (CA oder SD) | Registriert ≠ verlangt | ◐ | **Risiko:** nichts erzwingt MFA |
| 4 | Least Privilege für Apps/Service Principals, keine gefährlichen Schreibrechte | App-Secret mit `RoleManagement.ReadWrite.Directory` = Global Admin | ✅ | **Risiko:** 3 Apps (Lab-Plattform) |
| 5 | Weniger als 5 Global Admins | Kleinere Angriffsfläche | ◐ | **Risiko:** 7 aktiv, 9 laut Portal (Thread B) |
| 6 | Weniger als 10 privilegierte Rollenzuweisungen | Rollen mit Credential-Rechten erlauben Eskalation | ○ | bitte ergänzen |
| 7 | PIM: Admin-Rollen eligible statt dauerhaft aktiv (Just-in-Time) | Dauerhafte Rechte sind dauerhaft angreifbar | ◐ | 1 eligible Benutzer, Rest dauerhaft aktiv |
| 8 | Regelmäßige Access Reviews für Admin-Rollen | Alte Rechte bleiben sonst liegen | ○ | bitte ergänzen |
| 9 | Cloud-native Admin-Konten (nicht aus On-Prem synchronisiert) | Kompromittiertes AD darf Cloud nicht übernehmen | ○ | bitte ergänzen |
| 10 | 2 Notfallkonten (Break Glass), von CA ausgenommen, überwacht | Aussperren verhindern | ○ | bitte ergänzen |
| 11 | Benutzer-Consent für Apps einschränken | Consent Phishing (bösartige Apps) | ○ | bitte ergänzen |
| 12 | Owner und Credentials von Apps prüfen (Zertifikat statt Secret, kurze Laufzeit) | App-Owner können sich Secrets anlegen → Eskalationspfad (EntraGoat!) | ○ | Kandidat für Stage 4 |

Quellen:
- https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices (Punkte 1–10 der Rollen-Best-Practices: Least Privilege, PIM, MFA für Admins, Access Reviews, < 5 Global Admins, < 10 privilegierte Zuweisungen, Cloud-native Konten)
- https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
- https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication
- https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent

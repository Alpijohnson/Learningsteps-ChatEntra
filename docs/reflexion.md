# Reflexion: Eine KI für Identity Security bauen

Projekt „Chat with Your Entra“, Cybersteps Modul 3 · Alperen Manan · 13.12.2026

Mein Agent hat beide EntraGoat-Challenges gefunden, aber nur, weil ich die Daten selbst sauber geholt und die KI eng geführt habe.

## Schwierigkeiten einer KI für Identity Security

Die KI ist nur so gut wie die Daten, die mein Skript ihr gibt, und die liefert Graph nicht vollständig.

- **Unvollständige Daten wirken wie Fakten.** `/directoryRoles` zeigt keine PIM-eligible Admins (Portal 9, Graph 7 Global Admins), `/directoryRoles/{id}/members` lieferte keine Service Principals. Die KI kann nicht wissen, was fehlt, und schließt aus Lücken falsch.
- **Fehlende Negativ-Infos führen zu Fehlschlüssen.** Enthielt das JSON nur Treffer, deutete die KI Admins mit MFA als „nicht geprüft“. Erst Felder wie `admins_with_mfa_registered` und `mfa_enforced` lösten das.
- **Fachliche Feinheiten.** „MFA registriert“ ist nicht „MFA erzwungen“, „Legacy Auth erlaubt“ ist nicht „Legacy Auth genutzt“. Ohne diese Unterscheidung im Prompt übertreibt oder untertreibt die KI.
- **Die Oberfläche ändert sich schneller als das Trainingswissen.** Menüpfade im Entra-Portal waren der häufigste Fehler.
- **Angriffsketten über mehrere Objekte.** Benutzer besitzt App, App hat Rolle, Rolle darf Passwörter zurücksetzen: Jedes Glied steht an einer anderen Stelle. Die KI erkennt die Kette, wenn sie ihr vorbereitet geliefert wird, erklärt sie aber ungenau.
- **Sensible Daten.** Namen, Rollen und App-Rechte gehen an ein Sprachmodell. Das ist nur im Lab-Tenant mit minimalen Feldern und EU-Verarbeitung vertretbar; Secrets oder Flags dürfen nie dabei sein.
- **Rechte des Agenten.** Um Eskalationspfade zu sehen, braucht er breite Leserechte (`Directory.Read.All`, `AuditLog.Read.All`). Ein gestohlenes App-Secret wäre selbst ein Risiko.

## Wo der Agent besser war als manuelle Suche

- **Breite in Sekunden:** Besitzer, Zertifikate und Rechte aller Apps auf einmal geprüft. Im Portal müsste ich jede App einzeln unter App registrations, Enterprise applications und Roles & admins öffnen.
- **Verknüpfung:** Er hat S1 als Kette „Benutzer → besitzt App → App hat Privileged Authentication Administrator“ dargestellt. In der Rollenliste des Benutzers ist dieser Pfad unsichtbar.
- **Beifang:** Er fand zusätzlich „ExchangeOnlineApp-26-04-15-01“ (Admin-Rolle, Zertifikat, keine Besitzer), nach der ich nicht gesucht hatte.
- **Erklärung und Behebung in einem Report:** Was gefunden, warum ein Risiko, wie beheben, mit Schweregrad.
- **Live-Fragen:** „Who are the Global Admins?“ mit einem Tool-Aufruf und korrekten Namen.

Einschränkung: Ich habe die Challenges aus Zeitgründen nicht manuell gelöst. Der Vergleich beruht auf dem Aufwand, den die Portal-Suche nach meiner Erfahrung aus Stage 1 bis 3 gekostet hätte, nicht auf einer Messung.

## Wo der Agent falsch lag oder halluziniert hat

Erfundene Benutzer, Apps oder Zahlen gab es nie; alle Befunde habe ich gegen das JSON geprüft. Die Fehler lagen in Schlussfolgerungen, Menüpfaden und Erklärungen.

- **Fehlschlüsse:** „Legacy Auth ist aktiv“, obwohl 0 von 69 Sign-ins Legacy waren; Admins mit MFA als „nicht geprüft“ gedeutet; „nicht erkennbar, ob MFA erzwungen“, obwohl Security Defaults aus und 0 CA-Policies; S2 in einem Lauf nur „mittel“.
- **Halluzinierte Menüpfade:** „Enterprise apps → Permissions / Roles“ (die Rolle steht unter Roles & admins), Zertifikate unter Enterprise apps statt App registrations, und im finalen Report „Security → Authentication methods → Policies“ zum Abschalten von Legacy Auth (richtig: CA-Policy oder Security Defaults). Dazu veraltete Namen wie „Identity“ und „Protection“.
- **Ungenaue Angriffsketten:** Bei S1 fehlte der Kern (Besitzer legt Secret an, meldet sich als App an, setzt als PAA das Passwort eines Global Admins zurück). Bei S2 hieß es nur „reicht, um Rollen zuzuweisen“ statt „App gibt sich `RoleManagement.ReadWrite.Directory` und wird Global Admin“.
- **Weiche Regeln:** Die 5-Satz-Grenze im System-Prompt wurde gehalten, aber eine „längere Version“ angeboten.

Wichtigster Fehler war nicht von der KI: Unser eigener Code fand S1 in zwei Läufen nicht, weil `/directoryRoles/{id}/members` keine Service Principals lieferte. Die KI hat korrekt nichts dazu gesagt, weil nichts im JSON stand. Auch der Assistent (Claude) lag falsch, als er zuerst eine Replikationsverzögerung vermutete.

## Was ich verbessern würde

1. **Menüpfade nicht von der KI erzeugen lassen:** feste, geprüfte Behebungs-Pfade pro Check im Code mitliefern; die KI erklärt nur.
2. **Angriffsketten als Daten liefern:** Check 4 gibt die Kette Schritt für Schritt aus (Owner → Credential → Rolle → Wirkung), statt sie die KI rekonstruieren zu lassen.
3. **Checks gegen Positiv-Fälle testen:** jede Graph-Abfrage zuerst gegen ein bekanntes EntraGoat-Szenario prüfen, bevor ich dem Ergebnis „0 Treffer“ glaube.
4. **Lücken schließen:** PIM-eligible Rollen von Service Principals, Notfallkonten, User Consent, Access Reviews (Checkliste Punkte 6, 8 bis 11) automatisch prüfen und den Portal-Abgleich 9 zu 7 Global Admins klären.
5. **Mehr Szenarien:** EntraGoat S3 bis S6 und die Challenges zuerst manuell lösen, um den Agenten fair zu vergleichen.
6. **Ausgabe prüfbar machen:** strukturierte JSON-Ausgabe der KI und ein automatischer Abgleich gegen das Check-JSON statt Handprüfung.
7. **Zertifikat statt Client Secret** für die Agent-App und den MCP-Server für Entra testen, sobald er nicht mehr Preview ist.
8. **Zeit:** früher anfangen; der Zeitdruck kostete die manuellen Challenges und den MCP-Test.

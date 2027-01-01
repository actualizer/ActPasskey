# 1.4.3

- Behoben: Unter Shopware 6.7.0 bis 6.7.5 funktionierte das Plugin in der Administration gar nicht: keine Passkey-Anmeldung auf der Login-Seite, keine Karte **Passkeys** im Profil, in der Kundenansicht und unter *Benutzer & Rechte*. Die Storefront war nicht betroffen.
- Behoben: Unter Shopware 6.7.0 bis 6.7.12 fehlte die Karte zum Widerrufen der Passkeys anderer Administrationsbenutzer.
- Behoben: Unter Shopware 6.7.0 bis 6.7.14 erschien seit Plugin-Version 1.2.8 nach einer fehlgeschlagenen Passkey-Anmeldung in der Administration keine Meldung.
- Behoben: fehlende oder nicht übersetzte Texte in der Administration unter Shopware 6.7.0 bis 6.7.2 sowie ein ungestaltetes Etikett **Möglicherweise kopiert** vor 6.7.9.
- Die Administration bietet Passkeys nicht mehr auf anderen Adressen als `APP_URL` an, denn dort konnten sie nur fehlschlagen.
- Gleichzeitige Registrierungen können die maximale Anzahl an Passkeys pro Konto nicht mehr überschreiten.
- Eine tägliche geplante Aufgabe löscht die Cache-Dateien abgelaufener Anmeldeversuche.
- Getestet mit Shopware 6.7.0.0, 6.7.12.2 und 6.7.17.1.

# 1.4.2

- Die Deinstallation entfernt jetzt alle Passkey-Daten, außer Sie behalten die Plugin-Daten bewusst. **Bitte beachten:** Ohne diese Option werden die Passkeys aller Kunden und Administratoren endgültig gelöscht. Die Anmeldung per Passwort ist davon nicht betroffen.
- Das Plugin lässt sich nach einer Deinstallation wieder installieren, auch in Shops, in denen eine frühere Version ihre Tabellen zurückgelassen hat. Ist die Installation dort schon einmal fehlgeschlagen, führen Sie vorher `bin/console plugin:refresh` aus.
- README und Infobox stellen klar: Das Entfernen eines Passkeys beendet die übrigen Sitzungen von Kunden, nicht die von Administratoren, die ihren eigenen Passkey entfernen.
- Das README beschreibt jetzt, auf welchen Domains ein Headless-Frontend Passkeys nutzen kann.
- Getestet mit Shopware 6.7.17.1.

# 1.4.1

- Die Service- und Routen-Definitionen sind von XML auf PHP umgestellt, weil Shopware 6.8 keine XML-Konfiguration mehr lädt. Am Verhalten ändert sich nichts.
- Getestet mit Shopware 6.7.17.0.

# 1.4.0

- Neu: Konfigurierbare Höchstzahl an Passkeys pro Konto (Einstellung **Maximale Anzahl Passkeys pro Konto**, Standard 10, für Kunden je Verkaufskanal einstellbar). Wer die Grenze erreicht hat, kann keinen weiteren Passkey einrichten und sieht im Shop, in der Administration und in der Store API eine klare Meldung (`400`, Fehlercode `ACT_PASSKEY__LIMIT_REACHED`). Bereits vorhandene Passkeys oberhalb der Grenze bleiben bestehen.

# 1.3.2

- Behoben: Unter Shopware 6.7.0 bis 6.7.2 schlug die Passwort-Bestätigung im Kundenkonto fehl, unter 6.7.0 außerdem das Laden der Passkeys eines Verkaufskanals, weil das Plugin Shopware-Schnittstellen nutzte, die es erst in späteren 6.7-Versionen gibt.

# 1.3.1

- Behoben: Version 1.3.0 startete unter Shopware 6.7.0 bis 6.7.14 nicht, weil sie eine Klasse voraussetzte, die es erst ab 6.7.15 gibt. Shops auf diesen Versionen sollten auf 1.3.1 aktualisieren. Unter 6.7.15 vergibt Shopware keine Admin-Autorisierungscodes, daher funktioniert das Beenden der Sitzungen nach dem Entfernen eines Passkeys wie bisher.
- Getestet mit Shopware 6.7.16.0.
- Changelog auf Englisch und Deutsch ergänzt.

Frühere Versionen: siehe [Tags auf GitHub](https://github.com/actualizer/ActPasskey/tags).

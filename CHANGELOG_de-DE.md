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

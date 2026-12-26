# Volltextprofil betreiben und wiederherstellen

## Installation und Aktualisierung

Für den erprobten Stand Python 3.13 auf macOS oder einem Linux-System mit glibc verwenden.
Die Abhängigkeit sqlite-vec benötigt ein passendes Paket. Die hier getestete Version
hat auf Alpine für ARM64 kein passendes Paket geliefert. Vor dem Wechsel das alte
Python-Environment und eine separate, zugriffsgeschützte Sicherung aufbewahren.
Der Datenbestand liegt außerhalb der virtuellen Umgebung.

```sh
uv sync --frozen --no-editable
cli="$PWD/.venv/bin/zyrial-knowledge"
profil="$HOME/.config/zyrial-knowledge"
```

Nur bei einer Erstinstallation in einem leeren Testkonto `"$cli" init-example "$profil"`
aufrufen. Das Programm lehnt ein bereits existierendes Verzeichnis ab. Für ein Profil
außerhalb des Standardpfads vor jedem Unterbefehl `--config "$profil/config.json"`
angeben. Der stdio-Server `.venv/bin/zyrial-knowledge-mcp` liest im HOME des ausführenden
Kontos immer `.config/zyrial-knowledge/config.json`. Nur vertrauenswürdige Clients zulassen.
Für reine Leser gehört dort eine Konfiguration mit expliziten `allowed_sources` hin.

```sh
"$cli" sync
"$cli" health
"$cli" search Antennenbuchse
"$cli" verify
```

Der erste erfolgreiche Import aktualisiert ein Volltextprofil mit Schema 1 in einer
Arbeitskopie auf Schema 2. Die Tabelle `profile_sources` löst die alte Statusliste ab.
Bestehende Suchverbindungen können ihren bisherigen Stand zu Ende lesen. Bei
unbekanntem Schema bricht der Import ab. Vektorprofile bleiben separat. Die
Migrationsprobe bezieht sich auf das Volltextschema der vorherigen Version.

## Sicherung und Wiederaufnahme

1. Im Eigentümerprofil ein neues Verzeichnis außerhalb von Quellen und Index als
   Ziel wählen. Das übergeordnete Verzeichnis muss existieren und privat sein.
   `backup` kopiert mit der SQLite-Backup-API, prüft Index und Verweise und schreibt
   das Manifest zuletzt. Die Sicherungspfade dürfen keine symbolischen Links enthalten. Auch unter macOS den physischen Pfad verwenden. Die Sicherung enthält Indextexte und Pfade im Klartext.
   Quelldateien und Konfiguration getrennt sichern. Die Prüfsumme kann versehentliche
   Änderungen erkennen. Nur selbst erstellte, vertrauenswürdige Kopien verwenden.
2. Vor einer Wiederherstellung laufende Indexer und MCP-Prozesse des Testprofils beenden.
   Die bisherige Indexdatei bei Bedarf unter einem freien Namen gesondert sichern.
   `restore` benötigt ein leeres Indexziel im ursprünglichen Profil und überschreibt
   keinen bestehenden Index. Bei geänderten Pfaden oder Freigaben neu aufbauen.
3. `verify` und bekannte Suchfragen kontrollieren. Danach gegebenenfalls den
   vollständigen Neuaufbau durchführen. Nach dem Wechsel den MCP-Client neu starten.

Die folgende Probe gehört ausschließlich in das frische Beispielprofil.

```sh
set -eu
sicherung="$(mktemp -d)"
sicherung="$(cd "$sicherung" && pwd -P)"
"$cli" backup "$sicherung/kopie"
mv "$profil/state/index.sqlite" "$sicherung/ursprung.sqlite"
"$cli" restore "$sicherung/kopie"
"$cli" verify
"$cli" search Antennenbuchse
"$cli" rebuild
"$cli" verify
```

Ein gescheiterter Import lässt den letzten vollständigen Stand lesbar.
`health` meldet dessen Zeitpunkt unter `last_success` und den letzten neueren
Fehler unter `last_failure.sources` mit Quellname, Zustand und Fehlerklasse.
`verify` beendet sich dann mit Fehlerstatus. Fehlende Pflichtquellen korrigieren
und erneut abgleichen. Eine fehlende optionale Quelle wird als `missing` geführt.
Bei einem harten Prozessabbruch vor dem Fehlerbericht kann nur der letzte Erfolg
angezeigt werden. Abgebrochene Arbeitskopien unter `state/.sync-*` gehören zum
privaten Profil und werden weder aktiviert noch als Sicherung verwendet.

## Prüfnachweis wiederholen

```sh
uv run --frozen --extra dev python -m pytest -q -s tests/test_retrieval_reference.py tests/test_profile.py
```

Für die zusätzliche Installationsprobe die Wheels eines vorhandenen kompatiblen Schema-1-Stands und des aktuellen
Stand jeweils in ein eigenes Environment installieren. Dann
`python3 tests/installed_smoke.py /pfad/alt/bin /pfad/neu/bin` aufrufen. Das Skript
erzeugt ein temporäres HOME, prüft den Schemawechsel und die tatsächlichen
JSON-RPC-Antworten des installierten stdio-Servers. Die Probe erfordert beide Versionen. Das Quellpaket enthält nur die aktuelle Fassung.

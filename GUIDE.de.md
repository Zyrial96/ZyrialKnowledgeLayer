# zyrial-knowledge-layer

Lokale Volltextsuche und Wissensindex für Dokumente und Sitzungen.

## Einstieg

Die Python-Pakete liegen unter src/. Datenbanken und indizierte Inhalte bleiben lokal. Nur mit einem leeren Testprofil starten.

```sh
uv run --frozen --extra dev python -m pytest -q
```

## Volltextsuche in einem neuen Profil

Bisher verlangte auch der erste Import einen laufenden Embedding-Dienst. Ein neues
Profil mit `index_mode: fulltext` verwendet ausschließlich SQLite FTS5. Der Modus für
bestehende Vektordatenbanken bleibt erhalten. Das folgende Beispiel legt eine isolierte
Umgebung mit drei frei erfundenen Quellen an.

```sh
uv sync --frozen --no-editable
cli="$PWD/.venv/bin/zyrial-knowledge"
profil="$(mktemp -d)/demo"
"$cli" init-example "$profil"
"$cli" --config "$profil/config.json" sync
"$cli" --config "$profil/config.json" search Antennenbuchse
"$cli" --config "$profil/config.json" health
```

| Suchwort | Projekt | Original im Profil |
| --- | --- | --- |
| Kräuterspirale | Garten | vault/garten.md |
| Beleuchtungsprobe | Theater | documents/buehne.txt |
| Antennenbuchse | Radio | sessions/archived/probe.jsonl, Sitzung demo-radio |

Die optionale Quelle `anhang` fehlt absichtlich und erscheint mit Zustand `missing`.
Der Import liest ausschließlich konfigurierte, getrennte Unterordner. Versteckte
Dateien und symbolische Links bleiben außen vor. Die Größe ist standardmäßig auf
16 MiB je Datei begrenzt. Für `excluded` relative Datei- oder Ordnernamen angeben,
etwa `["sessions/archived"]`. Danach erneut alle Quellen mit `sync` einlesen.

Unveränderte Dokumente werden gezählt und übersprungen. Alte Verweise, Textteile und
FTS-Einträge verschwinden bei Umbenennung, Ausschluss oder Entfernung, auch wenn
eine optionale Quelle verschwindet. Bei einer fehlenden Pflichtquelle bleibt der
letzte vollständige Index lesbar. Ein fehlgeschlagener Import kann damit noch
frühere Inhalte enthalten. Ein leerer, vorhandener Quellordner gilt als leer.
Den Profilordner einschließlich `state` privat halten und nie versionieren.

## Freigaben, Fundstellen und Datenschutz

Für reine Leser die Profilkonfiguration im selben geschützten Ordner kopieren und
in der Kopie `"allowed_sources": ["notizen", "lokal"]` ergänzen. Der Server liest
die Freigabe aus seiner eigenen Konfiguration. Leere Listen sperren alle Treffer.
Ein unbekannter Name wird zurückgewiesen. Änderungen an Quellen oder Ausschlüssen
sperren die Suche bis zum nächsten erfolgreichen Vollabgleich durch den Eigentümer.
Ein eingeschränktes Profil kann diesen Abgleich nicht ausführen. Die Freigabe ist
eine Grenze für CLI- und MCP-Ausgaben. Wer die zugrunde liegenden Dateien oder die
Konfiguration direkt lesen oder verändern kann, ist entsprechend zu berechtigen.
Für getrennte Betriebssystemkonten eigene Profile und Kopien der erlaubten Quellen
verwenden. Der Index enthält privaten Klartext.

Jeder Treffer enthält eine Vorschau und unter `citation` den Quellpfad, Typ,
Projekt, Sitzungskennung und Dateizeit in Unix-Sekunden. Die Erstellungszeit kann
fehlen. Die Änderungszeit beschreibt die Datei, keine fachliche Gültigkeitsfrist.
Eine Frage ohne exakten Treffer wird bei einfachem Text über einzelne Wörter
gesucht. Gültige explizite FTS-Ausdrücke mit Operatoren bleiben erhalten.

Maskierung erfolgt vor dem Speichern einschließlich Dateinamen, Metadaten,
JSON-Werten und extrahierten Office-Texten. Suchanfragen werden im Volltextprofil
nicht zurückgegeben. Erkennungsmuster können beliebige vertrauliche Inhalte nicht
zuverlässig identifizieren. Solche Ordner von vornherein ausschließen. Nach
Änderungen an Maskierungsregeln den Index neu aufbauen und alte Sicherungen schützen.

Die 30 synthetischen Fragen in `tests/reference_questions.json` stammen aus sechs
Beispielprojekten. Der Test prüft für jeden Treffer zusätzlich Dokumentinhalt,
Sitzung und Zeit. Die Zielmarke liegt bei 27 erwarteten Quellen unter den ersten
fünf Treffern. Der Wert gilt nur für diesen Referenzsatz.

```sh
uv run --frozen --extra dev python -m pytest -q -s tests/test_retrieval_reference.py tests/test_profile_privacy.py
```

## Stand der Prüfung

Die Tests in `tests/test_profile.py` prüfen den Erstimport ohne Netzwerk, die
Wiederholung, Ausschlüsse, Änderungen, Umbenennungen und die Löschung des letzten
Dokuments. Keine persönliche Datenbank enthalten.


[Betrieb, MCP und Wiederherstellung](BETRIEB.md) · [Technischer Hintergrund](HINTERGRUND.md)

## Mitarbeit und Rechte

[Änderungen](CONTRIBUTING.md) · [Sicherheit](SECURITY.md) · [Versionsverlauf](CHANGELOG.md)

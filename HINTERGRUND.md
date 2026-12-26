> Dokumentation des Ausgangsprojekts. Lokale Pfade, Ressourcen und frühere Testergebnisse können abweichen.

# Zyrial Knowledge Layer

Lokale, agentenübergreifende Wissensschicht für:

- Obsidian und persönliche Dokumente
- Codex-, Claude-, OpenCode-, AntiGravity- und Hermes-Sitzungen
- projektbezogene Graphify-Graphen

Im optionalen Vektormodus können Embeddings lokal über Ollama entstehen. Session-Inhalte werden vor der
Indizierung auf Zugangsdaten geprüft; Hermes exportiert zusätzlich bereits mit
seiner nativen `--redact`-Option. Die SQLite-Datenbank und Konfiguration bleiben
im Benutzerprofil und sind nur für den lokalen Benutzer lesbar.


Für ein lokales Volltextprofil siehe [Beispiel](GUIDE.de.md). Betriebsdetails stehen in der [Betriebsanleitung](BETRIEB.md).

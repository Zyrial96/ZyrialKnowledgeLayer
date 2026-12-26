# Zyrial Knowledge Layer v1.1.0-rc.1

Search documents and archived sessions with SQLite full-text search. Each result identifies its source so you can check the original document. The example runs locally without an embedding service.

Adds offline FTS5 profiles, source citations, scoped search, schema migration, backups and restoration. Includes a synthetic retrieval benchmark. No user documents or databases are included.

### Try it

Follow the [installation and verification steps](README.md) from the extracted source. Check the SHA-256 digest against the release checksum file. This candidate has no automatic updater or hosted service.

### Before connecting real data

Treat the index, query results, backups and logs as confidential plaintext. Exclude sensitive input before indexing. Redaction cannot guarantee removal of all personal data. Use a separate account and profile for each trust boundary.

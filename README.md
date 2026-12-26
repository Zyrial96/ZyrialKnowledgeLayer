# Zyrial Knowledge Layer

Search documents and archived sessions with SQLite full-text search. Each result identifies its source so you can check the original document. The example runs locally without an embedding service.

**Source preview · 1.1.0-rc.1** · [Deutsch](GUIDE.de.md) · [Release notes](CHANGELOG.md)

## Search a synthetic archive

Use Python 3.13 with SQLite FTS5, uv and a POSIX shell on macOS or glibc Linux. Run from the extracted source directory.

```sh
uv sync --frozen --no-editable
cli="$PWD/.venv/bin/zyrial-knowledge"
profile="$(mktemp -d)/demo"
"$cli" init-example "$profile"
"$cli" --config "$profile/config.json" sync
"$cli" --config "$profile/config.json" search Antennenbuchse
"$cli" --config "$profile/config.json" health
```

Expect a result from project **Radio** with the session ID `demo-radio`. An optional attachment source is intentionally missing. Run sync again to observe unchanged documents being skipped.

## Operate your own index

Use explicit source directories, restrict permissions before the first sync and exclude confidential folders. An empty `allowed_sources` list denies all results. After changing sources or exclusions, sync as the profile owner. Readers with a restricted configuration cannot rebuild the index. Use OS permissions and separate profiles to protect the underlying database.

See [profile setup and citations](GUIDE.de.md) and [MCP, backups and recovery](BETRIEB.md). Vector search and external connectors are optional. Start with the offline profile.

## Verify

```sh
uv sync --frozen --extra dev --no-editable
.venv/bin/python -m pytest -q
```

## Security and contributions

Treat the index, query results, backups and logs as confidential plaintext. Exclude sensitive input before indexing. Redaction cannot guarantee removal of all personal data. Use a separate account and profile for each trust boundary.

Read the [security policy](SECURITY.md) before connecting real data. See [contributing](CONTRIBUTING.md) for checks and review requirements.

## License

Original code is provided under the [MIT License](LICENSE). See [third-party notices](THIRD_PARTY.md) for separately licensed components.

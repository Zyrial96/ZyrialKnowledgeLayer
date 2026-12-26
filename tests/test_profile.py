import json
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from zyrial_knowledge import cli
from zyrial_knowledge.config import load_config
from zyrial_knowledge.indexer import sync
from zyrial_knowledge.profile import init_example, status
from zyrial_knowledge.store import KnowledgeStore


@pytest.fixture
def profile(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("No network access permitted for the fulltext profile")

    monkeypatch.setattr("socket.socket.connect", offline)
    monkeypatch.setattr("urllib.request.urlopen", offline)
    return init_example(tmp_path / "demo")


def update(path, **values):
    data = json.loads(path.read_text())
    path.write_text(json.dumps({**data, **values}))
    return load_config(path)


def read(config):
    return closing(KnowledgeStore(Path(config["database"]), 0, read_only=True))


def test_isolated_example_cli(tmp_path, monkeypatch, capsys):
    def command(*args):
        with patch("sys.argv", ["zyrial-knowledge", *map(str, args)]):
            cli.main()
        return json.loads(capsys.readouterr().out)

    monkeypatch.setenv("HOME", str(tmp_path))
    path = command("init-example", tmp_path / "neu")["config"]
    opts = ["--config", path]
    with patch("socket.socket.connect", side_effect=AssertionError):
        report = command(*opts, "sync")
        assert report["documents_seen"] == 3 and not report["errors"]
        assert report["sources"][-1] == {"name": "anhang", "state": "missing", "documents": 0}
        for term, kind, project in [
            ("Kräuterspirale", "obsidian", "Garten"),
            ("Beleuchtungsprobe", "document", "Theater"),
            ("Antennenbuchse", "session_codex", "Radio"),
        ]:
            hits = command(*opts, "search", term)["results"]
            assert len(hits) == 1
            hit = hits[0]
            assert (hit["source_type"], hit["project"]) == (kind, project)
            assert Path(hit["source_uri"]).is_relative_to(Path(path).parent)
            if kind == "session_codex":
                assert hit["session_id"] == "demo-radio" and "archived" in hit["source_uri"]
        assert command(*opts, "verify")["embedding"]["enabled"] is False
        with pytest.raises(FileExistsError):
            init_example(Path(path).parent)


def test_update_move_exclude_delete_even_last_document(profile):
    config = load_config(profile)
    root = profile.parent
    (root / "attachments").mkdir()
    (root / "attachments/sitz.txt").write_text("Sitzbezug")
    assert sync(config)["documents_updated"] == 4
    second = sync(config)
    assert (second["documents_skipped"], second["documents_updated"]) == (4, 0)
    before = root / "vault/garten.md"
    after = before.rename(root / "vault/fass.md")
    (root / "documents/buehne.txt").write_text("Orchestergraben")
    (root / "attachments/sitz.txt").unlink()
    config = update(profile, excluded=["sessions/archived"])
    report = sync(config)
    assert report["documents_pruned"] == 3
    with read(config) as store:
        assert store.stats()["documents"] == store.stats()["chunks"] == 2
        assert store.source_uris("obsidian") == {str(after)}
        assert store.source_uris("session_codex") == set()
        assert len(store.search_fulltext("Kräuterspirale")) == 1
        assert store.search_fulltext("Orchestergraben")[0]["project"] == "Theater"
        for term in ("Beleuchtungsprobe", "Sitzbezug", "Antennenbuchse"):
            assert not store.search_fulltext(term)
            assert not store.connection.execute(
                "SELECT rowid FROM chunks_fts WHERE chunks_fts MATCH ?", (term,)
            ).fetchall()
        assert not store.connection.execute(
            "SELECT id FROM documents WHERE session_id=? OR source_uri=?", ("demo-radio", str(before))
        ).fetchall()
    after.unlink()
    config = update(profile, excluded=["sessions", "documents/buehne.txt"])
    assert sync(config)["documents_pruned"] == 2
    with read(config) as store:
        for table in ("documents", "chunks", "chunks_fts"):
            assert store.connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] == 0
        assert store.integrity()["ok"]


def test_no_implicit_discovery_or_symlink_escape(profile):
    root = profile.parent
    outside = root.parent / "kosten.txt"
    outside.write_text("Mustergehalt")
    (root / "documents/link.txt").symlink_to(outside)
    (root / "vault/.ausgelassen.md").write_text("Mustergehalt")
    (root / "sessions/alt.jsonl").symlink_to(root / "sessions/archived/probe.jsonl")
    config = load_config(profile)
    assert sync(config)["documents_seen"] == 3
    with read(config) as store:
        assert not store.search_fulltext("Mustergehalt")
    for path in ("../", str(outside), "sessions/archived", "state", "documents/link.txt"):
        sources = json.loads(profile.read_text())["sources"]
        sources[0]["path"] = path
        with pytest.raises(ValueError):
            update(profile, sources=sources)


def test_missing_required_source_preserves_index(profile):
    config = load_config(profile)
    report = sync(config)
    (profile.parent / "sessions").rename(profile.parent / "gone")
    failed = sync(config)
    assert failed["errors"] and failed["sources"][2]["state"] == "missing"
    with read(config) as store:
        assert status(store, config)["last_success"] == report["last_success"]
        assert store.search_fulltext("Antennenbuchse")


def test_profile_upgrade_and_source_failure(profile):
    import sqlite3
    config = load_config(profile)
    first = sync(config)
    path = Path(config["database"])
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TABLE profile_sources")
        db.execute("REPLACE INTO metadata VALUES('profile_schema','1')")
        db.execute("REPLACE INTO metadata VALUES('source_status',?)", (json.dumps(first["sources"]),))
    with read(config) as old:
        assert status(old, config)["schema"] == 1
        assert sync(config)["documents_skipped"] == 3
        assert status(old, config)["schema"] == 1
        assert len(old.search_fulltext("Antennenbuchse")) == 1
    with read(config) as current:
        health = status(current, config)
        assert health["schema"] == 2 and health["last_failure"] is None
        assert health["sources"] == first["sources"]
    (profile.parent / "documents").rename(profile.parent / "missing")
    assert sync(config)["errors"]
    with read(config) as current:
        fault = status(current, config)
        assert not fault["ok"] and fault["last_success"] == health["last_success"]
        assert fault["last_failure"]["sources"][1] == {
            "name": "lokal", "state": "missing", "documents": 0, "error": "FileNotFoundError",
        }
    (profile.parent / "missing").rename(profile.parent / "documents")
    assert not sync(config)["errors"]
    with read(config) as current:
        assert status(current, config)["last_failure"] is None
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("REPLACE INTO metadata VALUES('profile_schema','999')")
    before = path.read_bytes()
    with pytest.raises(ValueError):
        sync(config)
    assert path.read_bytes() == before


def test_fail_first_import_no_personal_diagnostics(profile, capsys):
    config = load_config(profile)
    (profile.parent / "vault").rename(profile.parent / "missing")
    (profile.parent / "sessions").rename(profile.parent / "gone")
    assert len(sync(config)["errors"]) == 2
    with patch("sys.argv", ["zyrial-knowledge", "--config", str(profile), "health"]):
        cli.main()
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"] and result["last_success"] is None
    assert [row["name"] for row in result["last_failure"]["sources"] if row.get("error")] == ["notizen", "codex"]
    assert str(profile.parent) not in json.dumps(result)

"""Portable, synthetic retrieval benchmark. No production paths or external model."""

import json
import os
from contextlib import closing
from pathlib import Path

from zyrial_knowledge.config import load_config
from zyrial_knowledge.indexer import sync
from zyrial_knowledge.profile import search
from zyrial_knowledge.store import KnowledgeStore

QUESTIONS = json.loads(Path(__file__).with_name("reference_questions.json").read_text(encoding="utf-8"))


def reference_profile(root):
    root.mkdir()
    sources = {}
    for number, (project, kind, _, fact) in enumerate(QUESTIONS, 1):
        name = project.lower()
        sources[name] = dict(name=name, path=name, project=project, kind=kind)
        base = root / name
        base.mkdir(exist_ok=True)
        suffix = {"document": "txt", "obsidian": "md", "codex": "jsonl"}[kind]
        target = base / f"quelle-{number}.{suffix}"
        if kind == "codex":
            rows = [
                {"type": "session_meta", "payload": {"id": f"referenz-{number}"}},
                {"type": "event_msg", "payload": {"type": "agent_message", "message": fact}},
            ]
            fact = "".join(json.dumps(row) + "\n" for row in rows)
        target.write_text(fact, encoding="utf-8")
        os.utime(target, (1700000000 + number,) * 2)
    config = root / "config.json"
    config.write_text(json.dumps({"index_mode": "fulltext", "sources": list(sources.values())}))
    return load_config(config)


def evaluate(config):
    ranks, results = [], []
    with closing(KnowledgeStore(Path(config["database"]), 0, read_only=True)) as store:
        for index, (project, kind, query, fact) in enumerate(QUESTIONS, 1):
            hits = search(store, config, query, limit=5)
            assert 0 < len(hits) <= 5, query
            actual = []
            rank = None
            for hit in hits:
                ref = hit["citation"]
                number = int(Path(ref["source_uri"]).stem.split("-")[-1])
                target_project, target_kind, _, target_fact = QUESTIONS[number - 1]
                target_kind = "session_codex" if target_kind == "codex" else target_kind
                assert ref["project"] == target_project
                assert ref["source_type"] == target_kind
                assert ref["modified_at"] == 1700000000 + number
                assert ref["session_id"] == (f"referenz-{number}" if target_kind == "session_codex" else "")
                assert target_fact in hit["content"] and hit["preview"]
                actual.append(ref["source_uri"])
                if number == index and ref["project"] == project and fact in hit["content"]:
                    rank = len(actual)
            ranks.append(rank)
            results.append(actual)
    return ranks, results


def test_reference_questions(tmp_path):
    config = reference_profile(tmp_path / "references")
    assert len(QUESTIONS) == len(set(row[2] for row in QUESTIONS)) == 30
    assert sync(config)["documents_seen"] == 30
    ranks, _ = evaluate(config)
    print("Ränge", ranks, "Top 1", ranks.count(1), "Top 5", sum(bool(rank) for rank in ranks))
    assert sum(bool(rank) for rank in ranks) >= 27


def test_interrupted_sync_backup_restore_and_rebuild(tmp_path):
    import subprocess
    import sys

    import pytest
    from zyrial_knowledge.profile_recovery import maintain

    root = tmp_path / "references"
    config = reference_profile(root)
    assert sync(config)["integrity"]["ok"]
    database = Path(config["database"])
    before = database.read_bytes()
    baseline = evaluate(config)
    saved = tmp_path / "gesichert"
    assert maintain(config, "backup", saved)["ok"]
    pending = root / "archiv/neu.txt"
    pending.write_text("Provisorische Textfassung")
    # Abrupt process exit, after real writes and without normal cleanup.
    worker = """
import os,sys
from pathlib import Path
from zyrial_knowledge.config import load_config
from zyrial_knowledge.indexer import sync
from zyrial_knowledge.store import KnowledgeStore
upsert = KnowledgeStore.upsert
def write(self,*args,**kw):
    result = upsert(self,*args,**kw)
    if result["updated"] == 1:
        os._exit(73)
    return result
KnowledgeStore.upsert = write
sync(load_config(Path(sys.argv[1])))
"""
    child = subprocess.run([sys.executable, "-c", worker, str(root / "config.json")], timeout=30)
    assert child.returncode == 73
    assert database.read_bytes() == before and evaluate(config) == baseline
    pending.unlink()
    with pytest.raises(FileExistsError):
        maintain(config, "restore", saved)
    with pytest.raises(ValueError):
        maintain(config, "backup", root / "archiv/sicherung")
    with closing(KnowledgeStore(database, 0, read_only=True)) as live_reader:
        database.rename(tmp_path / "offline.sqlite")
        assert maintain(config, "restore", saved)["ok"]
        assert evaluate(config) == baseline
        assert maintain(config, "rebuild")["documents_updated"] == 30
        assert live_reader.stats()["documents"] == 30
        assert evaluate(config) == baseline
    database.rename(tmp_path / "rebuilt.sqlite")
    with (saved / "index.sqlite").open("ab") as handle:
        handle.write(b"unexpected alteration")
    with pytest.raises(ValueError):
        maintain(config, "restore", saved)
    assert not database.exists()

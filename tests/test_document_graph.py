import json
from pathlib import Path

from zyrial_knowledge.document_graph import build_document_graph


def test_document_graph_indexes_headings_requirements_and_links(tmp_path: Path) -> None:
    (tmp_path / "PROJECT.md").write_text(
        "# Projekt\n\n## Ziel\nErfuellt REQ-01. Siehe [Plan](PLAN.md).\n",
        encoding="utf-8",
    )
    (tmp_path / "PLAN.md").write_text(
        "# Plan\n\nREQ-01 wird umgesetzt.\n", encoding="utf-8"
    )
    summary = build_document_graph(tmp_path)
    graph = json.loads(Path(summary["graph"]).read_text(encoding="utf-8"))
    assert summary["documents"] == 2
    assert any(node["label"] == "REQ-01" for node in graph["nodes"])
    assert any(link["relation"] == "references" for link in graph["links"])
    assert all(link["confidence"] == "EXTRACTED" for link in graph["links"])

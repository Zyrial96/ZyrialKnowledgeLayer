import json
from pathlib import Path

from zyrial_knowledge.graph_summary import build_global_summary


def test_global_summary_keeps_community_representatives(tmp_path: Path) -> None:
    graph_path = tmp_path / "graph.json"
    graph = {
        "directed": True,
        "multigraph": False,
        "graph": {"hyperedges": []},
        "nodes": [
            {"id": "a", "label": "A", "community": 1},
            {"id": "b", "label": "B", "community": 1},
            {"id": "c", "label": "C", "community": 2},
            {"id": "d", "label": "D", "community": 2},
        ],
        "links": [
            {"source": "a", "target": "b"},
            {"source": "a", "target": "c"},
            {"source": "a", "target": "d"},
        ],
        "hyperedges": [],
    }
    graph_path.write_text(json.dumps(graph), encoding="utf-8")
    output, details = build_global_summary(graph_path, 2)
    summary = json.loads(output.read_text(encoding="utf-8"))
    assert details["summary_nodes"] == 2
    assert {node["community"] for node in summary["nodes"]} == {1, 2}
    assert summary["graph"]["global_summary"]["original_nodes"] == 4

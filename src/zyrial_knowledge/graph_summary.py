import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


def build_global_summary(graph_path: Path, max_nodes: int) -> Tuple[Path, Dict[str, int]]:
    with graph_path.open("r", encoding="utf-8") as handle:
        graph = json.load(handle)
    nodes: List[Dict[str, Any]] = graph.get("nodes") or []
    links: List[Dict[str, Any]] = graph.get("links") or []
    if len(nodes) <= max_nodes:
        return graph_path, {
            "original_nodes": len(nodes),
            "summary_nodes": len(nodes),
            "summary_links": len(links),
        }

    degree: Dict[str, int] = defaultdict(int)
    by_id = {str(node.get("id")): node for node in nodes if node.get("id") is not None}
    for link in links:
        source = str(link.get("source") or "")
        target = str(link.get("target") or "")
        if source in by_id:
            degree[source] += 1
        if target in by_id:
            degree[target] += 1

    ranked = sorted(by_id, key=lambda node_id: (-degree[node_id], node_id))
    community_best: Dict[str, str] = {}
    for node_id in ranked:
        community = str(by_id[node_id].get("community", ""))
        if community not in community_best:
            community_best[community] = node_id
    selected: Set[str] = set(list(community_best.values())[:max_nodes])
    for node_id in ranked:
        if len(selected) >= max_nodes:
            break
        selected.add(node_id)

    summary_nodes = [node for node in nodes if str(node.get("id")) in selected]
    summary_links = [
        link
        for link in links
        if str(link.get("source")) in selected and str(link.get("target")) in selected
    ]
    hyperedges = [
        edge
        for edge in graph.get("hyperedges") or []
        if set(str(node_id) for node_id in edge.get("nodes") or []).issubset(selected)
    ]
    graph_metadata = dict(graph.get("graph") or {})
    graph_metadata["global_summary"] = {
        "method": "highest-degree-plus-community-representatives-v1",
        "original_nodes": len(nodes),
        "selected_nodes": len(summary_nodes),
        "original_links": len(links),
        "selected_links": len(summary_links),
    }
    graph_metadata["hyperedges"] = hyperedges
    summary = {
        **graph,
        "graph": graph_metadata,
        "nodes": summary_nodes,
        "links": summary_links,
        "hyperedges": hyperedges,
    }
    output = graph_path.parent / "global-summary.json"
    output.write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    output.chmod(0o600)
    return output, {
        "original_nodes": len(nodes),
        "summary_nodes": len(summary_nodes),
        "summary_links": len(summary_links),
    }

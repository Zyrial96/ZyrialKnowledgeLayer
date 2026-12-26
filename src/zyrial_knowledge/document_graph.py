import hashlib
import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
REQUIREMENT = re.compile(r"\b([A-Z][A-Z0-9]{1,15}-\d{1,4})\b")
MARKDOWN_LINK = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")


def _identifier(*parts: str) -> str:
    digest = hashlib.sha1("\0".join(parts).encode("utf-8")).hexdigest()[:16]
    return "n_%s" % digest


def _node(
    node_id: str,
    label: str,
    file_type: str,
    source_file: str,
    source_location: Optional[str],
    community: int,
) -> Dict[str, Any]:
    return {
        "id": node_id,
        "label": label,
        "norm_label": label.casefold(),
        "file_type": file_type,
        "source_file": source_file,
        "source_location": source_location,
        "community": community,
    }


def _edge(
    source: str,
    target: str,
    relation: str,
    source_file: str,
    source_location: Optional[str],
    confidence: str = "EXTRACTED",
) -> Dict[str, Any]:
    score = 1.0 if confidence == "EXTRACTED" else 0.8
    return {
        "source": source,
        "target": target,
        "relation": relation,
        "confidence": confidence,
        "confidence_score": score,
        "source_file": source_file,
        "source_location": source_location,
        "weight": 1,
    }


def _commit(path: Path) -> Optional[str]:
    process = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    return process.stdout.strip() if process.returncode == 0 else None


def build_document_graph(path: Path) -> Dict[str, Any]:
    root = path.resolve()
    output = root / "graphify-out"
    output.mkdir(parents=True, exist_ok=True)
    document_paths = sorted(
        candidate
        for candidate in root.rglob("*")
        if candidate.is_file()
        and candidate.suffix.lower() in (".md", ".rst", ".txt")
        and not any(
            part in {".git", ".next", "dist", "graphify-out", "node_modules"}
            for part in candidate.relative_to(root).parts
        )
    )
    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    node_ids: Set[str] = set()
    edge_keys: Set[Tuple[str, str, str]] = set()
    file_nodes: Dict[str, str] = {}
    requirements: Dict[str, str] = {}
    pending_file_links: List[Tuple[str, str, int]] = []

    def add_node(value: Dict[str, Any]) -> None:
        if value["id"] not in node_ids:
            node_ids.add(value["id"])
            nodes.append(value)

    def add_edge(value: Dict[str, Any]) -> None:
        key = (value["source"], value["target"], value["relation"])
        if value["source"] != value["target"] and key not in edge_keys:
            edge_keys.add(key)
            links.append(value)

    for community, document_path in enumerate(document_paths):
        relative = document_path.relative_to(root).as_posix()
        file_id = _identifier("file", relative)
        file_nodes[relative] = file_id
        add_node(
            _node(file_id, document_path.stem, "document", relative, None, community)
        )
        try:
            text = document_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        heading_stack: List[Tuple[int, str]] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            heading = HEADING.match(line)
            current_parent = heading_stack[-1][1] if heading_stack else file_id
            if heading:
                level = len(heading.group(1))
                label = re.sub(r"\s+#+$", "", heading.group(2)).strip()
                heading_id = _identifier("heading", relative, str(line_number), label)
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                parent = heading_stack[-1][1] if heading_stack else file_id
                add_node(
                    _node(
                        heading_id,
                        label,
                        "section",
                        relative,
                        "line:%d" % line_number,
                        community,
                    )
                )
                add_edge(
                    _edge(parent, heading_id, "contains", relative, "line:%d" % line_number)
                )
                heading_stack.append((level, heading_id))
                current_parent = heading_id
            for requirement in REQUIREMENT.findall(line):
                requirement_id = requirements.get(requirement)
                if requirement_id is None:
                    requirement_id = _identifier("requirement", requirement)
                    requirements[requirement] = requirement_id
                    add_node(
                        _node(
                            requirement_id,
                            requirement,
                            "requirement",
                            relative,
                            "line:%d" % line_number,
                            community,
                        )
                    )
                add_edge(
                    _edge(
                        current_parent,
                        requirement_id,
                        "mentions",
                        relative,
                        "line:%d" % line_number,
                    )
                )
            for target in MARKDOWN_LINK.findall(line):
                pending_file_links.append((relative, target, line_number))

    for source_relative, target_value, line_number in pending_file_links:
        target_path = (root / source_relative).parent.joinpath(target_value).resolve()
        try:
            target_relative = target_path.relative_to(root).as_posix()
        except ValueError:
            continue
        target_id = file_nodes.get(target_relative)
        if target_id:
            add_edge(
                _edge(
                    file_nodes[source_relative],
                    target_id,
                    "references",
                    source_relative,
                    "line:%d" % line_number,
                )
            )

    payload = {
        "directed": True,
        "multigraph": False,
        "graph": {
            "hyperedges": [],
            "builder": "zyrial-knowledge deterministic-document-graph-v1",
            "source_root": str(root),
            "generated_at": time.time(),
        },
        "nodes": nodes,
        "links": links,
        "hyperedges": [],
        "built_at_commit": _commit(root),
    }
    graph_path = output / "graph.json"
    graph_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    graph_path.chmod(0o600)
    return {
        "graph": str(graph_path),
        "documents": len(document_paths),
        "nodes": len(nodes),
        "links": len(links),
    }

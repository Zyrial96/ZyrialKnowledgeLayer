import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set

from .document_graph import build_document_graph
from .graph_summary import build_global_summary
from .indexer import exclusive_lock
from .life_graph import build_life_graph


MANIFESTS = {
    "Cargo.toml",
    "Package.swift",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "package.json",
    "pyproject.toml",
}

CODE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cs", ".css", ".go", ".h", ".hpp", ".html",
    ".java", ".js", ".jsx", ".kt", ".kts", ".php", ".py", ".rb", ".rs",
    ".scala", ".sh", ".sql", ".swift", ".ts", ".tsx", ".vue",
}
DOCUMENT_EXTENSIONS = {".md", ".pdf", ".rst", ".txt"}


def _excluded(path: Path, excluded_names: Set[str], vault: str) -> bool:
    if str(path).startswith(vault):
        return True
    return any(part in excluded_names for part in path.parts)


def _content_counts(path: Path, excluded_names: Set[str], limit: int = 10) -> Dict[str, int]:
    code_count = 0
    document_count = 0
    for current_root, directories, files in os.walk(str(path)):
        directories[:] = [name for name in directories if name not in excluded_names]
        for file_name in files:
            suffix = Path(file_name).suffix.lower()
            if suffix in CODE_EXTENSIONS:
                code_count += 1
            elif suffix in DOCUMENT_EXTENSIONS:
                document_count += 1
            if code_count >= limit and document_count >= limit:
                return {"code": code_count, "documents": document_count}
    return {"code": code_count, "documents": document_count}


def _slug(path: Path) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", path.name.lower()).strip("-") or "project"
    digest = hashlib.sha1(str(path).encode("utf-8")).hexdigest()[:8]
    return "%s-%s" % (base, digest)


def _git_remote(path: Path) -> str:
    if not (path / ".git").exists():
        return ""
    process = subprocess.run(
        ["git", "-C", str(path), "remote", "get-url", "origin"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    return process.stdout.strip() if process.returncode == 0 else ""


def discover_projects(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    roots = [Path(value).expanduser() for value in config.get("project_roots") or []]
    excluded_names = set(config.get("project_excluded_directories") or [])
    vault = str(Path(str(config.get("vault", ""))).expanduser())
    excluded_paths = {
        str(Path(value).expanduser().resolve())
        for value in config.get("excluded_project_paths") or []
    }
    candidates: Dict[Path, Dict[str, bool]] = {}
    for root in roots:
        if not root.exists():
            continue
        for current_root, directories, files in os.walk(str(root)):
            current = Path(current_root)
            relative_depth = len(current.relative_to(root).parts)
            has_git = ".git" in directories or (current / ".git").is_file()
            has_manifest = bool(MANIFESTS.intersection(files))
            directories[:] = [
                name
                for name in directories
                if name not in excluded_names and not name.startswith(".derivedData")
            ]
            if relative_depth > 5:
                directories[:] = []
                continue
            if _excluded(current, excluded_names, vault):
                directories[:] = []
                continue
            if str(current.resolve()) in excluded_paths:
                continue
            if has_git or has_manifest:
                counts = _content_counts(current, excluded_names)
                if counts["code"] > 0 or counts["documents"] > 0:
                    candidates[current.resolve()] = {
                        "has_git": has_git,
                        "has_manifest": has_manifest,
                        "has_code": counts["code"] > 0,
                        "has_documents": counts["documents"] > 0,
                    }
    ordered = sorted(candidates, key=lambda value: (len(value.parts), str(value)))
    filtered: List[Path] = []
    remotes: Dict[Path, str] = {}
    for candidate in ordered:
        parent_candidates = [parent for parent in filtered if candidate.is_relative_to(parent)]
        parent_has_manifest = any(candidates[parent]["has_manifest"] for parent in parent_candidates)
        if parent_has_manifest and not candidates[candidate]["has_git"]:
            continue
        remote = _git_remote(candidate)
        duplicate_parent = any(
            remote
            and candidate.is_relative_to(parent)
            and remotes.get(parent) == remote
            for parent in filtered
        )
        if duplicate_parent:
            continue
        filtered.append(candidate)
        remotes[candidate] = remote
    return [
        {
            "path": str(path),
            "slug": _slug(path),
            "has_graph": (path / "graphify-out" / "graph.json").exists(),
            "has_code": candidates[path]["has_code"],
            "has_documents": candidates[path]["has_documents"],
        }
        for path in filtered
    ]


def _graph_lock_path(config: Dict[str, Any]) -> Path:
    configured = config.get("graph_lock")
    if configured:
        return Path(str(configured)).expanduser()
    return Path.home() / ".graphify" / ".zyrial-sync.lock"


def _merge_life_graph(config: Dict[str, Any]) -> Dict[str, Any]:
    summary = build_life_graph(config)
    alias = str(config.get("life_graph_global_alias", "personal-life"))
    merge = subprocess.run(
        ["graphify", "global", "add", str(summary["graph"]), "--as", alias],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=int(config.get("life_graph_merge_timeout_seconds", 900)),
    )
    summary["global_alias"] = alias
    summary["global_merge_output"] = merge.stdout[-2000:]
    summary["global_merge_returncode"] = merge.returncode
    summary["ok"] = bool(summary.get("ok")) and merge.returncode == 0
    for path in (
        Path.home() / ".graphify" / "global-graph.json",
        Path.home() / ".graphify" / "global-manifest.json",
    ):
        if path.exists():
            os.chmod(str(path), 0o600)
    return summary


def sync_life_graph(config: Dict[str, Any]) -> Dict[str, Any]:
    with exclusive_lock(_graph_lock_path(config)):
        return _merge_life_graph(config)


def _sync_graphs_unlocked(config: Dict[str, Any]) -> Dict[str, Any]:
    life_graph = _merge_life_graph(config)
    projects = discover_projects(config)
    registry_path = Path(str(config["project_registry"])).expanduser()
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    results = []
    for project_index, project in enumerate(projects, start=1):
        path = Path(project["path"])
        started = time.time()
        print(
            "[%d/%d] Graphify: %s" % (project_index, len(projects), path),
            file=sys.stderr,
            flush=True,
        )
        semantic_documents = not project["has_code"]
        graph_path = path / "graphify-out" / "graph.json"
        if semantic_documents:
            try:
                summary = build_document_graph(path)
                process = subprocess.CompletedProcess(
                    ["deterministic-document-graph", str(path)],
                    0,
                    stdout=json.dumps(summary, ensure_ascii=False),
                )
            except Exception as error:
                process = subprocess.CompletedProcess(
                    ["deterministic-document-graph", str(path)],
                    1,
                    stdout="Document graph failed: %s" % error,
                )
            command = process.args
        elif project["has_graph"]:
            command = ["graphify", "update", str(path)]
        else:
            command = ["graphify", "extract", str(path)]
            if project["has_code"]:
                command.append("--code-only")
            else:
                command.extend(
                    ["--backend", "ollama-json", "--model", "qwen3.5-graphify:latest", "--max-concurrency", "1"]
                )
        environment = os.environ.copy()
        if not project["has_code"]:
            environment["GRAPHIFY_MAX_OUTPUT_TOKENS"] = "2048"
            environment["OLLAMA_API_KEY"] = "ollama-local"
        if not semantic_documents:
            try:
                process = subprocess.run(
                    command,
                    cwd=str(path),
                    env=environment,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=int(config.get("graph_timeout_seconds", 3600)),
                )
            except subprocess.TimeoutExpired as error:
                output = error.stdout or ""
                if isinstance(output, bytes):
                    output = output.decode("utf-8", errors="replace")
                process = subprocess.CompletedProcess(
                    command,
                    124,
                    stdout=(output + "\nGraphify timed out"),
                )
        summary_details: Dict[str, int] = {}
        if process.returncode == 0 and graph_path.exists():
            merge_graph, summary_details = build_global_summary(
                graph_path, int(config.get("global_graph_max_nodes", 10000))
            )
            merge = subprocess.run(
                ["graphify", "global", "add", str(merge_graph), "--as", project["slug"]],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )
            if merge.returncode != 0:
                process = merge
        if process.returncode == 0 and graph_path.exists():
            os.chmod(str(graph_path), 0o600)
        hook_ok = False
        if process.returncode == 0 and graph_path.exists() and (path / ".git").exists():
            hook = subprocess.run(
                ["graphify", "hook", "install"],
                cwd=str(path),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
            hook_ok = hook.returncode == 0
        results.append(
            {
                **project,
                "ok": process.returncode == 0 and graph_path.exists(),
                "returncode": process.returncode,
                "duration_seconds": round(time.time() - started, 3),
                "output_tail": process.stdout[-2000:],
                "graph": str(graph_path),
                "global_summary": summary_details,
                "hook_installed": hook_ok,
            }
        )
    payload = {
        "generated_at": time.time(),
        "project_count": len(projects),
        "success_count": sum(1 for result in results if result["ok"]),
        "life_graph": life_graph,
        "projects": results,
    }
    registry_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(str(registry_path), 0o600)
    global_graph = Path.home() / ".graphify" / "global-graph.json"
    if global_graph.exists():
        os.chmod(str(global_graph), 0o600)
    global_manifest = Path.home() / ".graphify" / "global-manifest.json"
    if global_manifest.exists():
        os.chmod(str(global_manifest), 0o600)
    return payload


def sync_graphs(config: Dict[str, Any]) -> Dict[str, Any]:
    with exclusive_lock(_graph_lock_path(config)):
        return _sync_graphs_unlocked(config)

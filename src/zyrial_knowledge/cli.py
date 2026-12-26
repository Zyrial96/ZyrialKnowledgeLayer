import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from .config import DEFAULT_CONFIG_PATH, load_config
from .indexer import sync
from .projects import discover_projects, sync_graphs, sync_life_graph
from .store import KnowledgeStore, OllamaEmbeddings
from .verify import verify


def _read_store_and_embedder(config: Dict[str, Any]) -> tuple:
    database = Path(str(config["database"]))
    embedder = OllamaEmbeddings(
        str(config.get("ollama_url", "http://127.0.0.1:11434")),
        str(config["embedding_model"]),
        int(config.get("embedding_timeout", 600)),
    )
    dimensions = KnowledgeStore.stored_dimensions(database)
    if (dimensions == 0) != (config.get("index_mode") == "fulltext"):
        raise ValueError("Profile type does not match the index.")
    store = KnowledgeStore(database, dimensions, read_only=True)
    return store, embedder


def main() -> None:
    parser = argparse.ArgumentParser(description="Local personal knowledge layer")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init-example", help="Create a new, isolated fulltext profile")
    init.add_argument("directory", type=Path)
    sync_parser = subparsers.add_parser("sync")
    sync_parser.add_argument(
        "--source",
        choices=(
            "all", "documents", "codex", "claude", "opencode",
            "antigravity", "hermes", "email", "apple-messages", "apple-mail",
            "apple-notes", "apple-contacts", "apple-calendar",
            "browser-history", "paperless", "homeassistant", "unraid",
        ),
        default="all",
    )
    search_parser = subparsers.add_parser("search")
    search_parser.add_argument("query")
    search_parser.add_argument("--limit", type=int, default=8)
    search_parser.add_argument("--source-type", default="")
    search_parser.add_argument(
        "--search-mode",
        choices=("hybrid", "fulltext"),
        default="fulltext",
    )
    subparsers.add_parser("stats")
    subparsers.add_parser("health")
    subparsers.add_parser("projects")
    subparsers.add_parser("graph-sync")
    subparsers.add_parser("life-graph-sync")
    subparsers.add_parser("verify")
    subparsers.add_parser("rebuild")
    for action in ("backup", "restore"):
        subparsers.add_parser(action).add_argument("directory", type=Path)

    args = parser.parse_args()
    if args.command == "init-example":
        from .profile import init_example
        print(json.dumps({"config": str(init_example(args.directory))}))
        return
    config = load_config(Path(args.config))
    if args.command in {"backup", "restore", "rebuild"}:
        from .profile_recovery import maintain
        try:
            result = maintain(config, args.command, getattr(args, "directory", None))
        except (OSError, ValueError, RuntimeError) as error:
            parser.error("Maintenance failed (%s)" % type(error).__name__)
    elif config.get("index_mode") == "fulltext" and args.command not in {"sync", "search", "health", "stats", "verify"}:
        parser.error("Use a supported fulltext profile command")
    elif config.get("index_mode") == "fulltext" and args.command in {"stats", "health", "verify"} and not Path(config["database"]).exists():
        from .profile import failure
        result = {"ok": False, "last_success": None, "last_failure": failure(config) or None}
    elif args.command == "sync":
        result = sync(config, args.source)
        if (
            config.get("sync_life_graph_after_index", False)
            and not result.get("errors")
            and result.get("integrity", {}).get("ok")
        ):
            try:
                result["life_graph"] = sync_life_graph(config)
            except Exception as error:
                result["errors"].append(
                    {"source": "life-graph", "error": str(error)[:500]}
                )
    elif args.command == "projects":
        result = {"projects": discover_projects(config)}
    elif args.command == "graph-sync":
        result = sync_graphs(config)
    elif args.command == "life-graph-sync":
        result = sync_life_graph(config)
    elif args.command == "verify" and config.get("index_mode") != "fulltext":
        result = verify(config)
    else:
        store, embedder = _read_store_and_embedder(config)
        try:
            if args.command == "search":
                if config.get("index_mode") == "fulltext":
                    from .profile import search
                    if args.search_mode != "fulltext":
                        parser.error("Only fulltext search is enabled")
                    results = search(store, config, args.query, args.limit, args.source_type)
                elif args.search_mode == "fulltext":
                    results = store.search_fulltext(
                        args.query,
                        args.limit,
                        args.source_type,
                    )
                else:
                    if not store.dimensions:
                        parser.error("Hybrid search is disabled in this profile")
                    vector = embedder.embed_query(args.query)
                    results = store.search(
                        args.query,
                        vector,
                        args.limit,
                        args.source_type,
                    )
                result = {
                    **({} if config.get("index_mode") == "fulltext" else {"query": args.query}),
                    "search_mode": args.search_mode,
                    "results": results,
                }
            elif not store.dimensions:
                from .profile import status
                result = status(store, config)
            elif args.command == "stats":
                result = store.stats()
            else:
                result = {
                    "embedding": embedder.probe(store.dimensions),
                    "store": store.stats(),
                    "integrity": store.health_integrity(),
                }
        finally:
            store.close()
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    failed = False
    if args.command in {"sync", "rebuild"}:
        failed = bool(result.get("errors")) or not bool(result.get("integrity", {}).get("ok"))
    elif args.command == "graph-sync":
        failed = (
            int(result.get("success_count", 0)) != int(result.get("project_count", 0))
            or not bool(result.get("life_graph", {}).get("ok"))
        )
    elif args.command == "life-graph-sync":
        failed = not bool(result.get("ok"))
    elif args.command == "verify":
        failed = not bool(result.get("ok"))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

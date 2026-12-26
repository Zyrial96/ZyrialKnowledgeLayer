import json
import os
from pathlib import Path
from typing import Any, Dict


DEFAULT_CONFIG_PATH = Path.home() / ".config" / "zyrial-knowledge" / "config.json"


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        config = json.load(handle)
    if config.get("index_mode") == "fulltext":
        from .profile import resolve_profile
        return resolve_profile(path.resolve().parent, config)
    required = ("database", "embedding_model", "document_roots")
    missing = [key for key in required if not config.get(key)]
    if missing:
        raise ValueError("Missing configuration keys: " + ", ".join(missing))
    return config


def ensure_private_path(path: Path, directory: bool = False) -> None:
    if directory:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(str(path), 0o700)
        return
    if path.exists():
        os.chmod(str(path), 0o600)

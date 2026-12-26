from typing import Any, Dict

from zyrial_knowledge.indexer import embedding_chars_for_source


def test_embedding_chars_resolves_per_source_then_global_default() -> None:
    config: Dict[str, Any] = {
        "embedding_chars": 1000,
        "paperless_embedding_chars": 12000,
        "email_embedding_chars": 6000,
    }

    assert embedding_chars_for_source(config, "paperless") == 12000
    assert embedding_chars_for_source(config, "email") == 6000
    assert embedding_chars_for_source(config, "document") == 1000


def test_embedding_chars_defaults_to_unlimited_and_clamps_negative() -> None:
    assert embedding_chars_for_source({}, "paperless") == 0
    assert (
        embedding_chars_for_source(
            {"paperless_embedding_chars": -10},
            "paperless",
        )
        == 0
    )

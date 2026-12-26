from typing import Any, Dict, List

import pytest

from zyrial_knowledge.indexer import iter_sources
from zyrial_knowledge.models import Document


@pytest.mark.parametrize(
    "selected,config_key,iterator_name,source_type",
    (
        ("apple-messages", "apple_messages", "iter_apple_messages", "apple_messages"),
        ("apple-mail", "apple_mail", "iter_apple_mail", "apple_mail"),
        ("apple-notes", "apple_notes", "iter_apple_notes", "apple_notes"),
        ("apple-contacts", "apple_contacts", "iter_apple_contacts", "apple_contacts"),
        ("apple-calendar", "apple_calendar", "iter_apple_calendar", "apple_calendar"),
    ),
)
def test_apple_source_is_selectable_and_opt_in_for_all(
    monkeypatch: pytest.MonkeyPatch,
    selected: str,
    config_key: str,
    iterator_name: str,
    source_type: str,
) -> None:
    document = Document(
        source_type=source_type,
        source_uri="%s://test/record" % source_type.replace("_", "-"),
        title="Apple source",
        content="Apple source content",
    )
    calls: List[Dict[str, Any]] = []

    def fake_iterator(settings: Dict[str, Any]) -> List[Document]:
        calls.append(settings)
        return [document]

    monkeypatch.setattr(
        "zyrial_knowledge.indexer.%s" % iterator_name,
        fake_iterator,
    )
    config = {"document_roots": [], config_key: {"enabled": True}}

    assert list(iter_sources(config, selected)) == [document]
    config[config_key]["enabled"] = False
    assert list(iter_sources(config, selected)) == []

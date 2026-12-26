from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class Document:
    source_type: str
    source_uri: str
    title: str
    content: str
    project: str = ""
    session_id: str = ""
    created_at: Optional[float] = None
    modified_at: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

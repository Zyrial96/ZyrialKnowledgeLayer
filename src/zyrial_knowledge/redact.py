import re
from typing import List, Tuple


SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(
            r"(?i)\b(password|passwort|passwd|pwd|api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|client[_-]?secret|private[_-]?key)\b"
            r"(\s*[=:]\s*|\s+)(?!\[REDACT)([^\s,;\"']{6,})"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"""(?ix)(\b(?:password|passwort|passwd|pwd|api[_-]?key|access[_-]?token|
                       refresh[_-]?token|client[_-]?secret|private[_-]?key)\b["']?\s*[=:]\s*)
            (["'])(?!\[REDACT)(?:\\.|(?!\2)[^\\\r\n])*\2"""
        ),
        r"\1\2[REDACTED_SECRET]\2",
    ),
    (
        re.compile(r"(?i)\b(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|"
            r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9_-]{12,}|"
            r"(?:ghp|gho)_[A-Za-z0-9]{16,}|"
            r"github_pat_[A-Za-z0-9_]{16,}|"
            r"xox[baprs]-[A-Za-z0-9-]{16,}|"
            r"AIza[A-Za-z0-9_-]{16,})\b"
        ),
        "[REDACTED_API_TOKEN]",
    ),
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)(https?://[^\s:/]+:)[^@\s/]+(@)"),
        r"\1[REDACTED_PASSWORD]\2",
    ),
]


def redact_secrets(text: str) -> Tuple[str, int]:
    result = text
    total = 0
    key_value_pattern, key_value_replacement = SECRET_PATTERNS[0]
    while True:
        updated, count = key_value_pattern.subn(key_value_replacement, result)
        total += count
        if not count:
            break
        if updated == result:
            raise RuntimeError("Secret redaction did not make progress")
        result = updated
    for pattern, replacement in SECRET_PATTERNS[1:]:
        result, count = pattern.subn(replacement, result)
        total += count
    return result, total

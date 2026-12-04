import hashlib
import re
from dataclasses import dataclass

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("api_key", re.compile(r"\b(?:sk|pk|ghp|xoxb)_[A-Za-z0-9_\-]{12,}\b")),
    ("db_uri", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:@/]+:[^\s@/]+@[^\s/]+\S*")),
]


@dataclass(frozen=True)
class RedactionReport:
    sanitized_text: str
    findings: dict[str, int]
    original_sha256: str
    sanitized_sha256: str


def redact_text(text: str, mask: str = "[REDACTED]") -> RedactionReport:
    digest_before = hashlib.sha256(text.encode("utf-8")).hexdigest()
    findings: dict[str, int] = {}
    current = text

    for label, pattern in RULES:
        matches = pattern.findall(current)
        if matches:
            findings[label] = len(matches)
            current = pattern.sub(f"{label.upper()}={mask}", current)

    digest_after = hashlib.sha256(current.encode("utf-8")).hexdigest()
    return RedactionReport(
        sanitized_text=current,
        findings=findings,
        original_sha256=digest_before,
        sanitized_sha256=digest_after,
    )

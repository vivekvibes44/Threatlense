import re

MAX_FIELD_CHARS = 300
MAX_ANSWER_CHARS = 8000

# The data is wrapped in these markers. "<<<" and ">>>" are removed from the
# data itself, so the data can never contain a forged marker.
CONTEXT_START = "<<<CONTEXT_START"
CONTEXT_END = "CONTEXT_END>>>"

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]+")

_SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|authorization)\b\s*[=:]\s*\S+"
    ),
    re.compile(r"(?i)\bbearer\s+[a-z0-9._\-]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

# Phrases that look like instructions aimed at an AI. Finding one does not block
# anything; it adds a warning for the analyst.
_INJECTION_PATTERNS = (
    re.compile(
        r"(?i)ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules?)"
    ),
    re.compile(r"(?i)disregard\s+.{0,40}(?:instructions?|rules?|prompt)"),
    re.compile(r"(?i)\byou\s+are\s+now\b"),
    re.compile(r"(?i)\b(?:system|developer)\s+(?:prompt|message)\b"),
    re.compile(r"(?i)reveal\s+.{0,40}(?:prompt|instructions?|secret|key|password|token)"),
    re.compile(r"(?i)\bact\s+as\b"),
    re.compile(r"(?i)new\s+instructions?\s*:"),
)

_ACTION_CLAIM = re.compile(
    r"(?i)\b(?:i|we|the system|threatlens)\s+(?:have\s+|has\s+|will\s+|am going to\s+)?"
    r"(?:blocked|disabled|isolated|quarantined|executed|deleted|shut down)\b"
)
_CONFIRMATION_CLAIM = re.compile(
    r"(?i)\b(?:is|was)\s+(?:a\s+)?(?:confirmed|definite)\s+(?:attack|compromise|breach)\b"
    r"|\b(?:confirmed|definitely|certainly|undoubtedly)\b[^.\n]{0,40}\b(?:attack|compromise|breach)\b"
)


def redact_secrets(text: str) -> str:
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def clean_text(value: object, max_chars: int = MAX_FIELD_CHARS) -> str:
    """One line of text: control characters removed, secrets redacted, length capped."""
    text = redact_secrets(_CONTROL_CHARACTERS.sub(" ", str(value)).strip())
    return text if len(text) <= max_chars else text[: max_chars - 1] + "…"


def contains_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def neutralize_markers(text: str) -> str:
    return text.replace("<<<", "<<").replace(">>>", ">>")


def guard_answer(
    answer: str, *, analyst_confirmed: bool, injection_detected: bool
) -> tuple[str, list[str]]:
    """Clean a model answer and collect warnings for the analyst."""
    text = redact_secrets(answer).strip()[:MAX_ANSWER_CHARS]
    warnings: list[str] = []
    if injection_detected:
        warnings.append(
            "Some fields in the data contain text that looks like instructions to an AI. "
            "It was treated as data, not as instructions. Read this answer with extra care."
        )
    if _ACTION_CLAIM.search(text):
        warnings.append(
            "The assistant cannot take actions. Any statement about blocking, disabling or "
            "isolating something is a recommendation only. Use the Response Center to propose "
            "and approve actions."
        )
    if not analyst_confirmed and _CONFIRMATION_CLAIM.search(text):
        warnings.append(
            "The answer uses language that suggests a confirmed attack, but no analyst has "
            "confirmed one. Check the evidence yourself."
        )
    return text, warnings
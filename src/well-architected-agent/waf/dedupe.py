"""Cross-source de-duplication of findings that describe the same issue in different words."""

from __future__ import annotations

import re

from .models import Finding

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "being", "by", "can", "consider", "configure", "configuring",
    "enable", "enabled", "ensure", "for", "from", "has", "have", "in", "is", "it", "its", "of", "on", "or",
    "should", "that", "the", "their", "this", "to", "use", "using", "when", "where", "with", "your", "azure",
    "applicable", "add", "set", "improve",
}
SIMILARITY_THRESHOLD = 0.5
_WORD = re.compile(r"[a-z0-9]+")


def _stem(word: str) -> str:
    for suffix in ("ancy", "ant", "ies", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            return word[: -len(suffix)] + ("y" if suffix == "ies" else "")
    return word


def tokens(text: str, ignore: set[str] | None = None) -> set[str]:
    words = {_stem(word) for word in _WORD.findall(text.lower()) if word not in STOPWORDS}
    return words - ignore if ignore else words


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def resource_type_tokens(resource_type: str) -> set[str]:
    """Words naming the resource type ('Microsoft.KeyVault/vaults' -> key, vault) don't distinguish issues."""
    return tokens(_CAMEL.sub(" ", resource_type.replace(".", " ").replace("/", " ")))


def similar_titles(first: str, second: str, ignore: set[str] | None = None) -> bool:
    """Overlap coefficient of meaningful words; requires at least two shared words."""
    a, b = tokens(first, ignore), tokens(second, ignore)
    shared = a & b
    if len(shared) < 2:
        return False
    return len(shared) / min(len(a), len(b)) >= SIMILARITY_THRESHOLD


def find_duplicate(candidate: Finding, primaries: list[Finding]) -> Finding | None:
    """Return the primary finding (same resource and pillar) that reports the same issue, if any."""
    ignore = resource_type_tokens(candidate.resource_type)
    for primary in primaries:
        if primary.pillar == candidate.pillar and similar_titles(candidate.title, primary.title, ignore):
            return primary
    return None

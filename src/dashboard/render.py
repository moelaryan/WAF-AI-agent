"""Render agent Markdown to safe HTML and split remediation into tabs."""

from __future__ import annotations

import re

from markdown_it import MarkdownIt

# html=False escapes any raw HTML in model output; markdown-it also rejects javascript: and data: links.
_md = MarkdownIt("commonmark", {"html": False, "linkify": False, "typographer": False}).enable("table").enable("strikethrough")

SECTION_KEYS = {
    "portal": re.compile(r"portal", re.IGNORECASE),
    "cli": re.compile(r"\bcli\b|command", re.IGNORECASE),
    "bicep": re.compile(r"bicep|iac|infrastructure as code", re.IGNORECASE),
    "notes": re.compile(r"note|trade-?off|verif|prerequisite", re.IGNORECASE),
}
_HEADING = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)


def to_html(markdown: str) -> str:
    html = _md.render(markdown or "")
    return html.replace("<a href=", '<a target="_blank" rel="noopener noreferrer" href=')


def split_sections(markdown: str) -> dict[str, str]:
    """Split on level-2 headings into portal, cli, bicep, and notes; text before the first heading goes to notes."""
    sections: dict[str, list[str]] = {key: [] for key in SECTION_KEYS}
    matches = list(_HEADING.finditer(markdown or ""))
    preamble = (markdown[: matches[0].start()] if matches else markdown or "").strip()
    if preamble:
        sections["notes"].append(preamble)
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(markdown)
        body = markdown[match.end() : end].strip()
        key = next((k for k, pattern in SECTION_KEYS.items() if pattern.search(match.group(1))), "notes")
        sections[key].append(body if key != "notes" else f"### {match.group(1)}\n\n{body}")
    return {key: "\n\n".join(parts).strip() for key, parts in sections.items()}

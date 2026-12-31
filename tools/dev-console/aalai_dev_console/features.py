"""Read the repo's FEATURES.md as data for the "What's built" page.

Only the file's own shapes are read: the platform version line, the two component tables, and the bullets
under each ``### `` heading. Everything comes out as plain text, with the Markdown marks removed.
"""
from __future__ import annotations

import re

PLATFORM = re.compile(r"^Platform version:\s*\**([0-9A-Za-z.\-+]+)")
BULLET = re.compile(r"^( *)- (.*)$")
VERSIONS = re.compile(r"^`\[([^\]·]+)·([^\]]+)\]`\s*")
PLANNED = re.compile(r"^Planned in Plan \d+")


def _plain(text: str) -> str:
    return text.replace("`", "").replace("**", "").strip()


def _cells(line: str) -> list[str]:
    return [_plain(cell) for cell in line.strip().strip("|").split("|")]


def parse(markdown: str) -> dict:
    platform = None
    components: list[dict] = []
    planned: list[dict] = []
    sections: list[dict] = []
    table = None  # (rows to fill, column names) of the table being read
    section = None
    open_items: list[tuple[int, dict]] = []  # (indent, item) of the bullets a deeper one can belong to

    for line in markdown.splitlines():
        if match := PLATFORM.match(line):
            platform = match.group(1)
        if line.startswith("|"):
            cells = _cells(line)
            if cells[:3] == ["Component", "Feature", "Version"]:
                table = (components, ("name", "feature", "version", "status"))
            elif cells[:3] == ["Component", "Feature", "Plan"]:
                table = (planned, ("name", "feature", "plan"))
            elif table and not all(set(cell) <= set("-: ") for cell in cells):
                table[0].append(dict(zip(table[1], cells)))
            continue
        table = None
        if line.startswith("#"):
            section, open_items = None, []
            if line.startswith("### "):
                section = {"title": _plain(line[4:]), "entries": []}
                sections.append(section)
            continue
        if section is None or not line.strip():
            continue
        match = BULLET.match(line)
        if not match:  # a wrapped line belongs to the bullet above it
            if open_items and line.startswith(" "):
                open_items[-1][1]["text"] += " " + _plain(line)
            continue
        indent, text = len(match.group(1)), match.group(2)
        while open_items and open_items[-1][0] >= indent:
            open_items.pop()
        versions = VERSIONS.match(text)
        if versions:
            text = text[versions.end():]
        item = {"text": _plain(text), "children": []}
        parent = open_items[-1][1] if open_items else None
        item["planned"] = bool(PLANNED.match(item["text"])) or bool(parent and parent["planned"])
        if parent:
            parent["children"].append(item)
        else:
            item["component_version"] = versions.group(1).strip() if versions else None
            item["platform_version"] = versions.group(2).strip() if versions else None
            section["entries"].append(item)
        open_items.append((indent, item))

    return {"platform": platform, "components": components, "planned": planned, "sections": sections}

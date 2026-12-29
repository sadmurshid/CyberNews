"""Import / export sources as standard OPML (interoperable with any RSS reader)."""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

from . import config


def export_opml() -> str:
    cfg = config.load()
    sources = cfg.get("sources", [])
    # group by category
    groups: dict[str, list[dict]] = {}
    for s in sources:
        groups.setdefault(s.get("category", "Uncategorised"), []).append(s)

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<opml version="2.0">',
        "  <head>",
        "    <title>CyberNews sources</title>",
        f"    <dateCreated>{time.strftime('%a, %d %b %Y %H:%M:%S %z')}</dateCreated>",
        "  </head>",
        "  <body>",
    ]
    for cat, items in groups.items():
        lines.append(f'    <outline text="{escape(cat)}" title="{escape(cat)}">')
        for s in items:
            kind = "video/youtube" if s.get("type") == "video" else "rss"
            lines.append(
                f'      <outline type="{kind}" text="{escape(s.get("name",""))}" '
                f'title="{escape(s.get("name",""))}" xmlUrl="{escape(s.get("url",""))}"/>'
            )
        lines.append("    </outline>")
    lines += ["  </body>", "</opml>"]
    return "\n".join(lines)


def import_opml(text: str) -> int:
    """Merge feeds from an OPML string into config. Returns #added."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return 0
    cfg = config.load()
    existing = {s.get("url") for s in cfg.get("sources", [])}
    added = 0

    def walk(node, category):
        nonlocal added
        for child in node:
            if child.tag != "outline":
                continue
            xml_url = child.get("xmlUrl")
            text_attr = child.get("text") or child.get("title") or ""
            if xml_url:
                if xml_url not in existing:
                    typ = "video" if "youtube" in (child.get("type") or "").lower() \
                        or "youtube.com/feeds" in xml_url else "news"
                    cfg["sources"].append({
                        "name": text_attr or xml_url,
                        "type": typ,
                        "category": category or "Imported",
                        "url": xml_url,
                    })
                    existing.add(xml_url)
                    added += 1
            else:
                walk(child, text_attr or category)

    body = root.find("body")
    if body is not None:
        walk(body, "Imported")
    if added:
        config.save(cfg)
    return added

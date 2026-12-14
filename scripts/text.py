"""Site copy from text.yml. t() gives plain text; md() renders Markdown.

A value written as "@include/about.md" is read from include/about.md at the repo root.
"""
from pathlib import Path

import markdown
import yaml

ROOT = Path(__file__).resolve().parent.parent
T = yaml.safe_load((ROOT / "text.yml").read_text())


def t(path, **kw):
    """Text at a dotted path, include files resolved, {placeholders} filled from kw."""
    node = T
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(f"text.yml has no {path}")
        node = node[part]
    if not isinstance(node, str):
        return node
    text = (ROOT / node[1:].strip()).read_text() if node.startswith("@include/") else node
    return text.strip().format(**kw) if kw else text.strip()


def md(path, inline=False, **kw):
    """Markdown at a dotted path as HTML; inline drops the wrapping <p> of a one-paragraph text."""
    html = markdown.markdown(t(path, **kw), extensions=["sane_lists"])
    if inline and html.startswith("<p>") and html.endswith("</p>") and html.count("<p>") == 1:
        return html[3:-4]
    return html

"""Site copy from text.yml: t("home.intro", sites=10) returns the text with placeholders filled."""
from pathlib import Path

import yaml

T = yaml.safe_load((Path(__file__).resolve().parent.parent / "text.yml").read_text())


def t(path, **kw):
    node = T
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(f"text.yml has no {path}")
        node = node[part]
    if isinstance(node, str):
        return node.strip().format(**kw) if kw else node.strip()
    return node

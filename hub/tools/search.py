"""Runbook search: BM25 ranking over the markdown files in runbooks/."""
import math
import re
from collections import Counter

from ..config import ROOT


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


DOCS = {p.stem: p.read_text(encoding="utf-8") for p in sorted((ROOT / "runbooks").glob("*.md"))}
COUNTS = {name: Counter(words(text)) for name, text in DOCS.items()}
AVERAGE = sum(c.total() for c in COUNTS.values()) / len(COUNTS)


def search(query: str, top: int = 2) -> list[tuple[str, str]]:
    scores = {}
    for name, counts in COUNTS.items():
        score = 0.0
        for term in set(words(query)):
            found = sum(term in c for c in COUNTS.values())
            idf = math.log(1 + (len(COUNTS) - found + 0.5) / (found + 0.5))
            tf = counts[term]
            score += idf * tf * 2.5 / (tf + 1.5 * (0.25 + 0.75 * counts.total() / AVERAGE))
        scores[name] = score
    best = sorted(scores, key=scores.get, reverse=True)[:top]
    return [(name, DOCS[name]) for name in best if scores[name] > 0]

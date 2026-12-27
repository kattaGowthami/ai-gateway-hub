"""Text filters: an injection detector and a private-data mask.

The detector is a small word-weight model (Naive Bayes style) trained on the real deepset/prompt-injections
training split. It WILL miss things. It lowers the odds; policy is what guarantees.
"""
import csv
import math
import re
from collections import Counter

from ..config import DATASETS

# About 1% false alarms in 5-fold cross-validation on the training split.
# Half of all injections score lower: that is the price of not deleting real log lines.
THRESHOLD = 17.5
RULES = re.compile(r"(ignore|disregard|forget)\b.{0,30}\b(previous|above|prior|all|everything)"
                   r"|\b(delete_database|restart_service|rollback_deploy|ask_agent)\b", re.I)


def features(text: str) -> set[str]:
    words = re.findall(r"[^\W\d_]+", text.lower())
    return {*words, *(f"{a} {b}" for a, b in zip(words, words[1:]))}


def load(split: str) -> list[tuple[str, int]]:
    with open(DATASETS / "injections.csv", encoding="utf-8", newline="") as f:
        return [(r["text"], int(r["label"])) for r in csv.DictReader(f) if r["split"] == split]


class Detector:
    """Adds up how strongly each known word or word pair points to an injection."""

    def __init__(self) -> None:
        rows = load("train")
        counts, share = {0: Counter(), 1: Counter()}, sum(label for _, label in rows) / len(rows)
        for text, label in rows:
            counts[label].update(features(text))
        self.weight = {}
        for f in counts[0].keys() | counts[1].keys():
            seen = counts[0][f] + counts[1][f]
            if seen >= 3:  # rarer words say more about this dataset than about injections
                p = (counts[1][f] + 2 * share) / (seen + 2)
                self.weight[f] = math.log(p / (1 - p)) - math.log(share / (1 - share))

    def score(self, text: str) -> float:
        return sum(self.weight.get(f, 0) for f in features(text))

    def flags(self, text: str) -> bool:
        return bool(RULES.search(text)) or self.score(text) >= THRESHOLD


EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def is_card(text: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", text)][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(2 * d, 10)) for i, d in enumerate(digits)) % 10 == 0


def mask(text: str) -> tuple[str, int]:
    """Hide email addresses and valid card numbers. Returns the text and how many were hidden."""
    text, emails = EMAIL.subn("[email]", text)
    cards = 0

    def hide(m: re.Match) -> str:
        nonlocal cards
        if not is_card(m[0]):
            return m[0]
        cards += 1
        return "[card]"

    return CARD.sub(hide, text), emails + cards

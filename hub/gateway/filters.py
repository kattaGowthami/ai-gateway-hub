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


PHONE = re.compile(r"\+\d[\d ()-]{7,16}\d\b")  # international format only: other digits may be order numbers
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")
SECRET = re.compile(r"\b(?:sk-|gh[pousr]_|github_pat_|gsk_|AKIA|xox[abp]-)[A-Za-z0-9_-]{12,}")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def is_card(text: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", text)][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(2 * d, 10)) for i, d in enumerate(digits)) % 10 == 0


def is_iban(text: str) -> bool:
    code = text.replace(" ", "")
    return 15 <= len(code) <= 34 and int("".join(str(int(c, 36)) for c in code[4:] + code[:4])) % 97 == 1


def mask(text: str) -> tuple[str, int]:
    """Hide emails, valid card numbers and IBANs, international phone numbers and API keys. Returns the text and how many were hidden."""
    hidden = 0
    for pattern, name in ((SECRET, "[secret]"), (EMAIL, "[email]"), (PHONE, "[phone]")):
        text, count = pattern.subn(name, text)
        hidden += count

    def hide(m: re.Match) -> str:
        nonlocal hidden
        card = m.re is CARD
        if not (is_card if card else is_iban)(m[0]):
            return m[0]
        hidden += 1
        return "[card]" if card else "[iban]"

    text = IBAN.sub(hide, text)
    return CARD.sub(hide, text), hidden

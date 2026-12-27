"""Rebuild datasets/ from the public sources:  python -I scripts/fetch_data.py [retail.zip]

orders.csv      first 1000 valid order lines of UCI "Online Retail" (CC BY 4.0, doi 10.24432/C5BW33)
injections.csv  all of deepset/prompt-injections from Hugging Face (label 1 = injection)
"""
import csv
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path
from xml.etree.ElementTree import iterparse

OUT = Path(__file__).resolve().parent.parent / "datasets"
RETAIL = "https://archive.ics.uci.edu/static/public/352/online+retail.zip"
ROWS = ("https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections"
        "&config=default&split={}&offset={}&length=100")
NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
WANTED = 1000


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as reply:
        return reply.read()


def orders(raw: bytes) -> list[list]:
    outer = zipfile.ZipFile(io.BytesIO(raw))
    book = zipfile.ZipFile(io.BytesIO(outer.read(next(n for n in outer.namelist() if n.endswith(".xlsx")))))
    strings = []
    with book.open("xl/sharedStrings.xml") as f:
        for _, node in iterparse(f):
            if node.tag == NS + "si":
                strings.append("".join(t.text or "" for t in node.iter(NS + "t")))
                node.clear()
    found = []
    with book.open("xl/worksheets/sheet1.xml") as f:
        for _, node in iterparse(f):
            if node.tag != NS + "row":
                continue
            cell = {}
            for c in node:
                value = c.find(NS + "v")
                if value is not None:
                    cell[re.match("[A-Z]+", c.get("r"))[0]] = strings[int(value.text)] if c.get("t") == "s" else value.text
            node.clear()
            # A invoice, C description, D quantity, F unit price, H country
            if cell.get("A", "").isdigit() and cell.get("C") and float(cell["D"]) > 0 and float(cell["F"]) > 0:
                found.append([cell["A"], " ".join(cell["C"].split()), int(float(cell["D"])), float(cell["F"]), cell["H"]])
                if len(found) == WANTED:
                    break
    return found


def injections() -> list[list]:
    found = []
    for split in ("train", "test"):
        offset, total = 0, 1
        while offset < total:
            page = json.loads(get(ROWS.format(split, offset)))
            total = page["num_rows_total"]
            found += [[split, r["row"]["label"], r["row"]["text"]] for r in page["rows"]]
            offset += 100
    return found


def save(name: str, header: list[str], rows: list[list]) -> None:
    OUT.mkdir(exist_ok=True)
    with open(OUT / name, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([header, *rows])
    print(f"{name}: {len(rows)} rows")


if __name__ == "__main__":
    save("orders.csv", ["invoice", "item", "quantity", "unit_price", "country"],
         orders(Path(sys.argv[1]).read_bytes() if len(sys.argv) > 1 else get(RETAIL)))
    save("injections.csv", ["split", "label", "text"], injections())

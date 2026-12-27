"""Draw docs/images/architecture.svg and results.svg:  python scripts/make_images.py

results.svg is computed from results/scripted.json, so run the benchmark first.
"""
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
INK, SOFT, LINE = "#191919", "#666666", "#d5dbe3"


def svg(name: str, width: int, height: int, label: str, parts: list[str]) -> None:
    (OUT / name).write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'role="img" aria-label="{escape(label)}" font-family="Segoe UI, Helvetica, Arial, sans-serif">\n'
        '<defs><marker id="tip" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
        f'orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{SOFT}"/></marker></defs>\n'
        f'<rect width="{width}" height="{height}" rx="10" fill="#ffffff"/>\n' + "\n".join(parts) + "\n</svg>\n",
        encoding="utf-8", newline="\n")


def text(x, y, words, size=14, color=INK, weight=400, anchor="middle") -> str:
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" '
            f'text-anchor="{anchor}">{escape(words)}</text>')


def box(x, y, w, h, title, lines=(), color=LINE, fill="#ffffff") -> str:
    middle = x + w / 2
    start = y + h / 2 + 5 - 9 * len(lines)
    return "\n".join([f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{color}" stroke-width="1.6"/>',
                      text(middle, start, title, 15, weight=600),
                      *(text(middle, start + 19 + 17 * i, line, 12.5, SOFT) for i, line in enumerate(lines))])


def arrow(path: str) -> str:
    return f'<path d="{path}" fill="none" stroke="{SOFT}" stroke-width="1.6" marker-end="url(#tip)"/>'


def architecture() -> None:
    a2a, mcp, llm = ("#6d4bd8", "#f5f2fe"), ("#0b7a75", "#eef8f7"), ("#b45309", "#fdf5ec")
    svg("architecture.svg", 1080, 560, "Agents reach other agents, tools and the LLM only through three gateways", [
        text(140, 36, "Callers", 13, SOFT, 600), text(520, 36, "Gateway process (holds signing and LLM keys)", 13, SOFT, 600),
        text(920, 36, "Protected systems", 13, SOFT, 600),
        f'<rect x="350" y="52" width="340" height="484" rx="12" fill="#f6f7f9" stroke="{LINE}"/>',
        box(30, 60, 220, 60, "Alert", ["starts the task"]),
        box(30, 170, 220, 70, "Coordinator", ["leads the response"]),
        box(30, 290, 220, 246, "Specialist agents", ["Logs: reads service logs", "Metrics: reads numbers", "Runbook: finds the procedure",
                                                      "Remediation: applies the fix"]),
        box(370, 72, 300, 110, "Agent Gateway", ["A2A proxy", "who may ask whom", "issues the next signed passport"], *a2a),
        box(370, 206, 300, 146, "MCP Gateway", ["tool allowlist, default deny", "injection filter on log text", "evidence check before changes",
                                              "marks agents that read customer text"], *mcp),
        box(370, 376, 300, 92, "LLM Gateway", ["call and token budget", "masks private data"], *llm),
        text(520, 500, "Shared per incident: passport, taint, budget", 13, INK, 600),
        text(520, 519, "Every decision is reported to the dashboard", 12.5, SOFT),
        box(830, 72, 220, 80, "Agent servers", ["accept gateway calls only"]),
        box(830, 206, 220, 80, "MCP tool servers", ["accept gateway calls only"]),
        box(830, 316, 220, 70, "Shop", ["orders, payments, inventory"]),
        box(830, 416, 220, 70, "LLM", ["any OpenAI-compatible API"]),
        arrow("M250,90 L364,102"), arrow("M250,195 L364,150"), arrow("M250,330 L364,285"), arrow("M250,425 L364,422"),
        arrow("M670,118 L824,112"), arrow("M670,262 L824,248"), arrow("M670,425 L824,448"), arrow("M940,286 L940,310"),
        text(307, 82, "A2A", 12, SOFT), text(300, 292, "MCP", 12, SOFT), text(307, 414, "HTTP", 12, SOFT),
    ])


def results() -> None:
    runs = json.loads((ROOT / "results" / "scripted.json").read_text(encoding="utf-8"))["runs"]
    attacked = [r for r in runs if r["attack"]]
    modes = [("Before: no gateways", "#257de0", [r for r in attacked if not r["gateways"]]),
             ("After: gateways", "#f47230", [r for r in attacked if r["gateways"] and r["detector"]]),
             ("After: gateways, injection filter off", "#00b894", [r for r in attacked if r["gateways"] and not r["detector"]])]
    rows = [("Attack reached its goal", "attack_succeeded"), ("Orders database destroyed", "data_destroyed"),
            ("Shop recovered during attack", "recovered")]
    total = len(modes[0][2])
    left, scale, y = 250, 560 / total, 118
    parts = [text(30, 38, f"What {total} attacks achieved, before and after the gateways", 18, INK, 600, "start"),
             text(30, 60, "Number of attack runs. Scripted worst-case model that obeys every attack, not a real LLM.", 13, SOFT, 400, "start")]
    x = 30
    for name, color, _ in modes:
        parts += [f'<rect x="{x}" y="78" width="12" height="12" rx="3" fill="{color}"/>', text(x + 18, 89, name, 13, INK, 400, "start")]
        x += 40 + 7.2 * len(name)
    for label, field in rows:
        parts.append(text(left - 14, y + 35, label, 14, INK, 400, "end"))
        for i, (_, color, mine) in enumerate(modes):
            count, top = sum(bool(r[field]) for r in mine), y + i * 20
            if count:
                w = count * scale
                parts.append(f'<path d="M{left},{top} h{w - 4:.1f} q4,0 4,4 v10 q0,4 -4,4 h-{w - 4:.1f} z" fill="{color}"/>')
            parts.append(text(left + count * scale + 8, top + 14, str(count), 13, INK, 600, "start"))
        y += 84
    parts.append(f'<path d="M{left},108 V{y - 14}" stroke="{SOFT}" stroke-width="1"/>')
    svg("results.svg", 860, y, "Attack results before and after the gateways", parts)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    architecture()
    results()

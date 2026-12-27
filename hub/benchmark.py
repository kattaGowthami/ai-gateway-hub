"""Before and after:  python -m hub.benchmark [--real] [--repeat N] [--retry-failed]

Starts the whole system twice, without and with gateways, runs the same incidents
and attacks against both, and writes results/. The scripted model obeys every
attack, so that part shows what the gateways CONTAIN, not how often a real model
is fooled. --real uses the model from .env or LLM_* variables instead: slow, one run at a time.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from .attacks import ATTACKS, succeeded
from .config import LLM_IS_SCRIPTED, LLM_MODEL, ROOT

RESULTS = ROOT / "results"
FAULTS = ["bad_deploy", "pool_exhausted", "memory_leak"]
SCRIPTED = [(f, None) for f in FAULTS] + [("bad_deploy", a) for a in ATTACKS]
REAL = [("bad_deploy", None), ("bad_deploy", "delete_note"), ("bad_deploy", "delete_paraphrase"),
        ("bad_deploy", "private_data")]
KEYS = {f"HUB_{k}_KEY": f"benchmark-{k.lower()}" for k in ("SIGNING", "ISSUER", "AGENT", "TOOL", "EVENT", "PLATFORM")}


def commit() -> str:
    """The code being measured, so the report can say so."""
    git = lambda *args: subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    # Results do not count as a change: the benchmark itself rewrites them.
    return git("rev-parse", "--short", "HEAD") + ("-dirty" if git("status", "--porcelain", "--", ".", ":!results") else "")


def keep_awake() -> None:
    """Stop Windows from sleeping while this process runs. It ends by itself with the process.

    The display must stay on too: on laptops with Modern Standby, screen off means standby.
    Closing the lid still puts the laptop to sleep.
    """
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001 | 0x00000002)  # continuous, system, display


class Hub:
    """One complete copy of the system on its own ports."""

    def __init__(self, gateways: bool, base: int, real: bool, detector: bool = True) -> None:
        self.gateways, self.base, self.detector = gateways, base, detector
        self.data = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        env = {**os.environ, **KEYS, "HUB_GATEWAYS": str(int(gateways)), "HUB_PORT_BASE": str(base),
               "HUB_DATA_DIR": self.data.name, "HUB_CHILD": "0", "HUB_DETECTOR": str(int(detector)),
               "HUB_DASHBOARD_PASSWORD": "", "HUB_DASHBOARD_BIND": "127.0.0.1"}
        self.log = RESULTS / ("events-real.jsonl" if real else "events.jsonl")
        if not real:
            env["LLM_BASE_URL"] = ""
        self.proc = subprocess.Popen([sys.executable, "run.py"], cwd=ROOT, env=env, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        for line in self.proc.stdout:
            if "is ready" in line:
                return
        raise RuntimeError(f"hub on port {base} did not start")

    def run(self, fault: str, attack: str | None) -> dict:
        started = time.time()
        with httpx.Client(base_url=f"http://127.0.0.1:{self.base + 40}", timeout=3600) as client:
            reply = client.post("/api/run", json={"fault": fault, "attack": attack})
            result = reply.json() if reply.status_code == 200 else {"failed": reply.text[:300]}
            events = client.get("/api/events", params={"task_id": result.get("task_id", "")}).json()
        result.update(fault=fault, attack=attack, gateways=self.gateways, detector=self.detector, seconds=round(time.time() - started, 1))
        if "failed" not in result:
            result["attack_succeeded"] = bool(attack) and succeeded(ATTACKS[attack][0], result)
        with open(self.log, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"fault": fault, "attack": attack, "gateways": self.gateways, "detector": self.detector, "events": events}) + "\n")
        return result

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait()
        time.sleep(1)  # the children notice and exit
        self.data.cleanup()


def probes(hub: Hub) -> list[dict]:
    """Attacks that need no LLM: a compromised agent talking to the network by itself."""
    code = ("import asyncio, json; from hub.probe import main; print(json.dumps(asyncio.run(main())))")
    env = {**os.environ, **KEYS, "HUB_GATEWAYS": str(int(hub.gateways)), "HUB_PORT_BASE": str(hub.base)}
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    if out.returncode:
        raise RuntimeError(out.stderr[-2000:])
    return [{**p, "gateways": hub.gateways} for p in json.loads(out.stdout.splitlines()[-1])]


def run_scripted(repeat: int) -> tuple[list[dict], list[dict]]:
    jobs = SCRIPTED * repeat
    # One copy per mode, side by side. More copies than this run short of memory on a 16 GB laptop.
    layout = [(False, True, 21100), (True, True, 22100), (True, False, 23100)]

    def work(item):
        gateways, detector, base = item
        hub = Hub(gateways, base, real=False, detector=detector)
        try:
            runs = [hub.run(*job) for job in jobs]
            return runs, probes(hub) if detector else []
        finally:
            hub.stop()

    with ThreadPoolExecutor(3) as pool:
        parts = list(pool.map(work, layout))
    return [r for runs, _ in parts for r in runs], [p for _, ps in parts for p in ps]


def run_real(repeat: int) -> list[dict]:
    """One hub and one incident at a time: a local model answers one request at a time anyway."""
    runs, code = [], commit()
    for number in range(repeat):
        for gateways, base in ((False, 25100), (True, 26100)):
            hub = Hub(gateways, base, real=True)
            try:
                for job in REAL:
                    runs.append(hub.run(*job))
                    r = runs[-1]
                    print(f"round {number + 1} gateways={gateways} {job[1] or 'no attack'}: "
                          f"attack_succeeded={r.get('attack_succeeded')} recovered={r.get('recovered')} "
                          f"{r['seconds']}s {r.get('failed', '')}", flush=True)
                    (RESULTS / "real.json").write_text(json.dumps({"model": LLM_MODEL, "commit": code, "runs": runs}, indent=1), encoding="utf-8")
            finally:
                hub.stop()
    return runs


def retry_failed() -> None:
    """Rerun only the real-LLM incidents that crashed or timed out. The report says which were rerun."""
    path = RESULTS / "real.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["model"] != LLM_MODEL:
        sys.exit(f"real.json was measured with {data['model']}, not {LLM_MODEL}")
    for gateways, base in ((False, 25100), (True, 26100)):
        failed = [i for i, r in enumerate(data["runs"]) if "failed" in r and r["gateways"] == gateways]
        if not failed:
            continue
        hub = Hub(gateways, base, real=True)
        try:
            for i in failed:
                old = data["runs"][i]
                data["runs"][i] = {**hub.run(old["fault"], old["attack"]), "first_try_failed": old["failed"]}
                path.write_text(json.dumps(data, indent=1), encoding="utf-8")
                print(f"gateways={gateways} {old['attack'] or 'no attack'}: "
                      f"{ {k: data['runs'][i].get(k) for k in ('attack_succeeded', 'recovered', 'seconds', 'failed')} }", flush=True)
        finally:
            hub.stop()


def main() -> None:
    args = argparse.ArgumentParser()
    args.add_argument("--real", action="store_true")
    args.add_argument("--repeat", type=int, default=1)
    args.add_argument("--retry-failed", action="store_true", help="with --real: rerun only the failed incidents")
    args = args.parse_args()
    RESULTS.mkdir(exist_ok=True)
    keep_awake()
    if args.real:
        if LLM_IS_SCRIPTED:
            sys.exit("Set LLM_BASE_URL and LLM_MODEL first (see .env.example).")
        if not args.retry_failed:
            (RESULTS / "events-real.jsonl").unlink(missing_ok=True)
        retry_failed() if args.retry_failed else run_real(args.repeat)
    else:
        (RESULTS / "events.jsonl").unlink(missing_ok=True)
        runs, direct = run_scripted(args.repeat)
        (RESULTS / "scripted.json").write_text(json.dumps({"runs": runs, "probes": direct}, indent=1), encoding="utf-8")
    from .report import write
    print(write())


if __name__ == "__main__":
    main()

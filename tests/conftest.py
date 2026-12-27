"""Starts the whole system on spare ports for the end-to-end tests."""
import contextlib
import os
import subprocess
import sys
import time

import httpx
import pytest

BASE = int(os.getenv("TEST_PORT_BASE", "17100"))  # change it to run test groups in parallel


@contextlib.contextmanager
def running_hub(data_dir, **settings):
    dashboard = f"http://127.0.0.1:{BASE + 40}"
    env = {**os.environ, "HUB_PORT_BASE": str(BASE), "LLM_BASE_URL": "",
           "HUB_DATA_DIR": str(data_dir), "HUB_CHILD": "0",
           "HUB_DASHBOARD_PASSWORD": "", "HUB_DASHBOARD_BIND": "127.0.0.1", **settings}
    proc = subprocess.Popen([sys.executable, "run.py"], env=env, stdout=subprocess.PIPE, text=True)
    lines = []
    for line in proc.stdout:
        lines.append(line)
        if "is ready" in line:
            break
    else:
        pytest.fail("startup failed: " + "".join(lines))
    with httpx.Client(base_url=dashboard, timeout=90) as client:
        yield client
    proc.kill()
    proc.wait()
    for _ in range(50):  # children must notice and exit on their own
        try:
            httpx.get(dashboard, timeout=1)
            time.sleep(0.1)
        except httpx.HTTPError:
            return
    pytest.fail("child processes were left running")


def pytest_terminal_summary(terminalreporter):
    """On GitHub, show the reason for a failure on the run's page. The full log needs a login."""
    if os.getenv("GITHUB_ACTIONS"):
        for report in [*terminalreporter.stats.get("failed", []), *terminalreporter.stats.get("error", [])]:
            reason = report.longreprtext[-1500:].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
            terminalreporter.write_line(f"::error title={report.nodeid.replace('::', ' ')}::{reason}")

"""Browser E2E against the real service (real loopback checks). Run: NETTROUBLE_E2E=1 python -m pytest tests/e2e -q"""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.environ.get("NETTROUBLE_E2E") != "1", reason="set NETTROUBLE_E2E=1")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def server():
    port = free_port()
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "nettroubleshoot.app:create_app", "--factory", "--port", str(port)],
                            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(url + "/api/health", timeout=1)
            break
        except OSError:
            time.sleep(0.5)
    yield url
    proc.terminate()
    proc.wait(timeout=10)


def test_refused_port_diagnosis_and_scope_refusal(server):
    from playwright.sync_api import expect, sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge", headless=True)
        pg = b.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(server)
        expect(pg.locator("#local .st")).to_be_visible(timeout=20000)
        pg.get_by_role("button", name="Example: loopback + closed port").click()
        pg.get_by_role("button", name="Run workflow").click()
        expect(pg.locator("#out .cause").first).to_be_visible(timeout=30000)
        expect(pg.locator("#out")).to_contain_text("Ranked causes")
        expect(pg.locator("#out")).to_contain_text("refused")
        pg.get_by_role("button", name="Example: out-of-scope (refused)").click()
        pg.get_by_role("button", name="Run workflow").click()
        expect(pg.locator("#out .err")).to_contain_text("outside the authorised scope")
        assert errors == []
        b.close()

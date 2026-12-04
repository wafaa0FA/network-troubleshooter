"""Capture real screenshots and a demo recording of the running troubleshooter (Playwright + Edge).

Usage: python scripts/capture.py --url http://127.0.0.1:8800 --shots screenshots --out demo/demo.webm --tmp DIR
Targets are loopback only (a closed local port and localhost), so every trace comes from real probes.
"""
import argparse
import shutil
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8800")
    ap.add_argument("--shots", default="screenshots")
    ap.add_argument("--out", default="demo/demo.webm")
    ap.add_argument("--tmp", default=None)
    a = ap.parse_args()
    shots = Path(a.shots)
    shots.mkdir(parents=True, exist_ok=True)
    tmp = Path(a.tmp or tempfile.mkdtemp(prefix="nt-demo-"))
    tmp.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge", headless=True)
        ctx = b.new_context(viewport={"width": 1280, "height": 860}, record_video_dir=str(tmp), record_video_size={"width": 1280, "height": 860}, color_scheme="dark")
        pg = ctx.new_page()
        pg.goto(a.url)
        pg.wait_for_selector("#local .st")
        pg.wait_for_timeout(1500)
        pg.get_by_role("button", name="Example: loopback + closed port").click()
        pg.get_by_role("button", name="Run workflow").click()
        pg.wait_for_selector("#out .cause")
        pg.wait_for_timeout(2500)
        pg.get_by_role("button", name="Example: out-of-scope (refused)").click()
        pg.get_by_role("button", name="Run workflow").click()
        pg.wait_for_selector("#out .err")
        pg.wait_for_timeout(2000)
        ctx.close()
        video = Path(pg.video.path())
        pg = b.new_page(viewport={"width": 1300, "height": 900}, color_scheme="dark")
        pg.goto(a.url)
        pg.wait_for_selector("#local .st")
        pg.get_by_role("button", name="Example: loopback + closed port").click()
        pg.get_by_role("button", name="Run workflow").click()
        pg.wait_for_selector("#out .cause")
        pg.wait_for_timeout(500)
        pg.screenshot(path=str(shots / "diagnosis-refused-port.png"), full_page=True)
        pg2 = b.new_page(viewport={"width": 1300, "height": 900}, color_scheme="dark")
        pg2.goto(a.url)
        pg2.wait_for_selector("#local .st")
        pg2.get_by_role("button", name="Example: out-of-scope (refused)").click()
        pg2.get_by_role("button", name="Run workflow").click()
        pg2.wait_for_selector("#out .err")
        pg2.screenshot(path=str(shots / "scope-refusal.png"), full_page=True)
        pg3 = b.new_page(viewport={"width": 420, "height": 900}, color_scheme="dark")
        pg3.goto(a.url)
        pg3.wait_for_selector("#local .st")
        pg3.screenshot(path=str(shots / "mobile.png"), full_page=True)
        b.close()
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(video), out)
    print("wrote", out)


if __name__ == "__main__":
    main()

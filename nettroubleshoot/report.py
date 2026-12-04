"""Explanations and the Markdown technical report.

Explanations are deterministic text built from the step results (always available). When a local model is configured
(Ollama on loopback), it may rewrite the explanation for a technician, but the facts and root-cause ranking always come
from the rules: the model only phrases them, and its output is labelled as AI-assisted.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def template_explanation(target: str, steps: list[dict], causes: list[dict]) -> str:
    top = causes[0]
    failed = [s["check"] for s in steps if s["status"] == "fail"]
    lines = [f"For {target}, the most likely cause is: {top['title']} (confidence {top['confidence']})."]
    if failed:
        lines.append("Failed checks: " + ", ".join(failed) + ".")
    if len(causes) > 1:
        lines.append("Other hypotheses to rule out: " + "; ".join(c["title"] for c in causes[1:3]) + ".")
    lines.append("Verify the suggested actions in order; each step narrows the cause.")
    return " ".join(lines)


def llm_explanation(prompt: str, url: str | None = None, model: str | None = None, timeout: int = 60) -> str | None:
    """Ask a LOCAL model to rephrase. Returns None when unavailable; never sends data off the machine."""
    base = (url or os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")).rstrip("/")
    host = urllib.parse.urlparse(base).hostname or ""
    if host not in LOOPBACK:
        return None
    body = json.dumps({"model": model or os.environ.get("NETTROUBLE_MODEL", "qwen2.5:7b-instruct"), "prompt": prompt, "stream": False,
                       "options": {"temperature": 0, "num_predict": 220}}).encode()
    req = urllib.request.Request(base + "/api/generate", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read()).get("response", "").strip() or None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def explain(target: str, steps: list[dict], causes: list[dict], use_llm: bool = False) -> dict:
    base = template_explanation(target, steps, causes)
    if not use_llm:
        return {"text": base, "mode": "template"}
    facts = "\n".join(f"- {s['check']}: {s['status']} - {s['summary']}" for s in steps)
    hyp = "\n".join(f"- {c['title']} ({c['confidence']})" for c in causes[:3])
    prompt = ("Rewrite the following network diagnosis as three plain sentences for a technician. Do not add facts, "
              "do not change the ranking, and keep the hypotheses as hypotheses.\n\nFacts:\n" + facts + "\n\nHypotheses:\n" + hyp)
    out = llm_explanation(prompt)
    if out:
        return {"text": out, "mode": "ai-assisted (local model)", "template": base}
    return {"text": base, "mode": "template (local model unavailable)"}


def markdown_report(target: str, port: int | None, target_ip: str | None, gateway: str | None, steps: list[dict], causes: list[dict], expl: dict) -> str:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    L = ["# Network troubleshooting report", "", f"- Generated: {now}", f"- Target: `{target}`" + (f" port {port}" if port else ""),
         f"- Resolved address: {target_ip or 'n/a'}", f"- Default gateway: {gateway or 'n/a'}",
         "- Scope: private, loopback or link-local targets only; checks were read-only.", "",
         "## Summary", "", expl["text"], f"_Explanation mode: {expl['mode']}._", "", "## Likely causes (ranked)", ""]
    for c in causes:
        L += [f"{c['rank']}. **{c['title']}** - confidence {c['confidence']}", "   - Evidence:"] + [f"     - {e}" for e in c["evidence"]]
        L += ["   - Next actions:"] + [f"     - {a}" for a in c["actions"]]
    L += ["", "## Workflow trace", "", "| # | Check | Status | Result |", "|---|---|---|---|"]
    for i, s in enumerate(steps, 1):
        L.append(f"| {i} | {s['check']} | {s['status']} | {s['summary'].replace('|', '/')} |")
    L += ["", "## Limitations", "",
          "- Checks reflect this vantage point only; a second location is needed to separate local from remote faults.",
          "- ICMP can be filtered; a missing reply is not proof that a host is down.",
          "- Root causes are hypotheses ranked by rules; verify each before changing configuration.", ""]
    return "\n".join(L)

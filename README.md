# Intelligent Network Troubleshooter

![Diagnosis](screenshots/diagnosis-refused-port.png)

A troubleshooting assistant for authorised lab networks. It runs **read-only** checks (adapter and DHCP facts, default-gateway echo, DNS resolution, reverse DNS, TCP connect, ICMP echo, latency and loss analysis), walks a **structured workflow** with explicit skip rules, maps the evidence to **ranked root-cause hypotheses** with actions to verify, and writes a **technical report**. An optional local model may rephrase the explanation; the facts and rankings always come from the rules.

> **Scope.** Active checks reach only private, loopback or link-local addresses. A name is resolved first and every resulting address must be in scope. The scope can be widened only with `NETTROUBLE_ALLOW_PUBLIC=1`, and only with written authorisation. Nothing changes the system configuration.

## Problem statement
First-line support often repeats the same checks in the same order, and the result depends on who runs them. A structured workflow that records each step, skips what cannot be tested, and explains which evidence supports which hypothesis makes the diagnosis repeatable and reviewable.

## Objectives
- Diagnose name, path, service and local-configuration faults with read-only checks.
- Record every step, including skipped ones and the reason for skipping.
- Rank root-cause hypotheses by evidence, with actions to verify each one.
- Produce a report a second technician can review.
- Keep active probing inside an explicit scope.

## Features
| Area | Detail |
|---|---|
| Local adapter (read-only) | parses `ipconfig.exe /all`: selects the connected IPv4 adapter with an IPv4 default gateway; detects APIPA (no DHCP lease), missing gateway, DHCP server, DNS servers |
| DNS | forward resolution through the system resolver with timing; reverse DNS |
| TCP | connect with outcome classes: open, refused (host up, service down), timeout (dropped), unreachable |
| ICMP | echo with reply count, loss and times (Windows and Unix output parsed) |
| Latency | mean, p95, max, jitter and loss with pass/warn/fail bands |
| Workflow | local config → gateway echo → name resolution → target echo → port connect → latency; skip rules keep the trace honest |
| Root causes | 13 rules (DHCP failure, gateway configuration, gateway down, name not found, resolver failure, target path, service down, firewall drop, link loss, congestion, ...) with confidence, evidence and actions |
| Known address | when a name fails, an optional address lets the IP path be tested to separate name faults from path faults |
| Report | Markdown: summary, ranked causes, workflow trace table, limitations |
| Explanation | deterministic template; optional local-model rephrasing, labelled AI-assisted, fallback to the template |

## Architecture
```mermaid
flowchart LR
  UI[Browser UI] --> API[FastAPI]
  API --> SC[Scope guard<br/>private, loopback, link-local]
  API --> WF[Workflow state machine]
  WF --> L[Local adapter facts<br/>ipconfig, read-only]
  WF --> D[DNS]
  WF --> I[ICMP echo]
  WF --> T[TCP connect]
  WF --> LA[Latency analysis]
  WF --> RC[Root-cause rules]
  RC --> EX[Explanation: template or local model]
  RC --> RP[Markdown report]
  SC -. every probe .-> WF
```

## Technology stack
Python 3.13, FastAPI, Uvicorn, pytest, Playwright (E2E and screenshots only). Standard library for DNS, sockets and subprocess (`ping`, `ipconfig.exe`).

## Installation
```powershell
git clone <repo-url> network-troubleshooter; cd network-troubleshooter
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Usage
```powershell
python -m uvicorn nettroubleshoot.app:create_app --factory --port 8800   # http://127.0.0.1:8800
```
```powershell
curl.exe -X POST http://127.0.0.1:8800/api/diagnose -H "Content-Type: application/json" -d "{\"target\":\"127.0.0.1\",\"port\":59999}"
curl.exe -X POST http://127.0.0.1:8800/api/diagnose -H "Content-Type: application/json" -d "{\"target\":\"printer.lab.example\",\"address\":\"192.0.2.20\",\"port\":9100}"
```

## Screenshots
Real captures of the running service against loopback and this machine's own adapter.

| | |
|---|---|
| ![Diagnosis](screenshots/diagnosis-refused-port.png) | ![Scope refusal](screenshots/scope-refusal.png) |

Mobile layout: [screenshots/mobile.png](screenshots/mobile.png).

**Privacy note:** the first screenshot shows this development machine's private IPv4 address in the local-adapter panel. Review before publication.

## Testing
```powershell
python -m pytest -q                                   # offline: scope, parsing, latency, workflow, rules, API (fake checks)
$env:NETTROUBLE_LIVE="1"; python -m pytest -q -k live # real loopback TCP, ICMP, DNS and a full workflow
$env:NETTROUBLE_E2E="1"; python -m pytest tests/e2e -q  # browser test against a real server
python -m pip_audit -r requirements.txt
gitleaks dir .
```

## Actual test results
Executed 2026-12-03 (see [reports/test-results.md](reports/test-results.md)):
- **35 passed, 4 skipped** offline (the skipped tests are live and E2E, gated by environment variables).
- **3 live tests passed** on loopback (TCP open and refused, ICMP, DNS for `localhost`, full workflow).
- **1 browser E2E passed** against a real server.
- `pip-audit`: no known vulnerabilities. `gitleaks`: no leaks.
- The adapter parser was checked against the real output of this machine: it selects the Wi-Fi adapter and its IPv4 gateway.
- Defects found and fixed during development are listed in the report (adapter selection, gateway on a continuation line, ICMP step naming, name-failure path).

## Security considerations
- **Scope first.** Targets must be in scope; names are resolved and every address is checked before any probe. A name that resolves to a public address is refused.
- **Read-only.** No checks change configuration; `ipconfig.exe /all` is read, never `/renew` or `/release`.
- **No shell on user input.** Probes use argument lists; the port and host are validated before use.
- **DNS queries** go to the configured resolver and are visible to it; use only names you are authorised to query.
- The service binds to loopback and has no authentication. Do not expose it.
- Local adapter facts can reveal private addresses and gateways; treat reports as internal.

## Known limitations
- Diagnoses reflect **this vantage point**; a second location is needed to separate local from remote faults.
- ICMP can be filtered; no reply is not proof a host is down.
- The local-adapter check is Windows-only (`ipconfig.exe`); other platforms report it as skipped.
- Root-cause rules are heuristics covering common cases; they are not an exhaustive fault tree. Hypotheses must be verified.
- No SNMP, no traceroute, no packet capture, no DHCP server queries (the lease is read from the client only).
- The optional local-model explanation was not benchmarked here; when unavailable the template is used.

## Future improvements
Traceroute and MTU checks, DHCP server reachability probing, scheduled baselines and trend alerts, SNMP interface counters, a second-vantage collector, and rule evaluation on a labelled fault library.

## Repository layout
`nettroubleshoot/` package (`scope`, `checks`, `workflow`, `rootcause`, `report`, `app`, `static/`) · `samples/` (sanitised ipconfig fixtures) · `tests/` (+`tests/e2e`) · `reports/` · `screenshots/`

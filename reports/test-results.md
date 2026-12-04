# Test results - Intelligent Network Troubleshooter 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, FastAPI 0.165, Edge via Playwright. Date: 2026-12-03.

| Check | Command | Result |
|---|---|---|
| Offline suite (fakes for live probes) | `python -m pytest -q` | 35 passed, 4 skipped (live and E2E gated) |
| Live loopback suite | `NETTROUBLE_LIVE=1 python -m pytest -q -k live` | 3 passed (real TCP open/refused, ICMP, DNS localhost, full workflow) |
| Browser E2E | `NETTROUBLE_E2E=1 python -m pytest tests/e2e -q` | 1 passed (refused-port diagnosis rendered, scope refusal shown) |
| Real-output parser check | `parse_ipconfig` on this machine's `ipconfig.exe /all` | selects the connected Wi-Fi adapter and its IPv4 gateway; virtual switches with no gateway are not selected (output deleted after the check; it contained private network details) |
| Dependency audit | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| Secret scan | `gitleaks dir .` | no leaks |

## What is verified
- Scope: private, loopback and link-local allowed; public and documentation ranges refused; a name resolving to a public address refused before any probe.
- Adapter parsing: multi-line gateway and DNS values, IPv6 entries ignored for gateway/DNS, disconnected adapters never selected, APIPA and missing-gateway detection.
- Latency: mean, p95, max, jitter, loss, and bands.
- Workflow: skip rules (no gateway, IP literal, name failure without an address, no port).
- Root causes: each rule fires on its evidence; causes are ranked; every cause carries actions.
- API: diagnosis with a trace, ranked causes and a report; scope refusal (422); bad input (422); unknown report (404).

## Defects found and fixed during development
1. **Virtual adapter chosen**: the parser took the first adapter with an IPv4 address, a Hyper-V switch with no gateway, and reported "no default gateway" on a healthy PC. Selection now prefers connected adapters with an IPv4 gateway. Found by running the real output.
2. **Gateway on a continuation line**: the IPv4 gateway sat below an IPv6 link-local gateway; the parser read only the first line. Continuation lines are now read.
3. **Rules never fired**: ICMP steps were named `icmp_echo`, but the rules look for `gateway_icmp` and `target_icmp`. Steps are now renamed to their roles; a regression test covers it.
4. **Name failure could not reach the workflow**: the API resolved the target before running the workflow and returned 422 for names that do not resolve. Names are now a diagnosis result; an optional known address lets the IP path be tested.
5. **Stale test fixture**: a test still expected the old gateway address after the fixture changed; updated.

## Not tested
Non-Windows adapter facts, IPv6-only networks, DHCP server reachability, traceroute, SNMP, large subnets, concurrent diagnoses, clean-machine install, the optional local-model explanation (unavailable in this session; the template fallback was tested).

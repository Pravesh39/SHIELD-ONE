# Cybersecurity Tool Plan: "SHIELD-ONE"

## Vision
Multi-modal, autonomous security assessment platform combining network scanning, vulnerability detection, web application testing, credential/secrets scanning, compliance auditing, OSINT, and incident response — all behind a unified web UI.

*Inspired by ARTEX architecture with modular scanner orchestration.*

--- architecture overview (ARTEX-inspired)

dual-graph design
  asset graph (shared, globally scoped): domains -> subdomains -> ips -> services -> endpoints. single source of truth. deduplication + parent-child relationships.
  exploration graph (per-task, advance chain): goal -> intent -> fact -> finding -> evidence. links every scan result to the exact asset and request/response that proved it.

scanner orchestration layer
  instead of building every scanner from scratch, artex will be extended to wrap and invoke best-in-class open-source engines:

| scanner | engine/tool | output format |
|---------|-------------|---------------|
| network | nmap, masscan, zmap | xml/json |
| vulnerability | nuclei, cve-search, retire.js | json |
| web app | nikto, gobuster, xff, sqlmap (headless) | json/html |
| credential/secret | trufflehog, git-hacker, detect-secrets | json |
| compliance | openscap, custom cis/pci-dss rules | sarif/json |
| osint | theHarvester, recon-ng, builtwith | json |
| log/siem | loki/elastic query integration | json |

web ui (next.js + tailwind)
- task creation & configuration
- real-time scan progress (websocket sse)
- findings dashboard with filters, drill-down, evidence preview
- export: json, csv, sarif (for siem ingestion)
- settings: llm provider, worker count, scope rules, approval gates

key components
1. planner — reads asset graph, decomposes goals into scanner intents, checks scope/approval gates
2. workers — claim one intent, execute the scanner engine, write findings back to both graphs
3. recording proxy (mitm) — captures http traffic for web app findings, ties evidence to findings
4. scope/deny gates — argv-prefix rules, token budgets, noise governor
5. evidence store — every finding carries captured request/response; retestability

--- phase 1 — mvp (4-6 weeks)
- goal: network + vuln scanning via cli + basic web ui
- [ ] scaffold next.js + go backend (following artex patterns)
- [ ] integrate nmap + nuclei as first scanner engines
- [ ] build asset graph crud (domain/subdomain/ip service endpoint)
- [ ] create task planner that decomposes "scan this domain" into intents
- [ ] web ui: task creation, start scan, view progress bar
- [ ] basic findings list with cve summaries
- [ ] export findings as json

tech stack:
- backend: go (following artex) + postgresql
- frontend: next.js 14 + tailwind css
- scanners: nmap, nuclei (docker-wrapped for portability)
- orchestration: artex-style event-driven loop (graph changes -> planner -> workers)

--- phase 2 — web app & credential scanning (6-8 weeks)
- goal: add web app scanner, credential/secrets scanning, basic osint
- [ ] integrate nikto/gobuster for web enumeration
- [ ] integrate trufflehog + git-hacker for credential scanning
- [ ] integrate theHarvester for osint (domain, ip, breach data)
- [ ] web ui: add "web app scan" task type, osint recon task
- [ ] evidence capture: mitm proxy for http traffic during web scans
- [ ] findings: xss/sqli/ssrf detection with request/response playback
- [ ] config auditing: basic checks (default creds, open redirects)

--- phase 3 — compliance & ci/cd integration (4-5 weeks)
- goal: cis/pci-dss checks, sarif output, ci/cd gate
- [ ] implement cis benchmark checks (docker, linux, aws)
- [ ] generate sarif output for github actions/splunk ingestion
- [ ] web ui: compliance dashboard, rule pass/fail matrix
- [ ] api endpoints: post /scans, get /findings, webhook alerts
- [ ] alert routing: webhook to slack/email/splunk/elastic

--- phase 4 — advanced & production hardening (4 weeks)
- goal: multi-tenancy, approval gates, vps deployment readiness
- [ ] human-in-the-loop approval gates (approve/deny scanner intents)
- [ ] token/turn budgets per task
- [ ] multi-tenant asset graph isolation
- [ ] docker/podman deployment scripts
- [ ] vps one-click install (docker compose, systemd service)
- [ ] tls/https termination, auth (auth0/keycloak optional)
- [ ] performance: parallel worker scaling, timeout handling

--- deployment model

local -> vps workflow
1. local dev: docker compose up -d (postgresql + go backend + next.js)
2. vps: same docker compose up -d on your vps (arm64/amd64)
3. reverse proxy: nginx proxy_manager or caddy for tls
4. backup: postgresql snapshots, custom data directory

vps-ready checklist
- [ ] docker compose with proper resource limits
- [ ] systemd service file (or homebrew service)
- [ ] firewall rules (only ports 80/443 exposed)
- [ ] lets encrypt ssl certs
- [ ] environment variables for llm keys, db passwords
- [ ] log rotation, health checks

--- reference integration (from your repos)

from artex (already included)
- dual-graph architecture ✓
- llm-driven planner/worker model ✓
- recording mitm proxy ✓
- human-in-the-loop approval ✓
- postgresql-backed asset/findings graphs ✓
- next.js embedded ui ✓
- docker compose deployment ✓

from heretic (llm customization)
- could integrate heretic's abliteration/modifier logic to customize how the planner llm reasons about findings, reduces false positives, or prioritizes vulnerabilities based on your risk model.

--- risks & mitigations

| risk | mitigation |
|------|------------|
| scanner fragility (nmap/nuclei version mismatches) | docker-wrap every scanner engine; pin versions in compose |
| llm prompt injection (planner gets bad scan data) | scope gates + token budgets + output sanitization |
| mitm proxy capturing sensitive data | tls passthrough mode, redact pii before storage, optional opt-in |
| scope creep (trying to build every scanner) | phase gates: mvp -> phase 2 -> phase 3. ship value early. |
| vps resource exhaustion | resource limits in compose, worker concurrency caps, oom kills |

--- success criteria (mvp)
- [ ] add a domain -> scan runs -> finds open ports -> identifies cves -> shows in ui
- [ ] web ui responsive, scan progress updates in real-time
- [ ] findings exportable as json with evidence urls
- [ ] can deploy same docker compose to vps with minimal changes

--- next immediate steps
1. fork/clone artex into your own org (or keep in this workspace)
2. run artex locally: docker compose up -d -> verify ui at localhost:8787
3. identify which scanner engines you want first (recommend: nmap + nuclei)
4. scaffold go micro-service that wraps nmap/nuclei with artex-style graph write-back
5. build minimal next.js ui for task creation + progress viewing

*this plan leverages artex's 70%+ of your requirements and adds the remaining scanner integrations as modular extensions. the dual-graph architecture alone solves the "how do i track what was scanned, what found what, and evidence" problem that plagues most diy security tools.*

# OpenHack 2.1.1 — Enhanced Setup Package

This package installs OpenHack 2.1.1 on a new Linux server/VM, applies enhanced scanning settings on top of an existing installation, automates Trivy SCA/IaC, Semgrep, gitleaks, and deterministic CodeSec rules, and adds a deterministic black-box active-scan (DAST) layer with review skills, publishing, exports, retesting, budget guards and a download portal.

The package contains **no scan results, project data, target addresses, server addresses, or LLM API tokens**. Scan LLM and Judge LLM details are collected from the user during installation and written only to `~/.openhack/credentials.json` (chmod 600) on the target machine. Target URLs, credentials and auth profiles are supplied at runtime and are never bundled.

## Contents

```
openhack-setup/
├── examples/active-scan-workflow.yml.example   # Copy to .github/workflows/ when PAT/gh has workflow scope
├── install.sh                  # Main installer (interactive; also supports non-interactive env/args)
├── install-deps.sh             # Dependency check + installation
├── patch_openhack.py           # Quality patches for the OpenHack 2.1.1 binary (does not modify the original)
├── README.md
├── config/
│   ├── semgrep-rules.yml       # Custom Semgrep security rules
│   └── blackbox-paths.txt      # Curated high-value path wordlist for black-box fuzzing
├── skills/
│   ├── api-security/SKILL.md
│   ├── blackbox-web-recon/SKILL.md
│   ├── evidence-validation/SKILL.md
│   ├── sensitive-exposure/SKILL.md
│   └── waf-ips-bypass/SKILL.md
└── scripts/
    ├── openhack-autoresume     # Automatic partial → complete resume (cron)
    ├── openhack-sca-enrich     # Trivy SCA (CVE/CVSS/fixed/direct-transitive/reachability)
    ├── openhack-iac-enrich     # Trivy config (Dockerfile/K8s/OpenShift) + CycloneDX SBOM
    ├── openhack-sast-enrich    # Custom Semgrep rules
    ├── openhack-codesec-enrich # Deterministic hardcoded secret / weak crypto / TLS bypass / JWT / URL creds
    ├── openhack-static-enrich  # Doc/config rules + gitleaks
    ├── openhack-evidence-fix   # Evidence/line mismatch repair (non-destructive)
    ├── openhack-finalize       # Rejected cleanup, duplicate clustering, FP suppression
    ├── openhack-judge-llm      # Independent second-model judging with Judge LLM (High/Critical)
    ├── openhack-enrich-all     # Runs all steps in order (cron)
    ├── openhack-suppress       # Mark a finding as FP/suppressed
    ├── openhack-benchmark      # Scan quality summary
    ├── openhack-export         # CSV (all/high-signal/validated/needs-triage/hardening) + SARIF
    ├── openhack-repro          # Safe reproducer/test draft for validated Critical/High findings
    ├── openhack-pentest-preflight  # Docker/sandbox/tool/API/target readiness checks
    ├── openhack-pentest-ctl        # Headless engagement/run control via local dashboard API
    ├── openhack-pentest-guard      # Budget/stall watchdog for active scans (cron)
    ├── openhack-pentest-promote    # Promote validated unproven findings back into findings (cron)
    ├── openhack-active-scan        # Deterministic black-box DAST scanner
    ├── openhack-active-retest      # Replay saved scan configs and classify fixed/still reproducible
    ├── openhack-active-publish     # Publish deterministic findings into OpenHack Findings (cron)
    ├── openhack-active-export      # Unified CSV/JSON/SARIF/Markdown/HTML/ZIP export
    ├── openhack-results-server     # Lightweight export/download portal
    ├── openhack_active_lib.py      # Shared HTTP/rate-limit/scope/WAF/evidence helpers
    └── openhack_blackbox_lib.py    # Crawl/JS harvesting/fuzzing/oracle helpers
```

## Credits and License Notice

This is an **unofficial** setup and enhancement package for [OpenHack](https://github.com/openhackai/OpenHack), not affiliated with or endorsed by the OpenHack project.

OpenHack is Copyright (c) 2026 OpenHack and licensed under the **GNU Affero General Public License, version 3 only (AGPL-3.0-only)**. This package is likewise released under **AGPL-3.0-only**; see [LICENSE](LICENSE). It does not bundle the OpenHack binary; `install.sh` downloads it from the official release channel. Review the upstream [LICENSE](https://github.com/openhackai/OpenHack/blob/main/LICENSE) and source-sharing obligations before redistributing modified OpenHack builds. The scripts and configuration in this repository are independent add-ons that call or patch OpenHack at install time.

## Requirements

- Linux (x86_64 / arm64; glibc; Alpine/musl is not supported)
- **OpenHack 2.1.1** (if not installed, `install.sh` installs it automatically via the official installer)
- `python3`, `curl`, `cron`/`crontab`
- `trivy`, `gitleaks` (installed automatically from the package manager or GitHub releases)
- `semgrep` (installed automatically into a venv)
- Docker is required **only for the pentest feature**; it is not needed for source code scanning.
- Optional active-scan tools: `nuclei` (enabled by default when installed; `--no-nuclei` disables) and ZAP baseline (`zap-baseline.py`; opt-in with `--with-zap`).

`install-deps.sh` supports Debian/Ubuntu/Kali (apt), RHEL/Fedora (dnf/yum), Arch (pacman), and openSUSE (zypper); it installs missing tools, downloads trivy/gitleaks release binaries from GitHub when they are not in the package repository, installs semgrep into the `~/.local/share/openhack-semgrep` venv, and reports optional nuclei/ZAP and Docker readiness.

## Installation

```bash
unzip openhack-setup.zip
cd openhack-setup
bash install.sh
```

> Run the installation as a regular user account; `install.sh` invokes `sudo` only inside `install-deps.sh` when needed for system packages. Settings and scripts are installed under `$HOME`.

`install.sh` prompts for the following in order:
1. **Dashboard bind address:** `127.0.0.1` (default) or `0.0.0.0`
2. **Dashboard port:** default `6969`
3. **Scan LLM:** OpenAI-compatible base URL (e.g. `https://llm-host/v1`; a full `/chat/completions` URL is also accepted and trimmed automatically), model name, Authorization token
4. **Judge LLM:** base URL, model name, Authorization token (leave the URL empty to disable Judge LLM)

### Non-interactive usage

All values can be provided via flags or environment variables:

```bash
SCAN_LLM_URL="https://llm.example/v1" \
SCAN_LLM_MODEL="my-scan-model" \
SCAN_LLM_TOKEN="<scan-token>" \
JUDGE_LLM_URL="https://judge.example/v1" \
JUDGE_LLM_MODEL="my-judge-model" \
JUDGE_LLM_TOKEN="<judge-token>" \
OPENHACK_BIND_HOST="127.0.0.1" OPENHACK_PORT="6969" \
bash install.sh --skip-start
```

Flags: `--openhack-bin PATH`, `--bind-host 127.0.0.1|0.0.0.0`, `--port PORT`, `--scan-url`, `--scan-model`, `--scan-token`, `--judge-url`, `--judge-model`, `--judge-token`, `--skip-deps`, `--skip-cron`, `--skip-start`. To avoid writing tokens to shell history, prefer environment variables or interactive input.

### Installation steps

1. **Dependency check/installation:** `install-deps.sh` is executed (can be skipped with `--skip-deps`).
2. **OpenHack check:** `openhack` is searched in PATH, `~/.local/bin`, and `/usr/local/bin`. If missing, 2.1.1 is installed via the official installer (`curl -fsSL https://install.openhack.com | sh -s -- --version 2.1.1 --install-dir "$HOME/.local/bin"`). If the installed version is not 2.1.1, the installer exits with an error.
3. **Config:** Existing `~/.openhack/settings.json` / `credentials.json` are backed up to `~/.openhack/backups/install-<timestamp>/`, and new values are **merged with existing settings**. Other providers/fields are preserved.
4. **Scripts + rules + skills:** All helper scripts are installed under `~/.local/bin`; `semgrep-rules.yml` → `~/.openhack/semgrep-rules.yml`; `blackbox-paths.txt` → `~/.openhack/wordlists/openhack-blackbox.txt`; active-scan skills → `~/.openhack/skills/`.
5. **Binary patch:** The original OpenHack binary is not modified; `~/.local/bin/openhack-enhanced` is generated.
6. **Cron:** Five entries are added to the user's crontab (existing entries are preserved): autoresume, enrichment pipeline, pentest budget guard, validated-unproven promoter, and deterministic active-scan publisher.
7. **Dashboard:** Started with `openhack-enhanced dashboard start --port <port> --no-open` (the port is also written to `settings.json`).

After installation:
```bash
~/.local/bin/openhack-enhanced version
~/.local/bin/openhack-enhanced dashboard status
crontab -l
~/.local/bin/openhack-enhanced config | head -40
```

## Configuration values

- The Scan LLM is added as a `custom:<uuid>` endpoint: `name="Scan LLM"`, `baseUrl=<given URL>`, `api="chat_completions"`, `auth="bearer"`; `provider` and `model` are set to this endpoint.
- The Judge LLM is added with the same structure as `name="Judge LLM"` (used by the `openhack-judge-llm` script).
- `workers=64`, `steps=30`, `maxScanUsd=1000`, `updateCheck=false`, `telemetry=false`, `onboarding.done=true`, `port=<selected port>`.
- `pentestDefaults.poc="attach"` is merged into `settings.json` so active-scan findings keep validator-backed PoC evidence. Existing `pentestDefaults` keys are preserved; `openhack-pentest-promote --auto` additionally rescues validator-confirmed findings that ended up in `unproven`.
- A generic security review guide is added to `context`: MCP/LLM inputs, local file read/upload, SSRF/DNS rebinding, authz/tenant scope, OAuth/XSS, insecure config defaults, hardcoded secret/credential, weak crypto, TLS bypass, injection.
- A black-box active-web review guide is also added to `context`: scope-safe surface mapping, crawl/JS/OpenAPI/GraphQL discovery, soft-404 calibration, strict exposure markers, bounded differential SQLi/reflection oracles, prompt-injection boundaries, and evidence/replay requirements.
- Tokens are kept in `~/.openhack/credentials.json` under the `custom:<uuid>` key with chmod 600.

## Binary patches (`patch_openhack.py`)

All patches are applied as equal-length string replacements; OpenHack **2.1.1** is targeted. `--bind-host`:
- `127.0.0.1` (default): the dashboard listens on loopback; OpenHack's localhost Host/Origin protection is preserved.
- `0.0.0.0`: the dashboard listens on all interfaces; the Host/Origin restriction is removed for remote access. Restrict access with a firewall.

Quality patches:
- Research batch: 6 segments → **1 segment per task** (deeper review)
- Candidate findings limit per task: 12 → **24**
- Research and council tool rounds: 1/4 → **8/8**
- Recon risk list: 12 → **24**
- Prompts: exhaustive candidate reporting; clarified review status/tool-round guidance
- Related-source context: 36K → **99K**, neighbors 3 → **6**, excerpt 3200 → **6400**
- `SEVERITY_RUBRIC`: MCP/tool local file read, SSRF (internal/metadata), cross-project/tenant authz = high/critical; dependency CVE high/medium

## Automation and scripts

Cron entries:
```
* * * * * ~/.local/bin/openhack-autoresume >> ~/.openhack/autoresume-cron.log 2>&1
* * * * * ~/.local/bin/openhack-enrich-all  >> ~/.openhack/enrich-all-cron.log 2>&1
* * * * * ~/.local/bin/openhack-pentest-guard --auto >> ~/.openhack/pentest-guard-cron.log 2>&1
* * * * * ~/.local/bin/openhack-pentest-promote --auto >> ~/.openhack/pentest-promote-cron.log 2>&1
* * * * * ~/.local/bin/openhack-active-publish --auto >> ~/.openhack/active-publish-cron.log 2>&1
```

Order of `openhack-enrich-all`:
1. `openhack-sca-enrich` — Trivy `fs --scanners vuln`; CVE/CVSS/fixed/direct-transitive/import reachability; adds findings to the report
2. `openhack-iac-enrich` — Trivy config (Dockerfile/K8s/OpenShift) + `~/.openhack/sbom/<scan>.cdx.json`
3. `openhack-sast-enrich` — Custom Semgrep rules (`~/.openhack/semgrep-rules.yml`)
4. `openhack-codesec-enrich` — hardcoded secret/credential, weak crypto (MD5/SHA1/DES/RC4/ECB), TLS/hostname verification bypass, URL embedded creds, Google API key, hardcoded JWT (high-signal categories)
5. `openhack-static-enrich` — security config/doc patterns + gitleaks
6. `openhack-evidence-fix --auto` — evidence/line repair (does not delete findings)
7. `openhack-finalize` — rejected cleanup, duplicate clustering, suppression
8. `openhack-judge-llm --auto` — if Judge LLM is configured, independently verifies High/Critical LLM findings
9. `openhack-evidence-fix --auto` + `openhack-finalize`

Other commands:
- `openhack-suppress <scan-id>:<finding-id> "note"` — marks a finding as FP and filters it from subsequent scans
- `openhack-benchmark <scan-id>` — summary metrics + `~/.openhack/benchmarks/<scan-id>.json`
- `openhack-export <scan-id>` — writes `findings.csv`, `high-signal.csv`, `validated.csv`, `needs-triage.csv`, `hardening.csv`, `sarif.json`, `summary.json` under `~/.openhack/exports/<scan-id>/`
- `openhack-repro <scan-id>` — safe reproducer/test drafts for validated Critical/High findings (`~/.openhack/repros/<scan-id>/`); uses the Scan LLM

Logs: `~/.openhack/{autoresume,sca-enrich,iac-enrich,sast-enrich,codesec-enrich,static-enrich,judge-llm,evidence-fix,finalize}.log` and cron outputs (`*-cron.log`).

## Usage

```bash
~/.local/bin/openhack-enhanced scan /path/to/project --json > /tmp/scan.json
# or dashboard: http://127.0.0.1:6969
~/.local/bin/openhack-enhanced config | head -40
~/.local/bin/openhack-benchmark <scan-id>
~/.local/bin/openhack-export <scan-id>
```

Post-scan enrichment runs automatically via cron within one minute; to run it immediately:
```bash
~/.local/bin/openhack-enrich-all
```

## Active scan (pentest) enhancements

The setup package also installs an active-scan enhancement suite around OpenHack pentests. All commands are non-destructive by default, respect engagement scope and rate limits, and keep secrets redacted in evidence.

### Scripts

| Script | Purpose |
|---|---|
| `openhack-pentest-preflight` | Docker/sandbox/image/tool/API/target reachability preflight; `--fix` starts Docker and prepares the sandbox, `--set-defaults MIN,USD,RPS` sets `pentestDefaults` |
| `openhack-active-scan` | Deterministic black-box DAST layer: crawl/JS/API discovery, soft-404-safe fuzzing, sensitive/high-value page detection, SQLi/reflection oracles, headers/CORS/TLS/exposure checks, WAF/IPS bypass probes, auth/role matrix, OAST SSRF, optional nuclei/ZAP |
| `openhack-active-retest` | Re-run a saved active scan config and classify findings as still reproducible / fixed / cannot confirm |
| `openhack-pentest-guard` | Budget/stability watchdog: cancels running runs over time/token/cost limits or stalled without activity; runs once per cron minute via `--auto` |
| `openhack-pentest-promote` | Promotes validator-confirmed (`validation=validated`) findings from `unproven` into the main `findings` list for completed runs (e.g. PoC script generation timed out), updates summary count and regenerates report.md; `--auto` runs from cron |
| `openhack-pentest-ctl` | Headless control of OpenHack active scans through the local dashboard API (`list`, `status`, `start`, `cancel`, `resume`, `report`, `setup`, `create`, with `--poc attach` default) |
| `openhack-active-publish` | Publishes latest deterministic active-scan findings into OpenHack as a stable synthetic pentest engagement (`Deterministic Active Scan — <host>`) so they appear in the dashboard Findings page; cron `--auto` keeps it synced |
| `openhack-active-export` | Merges deterministic active-scan results and OpenHack pentest reports into CSV, JSON, SARIF, Markdown, self-contained HTML and ZIP |
| `openhack-results-server` | Download portal for exports and reports (`/` listing, `/latest.zip`, `/health`); default loopback `127.0.0.1:6971` |
| `openhack_active_lib.py` / `openhack_blackbox_lib.py` | Shared scope-aware HTTP/caching/rate-limit/WAF fingerprint and black-box crawl/fuzz/oracle helpers |

### Typical workflow

```bash
# 1. Preflight (optionally prepare sandbox / set default limits)
~/.local/bin/openhack-pentest-preflight --latest --fix --set-defaults 120,200,20

# 2. Headless pentest control (uses dashboard API)
~/.local/bin/openhack-pentest-ctl list
~/.local/bin/openhack-pentest-ctl start <engagement-id> --wait
~/.local/bin/openhack-pentest-ctl report <engagement-id> --out ~/pentest-report.md

# 3. Deterministic DAST against an engagement scope
~/.local/bin/openhack-active-scan --latest --profile standard
~/.local/bin/openhack-active-scan --target https://app.example.test --scope app.example.test --auth-config auth.json

# 4. Merge everything and download a ZIP
~/.local/bin/openhack-active-export
~/.local/bin/openhack-results-server --bind 127.0.0.1 --port 6971
# From your laptop: ssh -L 6971:127.0.0.1:6971 user@server
# Then open http://127.0.0.1:6971/ or http://127.0.0.1:6971/latest.zip
```

If the portal must be reachable directly on the lab network, bind `0.0.0.0` and protect it:
```bash
~/.local/bin/openhack-results-server --bind 0.0.0.0 --port 6971 --auth-token "<random-token>"
# Then browse http://<server>:6971/?token=<random-token>
```

### Deterministic DAST coverage (`openhack-active-scan`)

- **Read-only by default:** GET/HEAD/OPTIONS plus only safe POSTs needed for GraphQL introspection and login probing; respects `rules.maxRequestsPerSecond`, scope allowlist, retries, request cache and `--max-requests`.
- **Black-box crawling & JS harvesting:** same-origin BFS (links, forms, robots, sitemaps), same-origin JS bundle endpoint/parameter extraction, OpenAPI/Swagger and GraphQL discovery, route canonicalization and coverage ledger (`coverage.json`).
- **Low-FP fuzzing:** curated high-value path wordlist (`~/.openhack/wordlists/openhack-blackbox.txt`) plus bounded backup/config extension mutations (`.bak`, `.old`, `~`, `.zip`, `.tar.gz`, `.sql`, `.json`, `.yml`, ...); **soft-404 calibration** ignores catch-all/SPA responses and WAF block pages before any path is reported.
- **Sensitive pages & high-value surfaces:** strict content-marker validation for `.git`/`.env`/config/backups/private keys/terraform/phpinfo/server-status; response data checks for private keys, AWS keys, credential DB URLs, JWTs and high-entropy secrets; high-value admin/config/debug/auth/API-docs surfaces are inventoried in `high-value-pages.json` and `api-endpoints.json`.
- **Deterministic parameter oracles:** bounded error-based SQL injection check (benign baseline vs unbalanced quote vs balanced quote, repeated twice; DB error only on unbalanced value) and raw HTML reflection lead (marked `uncertain`, never validated XSS by itself).
- **Low-FP checks:** security headers, cookie attributes, credentialed CORS reflection (only wildcard/reflection + credentials is reported), weak TLS/expiring cert, TRACE/TRACK, strict-content-validated sensitive files (`.git`, `.env`, `.svn`, `.DS_Store`), API spec exposure, GraphQL introspection.
- **Retest:** `openhack-active-retest --scan-dir <dir>` replays the saved non-secret config and classifies previous findings as `still_reproducible`, `fixed` or `cannot_confirm`; writes `retest.json` and `retest.md`.
- **Skills installed:** `~/.openhack/skills/{blackbox-web-recon,api-security,sensitive-exposure,evidence-validation,waf-ips-bypass}/SKILL.md` (boundaries, tools, phases, gates).
- **WAF/IPS layer:** fingerprints Cloudflare, Akamai, AWS WAF/CloudFront, F5, Imperva/Incapsula, Sucuri, ModSecurity/CRS, Wordfence, FortiWeb, Barracuda, NetScaler, Azure FD, Fastly, Radware, SafeLine, DDoS-Guard, DataDome, Wallarm/OpenResty, Aliyun and generic block pages. When a harmless XSS/SQLi/LFI signature probe is blocked, it attempts bounded, non-destructive evasion variants (URL/double-URL encoding, mixed case, whitespace/comment mutations, HTML entities, path/dot encodings) and trusted-proxy IP header spoofing (`X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `X-Client-IP`, `CF-Connecting-IP`, `True-Client-IP`). A bypass finding is emitted only on a deterministic blocked-vs-allowed differential.
- **Auth/role matrix:** reads engagement `credentials` (`role`, `username`, `password`) and tries safe login endpoints, or use pre-authenticated profiles via `--auth-config`:
  ```json
  {"profiles": [{"role": "admin", "headers": {"Authorization": "Bearer <token>"}},
                {"role": "user",  "headers": {"Cookie": "session=<value>"}}]}
  ```
  Routes are compared anonymously and across roles; candidates are marked `uncertain` (needs-validation) unless policy confirmation is possible, avoiding false validated findings.
- **OAST SSRF:** start a local callback listener and inject unique tokens into discovered URL-like parameters:
  ```bash
  ~/.local/bin/openhack-active-scan --latest --oast-listen 0.0.0.0:8089 --oast-public-url http://<reachable-ip>:8089
  ```
  A received callback produces a validated SSRF finding.
- **Optional tools:** nuclei runs by default when installed (safe tags, rate-limited, findings marked `uncertain` for triage); disable with `--no-nuclei`; ZAP baseline is opt-in with `--with-zap`.

### Active scan budget, cost and efficiency

- `openhack-pentest-preflight --set-defaults MINUTES,USD,RPS` writes OpenHack's `pentestDefaults` through the API.
- `openhack-pentest-guard --auto` runs from cron every minute. It cancels runs that exceed engagement `budget.minutes`, `--max-tokens`, optional cost limits, or stall without event/proxy activity for `--stall-minutes` (enable explicitly). Tokens/minutes work without pricing.
- Custom endpoint pricing for cost limits (optional): `~/.openhack/active-pricing.json`
  ```json
  {"input_per_million": 0.50, "output_per_million": 2.00}
  ```
  or environment variables `OH_INPUT_USD_PER_MTOK`, `OH_OUTPUT_USD_PER_MTOK`.
- `openhack-active-scan` caches identical HTTP requests, caps total requests, applies retry/backoff and rate limits, and writes compact evidence instead of noisy raw bodies.

### Exports and downloads

`openhack-active-export` writes under `~/.openhack/active-exports/<timestamp>/`:
`report.html` (self-contained searchable/filterable report), `report.md`, `findings.csv`, `validated.csv`, `needs-validation.csv`, `unproven.csv`, `rejected.csv`, `hardening.csv`, `findings.json`, `sarif.json`, `summary.json`, and `openhack-active-report-<timestamp>.zip`.
It merges deterministic active-scan findings with all OpenHack pentest reports (or the latest with `--only-latest`; disable with `--no-pentests`) and separates validated, uncertain/needs-validation, unproven and rejected items.

`openhack-results-server` serves the export directory as a download portal. Default `127.0.0.1:6971`; use SSH port forwarding or `--bind 0.0.0.0 --auth-token TOKEN` on trusted networks. `/latest.zip` always serves the newest report bundle.

### CI example

`examples/active-scan-workflow.yml.example` is a manual (`workflow_dispatch`) example for a self-hosted runner: runs preflight, deterministic scan against supplied `target`/`scope`, and uploads export ZIP/HTML as workflow artifacts. No Slack/Jira webhooks are included. Copy it to `.github/workflows/active-scan.yml` when your GitHub token/`gh` session has the `workflow` scope.

## Troubleshooting

- **OpenHack installation fails:** Check network/proxy or GitHub access; manual install: https://github.com/openhackai/OpenHack/releases (2.1.1, `linux-x64` or `linux-arm64`), then `bash install.sh --openhack-bin /path/to/openhack`.
- **Version mismatch:** `patch_openhack.py` only works with the 2.1.1 binary; other versions fail with an "expected 1 match" error.
- **Cron is not running:** `systemctl status cron` (RHEL: `crond`); `sudo systemctl enable --now cron`. Check the entries with `crontab -l`.
- **SCA/IaC/Semgrep/gitleaks enrichment is not running:** `command -v trivy gitleaks`; semgrep venv: `~/.local/share/openhack-semgrep/bin/semgrep`. Paths can be overridden with `TRIVY_BIN`, `GITLEAKS_BIN`, `SEMGREP_BIN`.
- **Judge LLM is not running:** `~/.openhack/settings.json` must contain a custom endpoint with `Judge LLM` in its name, plus its token in `credentials.json`; or set `JUDGE_LLM_URL/MODEL/TOKEN` environment variables.
- **Dashboard is unreachable:** `~/.local/bin/openhack-enhanced dashboard status`; `ss -ltn | grep <port>`. If `0.0.0.0` was selected, allow the port in the firewall (use only on trusted networks).
- **Restoring old settings:** Copy the files under `~/.openhack/backups/install-<timestamp>/` back.

## Uninstall

```bash
~/.local/bin/openhack-enhanced dashboard stop || true
crontab -l | grep -vE 'openhack-(autoresume|enrich-all|pentest-guard|pentest-promote|active-publish)' | crontab -
rm -f ~/.local/bin/openhack-{enhanced,autoresume,sca-enrich,iac-enrich,sast-enrich,codesec-enrich,static-enrich,evidence-fix,finalize,judge-llm,enrich-all,suppress,benchmark,export,repro}
rm -f ~/.local/bin/openhack-{pentest-promote,active-publish}
rm -f ~/.local/bin/openhack-{active-scan,active-export,active-retest,pentest-preflight,pentest-guard,pentest-ctl,results-server}
rm -f ~/.local/bin/openhack_active_lib.py ~/.local/bin/openhack_blackbox_lib.py
# Optional: remove installed rules/skills/wordlist
rm -f ~/.openhack/semgrep-rules.yml ~/.openhack/wordlists/openhack-blackbox.txt
rm -rf ~/.openhack/skills
# If you also want to delete ~/.openhack data (warning: includes scan history/settings): rm -rf ~/.openhack
```

# OpenHack 2.1.1 — Enhanced Setup Package

This package installs OpenHack 2.1.1 on a new Linux server/VM, applies enhanced scanning settings on top of an existing installation, and automates Trivy SCA/IaC, Semgrep, gitleaks, and deterministic CodeSec rules.

The package contains **no scan results, project data, server addresses, or LLM API tokens**. Scan LLM and Judge LLM details are collected from the user during installation and written only to `~/.openhack/credentials.json` (chmod 600) on the target machine.

## Contents

```
openhack-setup/
├── install.sh                  # Main installer (interactive; also supports non-interactive env/args)
├── install-deps.sh             # Dependency check + installation
├── patch_openhack.py           # Quality patches for the OpenHack 2.1.1 binary (does not modify the original)
├── README.md
├── config/
│   └── semgrep-rules.yml       # Custom Semgrep security rules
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
    └── openhack-repro          # Safe reproducer/test draft for validated Critical/High findings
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

`install-deps.sh` supports Debian/Ubuntu/Kali (apt), RHEL/Fedora (dnf/yum), Arch (pacman), and openSUSE (zypper); it installs missing tools, downloads trivy/gitleaks release binaries from GitHub when they are not in the package repository, and installs semgrep into the `~/.local/share/openhack-semgrep` venv.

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
4. **Scripts + rules:** Installed under `~/.local/bin`; `semgrep-rules.yml` → `~/.openhack/semgrep-rules.yml`.
5. **Binary patch:** The original OpenHack binary is not modified; `~/.local/bin/openhack-enhanced` is generated.
6. **Cron:** Two entries are added to the user's crontab (existing entries are preserved).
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
- A generic security review guide is added to `context`: MCP/LLM inputs, local file read/upload, SSRF/DNS rebinding, authz/tenant scope, OAuth/XSS, insecure config defaults, hardcoded secret/credential, weak crypto, TLS bypass, injection.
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
crontab -l | grep -vE 'openhack-(autoresume|enrich-all)' | crontab -
rm -f ~/.local/bin/openhack-{enhanced,autoresume,sca-enrich,iac-enrich,sast-enrich,codesec-enrich,static-enrich,evidence-fix,finalize,judge-llm,enrich-all,suppress,benchmark,export,repro}
# If you also want to delete ~/.openhack data (warning: includes scan history/settings): rm -rf ~/.openhack
```

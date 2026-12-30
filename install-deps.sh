#!/usr/bin/env bash
# OpenHack setup - dependency check & install (supports Debian/Ubuntu/Kali, RHEL/Fedora, Arch, openSUSE)
# Required: python3, curl, cron/crontab, trivy, gitleaks, semgrep (venv)
set -uo pipefail

BIN_DIR="${HOME}/.local/bin"
SEMGREP_VENV="${HOME}/.local/share/openhack-semgrep"
mkdir -p "$BIN_DIR" "${HOME}/.local/share"

have() { command -v "$1" >/dev/null 2>&1; }
SUDO=""
if [[ "$(id -u)" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi
run_priv() { if [[ -n "$SUDO" ]]; then "$SUDO" "$@"; else "$@"; fi; }

log() { echo "[deps] $*"; }

if [[ "$(uname -s 2>/dev/null || true)" != "Linux" ]]; then
  log "This setup package is intended for Linux (current OS: $(uname -s 2>/dev/null || echo unknown)); skipping the dependency step."
  exit 0
fi

# 1) Base packages
need_base=0
for c in python3 curl crontab; do have "$c" || need_base=1; done
if [[ "$need_base" -eq 1 || "${1:-}" == "--base" ]]; then
  if have apt-get; then
    log "Installing base packages via apt-get (python3, venv, pip, cron, curl, tar, gzip)..."
    run_priv apt-get update -y || true
    run_priv apt-get install -y python3 python3-venv python3-pip cron curl ca-certificates tar gzip || true
  elif have dnf; then
    run_priv dnf install -y python3 python3-pip cronie curl ca-certificates tar gzip || true
  elif have yum; then
    run_priv yum install -y python3 python3-pip cronie curl ca-certificates tar gzip || true
  elif have pacman; then
    run_priv pacman -Sy --noconfirm python python-pip cronie curl ca-certificates tar gzip || true
  elif have zypper; then
    run_priv zypper --non-interactive install python3 python3-pip cron curl ca-certificates tar gzip || true
  else
    log "WARNING: No known package manager found; install python3/curl/cron manually."
  fi
fi

# Try trivy/gitleaks from apt/dnf/pacman repositories if available
ensure_pkg_tool() {
  local bin="$1"
  have "$bin" && return 0
  if have apt-get; then run_priv apt-get install -y "$bin" >/dev/null 2>&1 && have "$bin" && return 0; fi
  if have dnf; then run_priv dnf install -y "$bin" >/dev/null 2>&1 && have "$bin" && return 0; fi
  if have pacman; then run_priv pacman -S --noconfirm "$bin" >/dev/null 2>&1 && have "$bin" && return 0; fi
  if have zypper; then run_priv zypper --non-interactive install "$bin" >/dev/null 2>&1 && have "$bin" && return 0; fi
  return 1
}

download_github_tool() {
  # $1=repo $2=regex $3=bin_name
  local repo="$1" regex="$2" bin="$3"
  local tmp; tmp="$(mktemp -d 2>/dev/null || mktemp -d -t ohdeps)"
  local json="$tmp/release.json"
  if ! curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" -o "$json"; then rm -rf "$tmp"; return 1; fi
  local url
  url="$(python3 - "$json" "$regex" <<'PY'
import json,re,sys
try:
    d=json.load(open(sys.argv[1]))
    rx=re.compile(sys.argv[2])
    for a in d.get("assets",[]):
        if rx.search(a.get("name","")):
            print(a.get("browser_download_url","")); break
except Exception:
    pass
PY
)"
  if [[ -z "$url" ]]; then rm -rf "$tmp"; return 1; fi
  log "Downloading: $url"
  if ! curl -fsSL "$url" -o "$tmp/archive.tar.gz"; then rm -rf "$tmp"; return 1; fi
  tar -xzf "$tmp/archive.tar.gz" -C "$tmp" 2>/dev/null || { rm -rf "$tmp"; return 1; }
  local f; f="$(find "$tmp" -type f -name "$bin" -perm -u+x 2>/dev/null | head -1)"
  [[ -z "$f" ]] && f="$(find "$tmp" -type f -name "$bin" 2>/dev/null | head -1)"
  if [[ -z "$f" ]]; then rm -rf "$tmp"; return 1; fi
  if [[ -w /usr/local/bin ]] || [[ -n "$SUDO" ]]; then
    run_priv install -m 755 "$f" "/usr/local/bin/$bin" || install -m 755 "$f" "$BIN_DIR/$bin"
  else
    install -m 755 "$f" "$BIN_DIR/$bin"
  fi
  rm -rf "$tmp"
  have "$bin" || [[ -x "$BIN_DIR/$bin" ]]
}

# 2) Trivy
if ! have trivy; then
  if ! ensure_pkg_tool trivy; then
    arch="$(uname -m 2>/dev/null || echo x86_64)"
    case "$arch" in aarch64|arm64) pat='trivy_.*_Linux_ARM64\.tar\.gz' ;; *) pat='trivy_.*_Linux_64bit\.tar\.gz' ;; esac
    if download_github_tool aquasecurity/trivy "$pat" trivy; then log "trivy installed from GitHub release."; else log "WARNING: trivy could not be installed. Install manually: https://aquasecurity.github.io/trivy/latest/getting-started/installation/"; fi
  else log "trivy installed from the package manager."; fi
else log "trivy ready: $(command -v trivy)"; fi

# 3) Gitleaks
if ! have gitleaks; then
  if ! ensure_pkg_tool gitleaks; then
    arch="$(uname -m 2>/dev/null || echo x86_64)"
    case "$arch" in aarch64|arm64) pat='gitleaks_.*_linux_arm64\.tar\.gz' ;; *) pat='gitleaks_.*_linux_x64\.tar\.gz' ;; esac
    if download_github_tool gitleaks/gitleaks "$pat" gitleaks; then log "gitleaks installed from GitHub release."; else log "WARNING: gitleaks could not be installed. Install manually: https://github.com/gitleaks/gitleaks/releases"; fi
  else log "gitleaks installed from the package manager."; fi
else log "gitleaks ready: $(command -v gitleaks)"; fi

# 4) Semgrep (venv)
if have semgrep || [[ -x "$SEMGREP_VENV/bin/semgrep" ]]; then
  log "semgrep ready."
else
  log "Installing Semgrep venv: $SEMGREP_VENV"
  if python3 -m venv "$SEMGREP_VENV" >/dev/null 2>&1; then
    if "$SEMGREP_VENV/bin/pip" install --quiet --upgrade pip >/dev/null 2>&1 && "$SEMGREP_VENV/bin/pip" install --quiet semgrep >/dev/null 2>&1; then
      log "semgrep installed into venv: $SEMGREP_VENV/bin/semgrep"
    else
      log "WARNING: semgrep could not be installed via pip; the SAST step will be skipped."
    fi
  else
    log "WARNING: python3 venv could not be created (the python3-venv package may be required); semgrep will be skipped."
  fi
fi

# 5) Cron service
if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet cron 2>/dev/null || systemctl is-active --quiet crond 2>/dev/null; then
    log "cron service is active."
  else
    run_priv systemctl enable --now cron >/dev/null 2>&1 || run_priv systemctl enable --now crond >/dev/null 2>&1 || true
    if systemctl is-active --quiet cron 2>/dev/null || systemctl is-active --quiet crond 2>/dev/null; then log "cron service started."; else log "WARNING: cron service is not active; run sudo systemctl enable --now cron (or crond)."; fi
  fi
else
  log "systemctl not available; make sure cron is running in the background."
fi

# 6) Optional Docker
if have docker && docker info >/dev/null 2>&1; then log "Docker ready (pentest feature is available)."; else log "Info: Docker is missing/not running (required only for pentests, not for source scanning)."; fi

# 7) Optional DAST tools (openhack-active-scan uses them when installed)
if have nuclei; then log "Optional DAST tool ready: nuclei ($(command -v nuclei))"; else log "Info: nuclei not installed (optional; openhack-active-scan runs without it)."; fi
if have zap-baseline.py || [[ -f /usr/share/zaproxy/zap-baseline.py ]]; then log "Optional DAST tool ready: ZAP baseline"; else log "Info: ZAP baseline not installed (optional; pass --with-zap when available)."; fi

echo
echo "=== Dependency status ==="
for c in python3 curl crontab trivy gitleaks; do
  if have "$c"; then echo "  [OK]      $c -> $(command -v "$c")"; elif [[ "$c" == "crontab" ]] && ! have crontab; then echo "  [MISSING] $c (cron package)"; else echo "  [MISSING] $c"; fi
done
if have semgrep; then echo "  [OK]      semgrep -> $(command -v semgrep)"; elif [[ -x "$SEMGREP_VENV/bin/semgrep" ]]; then echo "  [OK]      semgrep -> $SEMGREP_VENV/bin/semgrep"; else echo "  [MISSING] semgrep"; fi
for c in nuclei; do
  if have "$c"; then echo "  [OK]      $c -> $(command -v "$c") (optional)"; else echo "  [info]    $c not installed (optional)"; fi
done
if have zap-baseline.py; then echo "  [OK]      zap-baseline.py -> $(command -v zap-baseline.py) (optional)"; elif [[ -f /usr/share/zaproxy/zap-baseline.py ]]; then echo "  [OK]      zap-baseline.py -> /usr/share/zaproxy/zap-baseline.py (optional)"; else echo "  [info]    zap-baseline.py not installed (optional)"; fi
exit 0

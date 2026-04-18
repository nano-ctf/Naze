#!/usr/bin/env bash
set -euo pipefail

# install_all.sh
# Installs all Bug Bounty Hunter tools.
# Failed tools are skipped and logged; a summary is printed at the end.

LOG_FILE="$(dirname "$0")/../../workspace/logs/install.log"
mkdir -p "$(dirname "$LOG_FILE")"

SUCCESS_COUNT=0
FAIL_COUNT=0
FAILED_TOOLS=()

log() {
  local msg="$1"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  printf '[%s] %s\n' "$ts" "$msg" | tee -a "$LOG_FILE"
}

install_go_tool() {
  local name="$1"
  local pkg="$2"
  log "Installing Go tool: ${name} (${pkg})"
  if go install "${pkg}" 2>>"$LOG_FILE"; then
    if command -v "${name}" &>/dev/null; then
      local ver
      ver="$("${name}" --version 2>&1 | head -1 || echo "(version unknown)")"
      log "  OK: ${name} -> ${ver}"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  WARN: ${name} installed but not found in PATH"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    fi
  else
    log "  FAIL: ${name}"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TOOLS+=("$name")
  fi
}

install_pip_tool() {
  local name="$1"
  local pkg="${2:-$1}"
  log "Installing Python tool: ${name}"
  if command -v pipx &>/dev/null; then
    if pipx install "${pkg}" 2>>"$LOG_FILE"; then
      log "  OK: ${name} (via pipx)"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  FAIL: ${name} (pipx)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILED_TOOLS+=("$name")
    fi
  elif command -v pip3 &>/dev/null; then
    if pip3 install --user "${pkg}" 2>>"$LOG_FILE"; then
      log "  OK: ${name} (via pip3)"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  FAIL: ${name} (pip3)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILED_TOOLS+=("$name")
    fi
  else
    log "  FAIL: ${name} (neither pipx nor pip3 found)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TOOLS+=("$name")
  fi
}

install_apt_tool() {
  local name="$1"
  local pkg="${2:-$1}"
  log "Installing system tool: ${name} (via apt-get)"
  if command -v apt-get &>/dev/null; then
    if sudo apt-get install -y "${pkg}" 2>>"$LOG_FILE"; then
      log "  OK: ${name}"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  FAIL: ${name} (apt-get)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILED_TOOLS+=("$name")
    fi
  elif command -v brew &>/dev/null; then
    log "  Falling back to brew for: ${name}"
    if brew install "${pkg}" 2>>"$LOG_FILE"; then
      log "  OK: ${name} (brew)"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  FAIL: ${name} (brew)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILED_TOOLS+=("$name")
    fi
  else
    log "  FAIL: ${name} (no apt-get or brew found)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TOOLS+=("$name")
  fi
}

# ---------------------------------------------------------------------------
# Check Go is available
# ---------------------------------------------------------------------------
if ! command -v go &>/dev/null; then
  log "ERROR: 'go' is not installed or not in PATH. Go tools cannot be installed."
  log "Please install Go from https://go.dev/dl/ and re-run this script."
  exit 1
fi

log "Go version: $(go version)"

# ---------------------------------------------------------------------------
# Go tools
# ---------------------------------------------------------------------------
install_go_tool "subfinder"         "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool "httpx"             "github.com/projectdiscovery/httpx/cmd/httpx@latest"
install_go_tool "nuclei"            "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
install_go_tool "katana"            "github.com/projectdiscovery/katana/cmd/katana@latest"
install_go_tool "ffuf"              "github.com/ffuf/ffuf/v2@latest"
install_go_tool "gowitness"         "github.com/sensepost/gowitness@latest"
install_go_tool "interactsh-client" "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
install_go_tool "gitleaks"          "github.com/gitleaks/gitleaks/v8@latest"
install_go_tool "trufflehog"        "github.com/trufflesecurity/trufflehog/v3@latest"
install_go_tool "dalfox"            "github.com/hahwul/dalfox/v2@latest"
install_go_tool "amass"             "github.com/owasp-amass/amass/v4/...@master"
install_go_tool "assetfinder"       "github.com/tomnomnom/assetfinder@latest"
install_go_tool "kr"                "github.com/assetnote/kiterunner/cmd/kr@latest"

# ---------------------------------------------------------------------------
# feroxbuster (cargo or binary release)
# ---------------------------------------------------------------------------
log "Installing feroxbuster"
if command -v cargo &>/dev/null; then
  if cargo install feroxbuster 2>>"$LOG_FILE"; then
    log "  OK: feroxbuster (via cargo)"
    SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
  else
    log "  FAIL: feroxbuster (cargo)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TOOLS+=("feroxbuster")
  fi
else
  # Attempt binary install from GitHub releases
  log "  cargo not found; trying binary release install for feroxbuster"
  FEROX_URL="https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.zip"
  FEROX_DEST="${HOME}/.local/bin"
  mkdir -p "$FEROX_DEST"
  if command -v curl &>/dev/null && command -v unzip &>/dev/null; then
    if curl -sL "$FEROX_URL" -o /tmp/feroxbuster.zip 2>>"$LOG_FILE" \
        && unzip -o /tmp/feroxbuster.zip feroxbuster -d "$FEROX_DEST" 2>>"$LOG_FILE" \
        && chmod +x "${FEROX_DEST}/feroxbuster"; then
      rm -f /tmp/feroxbuster.zip
      log "  OK: feroxbuster (binary)"
      SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
      log "  FAIL: feroxbuster (binary download)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILED_TOOLS+=("feroxbuster")
    fi
  else
    log "  FAIL: feroxbuster (need curl+unzip or cargo)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TOOLS+=("feroxbuster")
  fi
fi

# ---------------------------------------------------------------------------
# Python tools
# ---------------------------------------------------------------------------
install_pip_tool "sqlmap"
install_pip_tool "arjun"

# ---------------------------------------------------------------------------
# System tools
# ---------------------------------------------------------------------------
install_apt_tool "nmap"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log "----------------------------------------"
log "Installation complete."
log "  Succeeded : ${SUCCESS_COUNT}"
log "  Failed    : ${FAIL_COUNT}"

if [[ ${#FAILED_TOOLS[@]} -gt 0 ]]; then
  log "  Failed tools: ${FAILED_TOOLS[*]}"
fi

log "Full log: ${LOG_FILE}"

if [[ $FAIL_COUNT -gt 0 ]]; then
  exit 1
fi

exit 0

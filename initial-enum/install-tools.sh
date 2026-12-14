#!/usr/bin/env bash
# =============================================================================
# install-tools.sh — install the tools enum.sh depends on, if missing.
#
# Idempotent: only installs what `command -v` can't already find. Targets
# Kali/Debian (apt + pipx + a couple of binary/pip fetches). Run with sudo:
#
#     sudo ./install-tools.sh
#
# The tool list is kept in sync with enum.sh's preflight() check. After it runs,
# it re-checks and prints anything still missing (e.g. tools that need a manual
# step, like mongosh).
# =============================================================================
set -uo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; CYAN='\033[0;36m'; NC='\033[0m'
log()  { echo -e "${GREEN}[+]${NC} $*"; }
info() { echo -e "${CYAN}[*]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[-]${NC} $*"; }

[[ $EUID -ne 0 ]] && warn "Not running as root — apt/binary installs will fail. Re-run with: sudo $0"

# The non-root user to run pipx as (so apps don't land in /root).
RUN_USER="${SUDO_USER:-$USER}"

# ── tool -> apt package (Kali/Debian) ────────────────────────────────────────
declare -A APT_PKG=(
    [nmap]=nmap [gobuster]=gobuster [feroxbuster]=feroxbuster [ffuf]=ffuf
    [nikto]=nikto [whatweb]=whatweb [smbclient]=smbclient [rpcclient]=smbclient
    [smbmap]=smbmap [redis-cli]=redis-tools [snmpwalk]=snmp [onesixtyone]=onesixtyone
    [ldapsearch]=ldap-utils [cewl]=cewl [wpscan]=wpscan [wget]=wget [whois]=whois
    [searchsploit]=exploitdb [enum4linux-ng]=enum4linux-ng [nxc]=netexec
    [impacket-GetNPUsers]=impacket-scripts
    # extras enum.sh also uses but preflight doesn't list:
    [dig]=dnsutils [host]=dnsutils [nc]=netcat-traditional [curl]=curl
    [openssl]=openssl [ssh-keyscan]=openssh-client [finger]=finger [telnet]=telnet
)

# ── Collect missing apt packages ─────────────────────────────────────────────
declare -A WANT_PKG=()
for tool in "${!APT_PKG[@]}"; do
    command -v "$tool" &>/dev/null && continue
    WANT_PKG["${APT_PKG[$tool]}"]=1
    info "Missing: $tool  (apt: ${APT_PKG[$tool]})"
done

# Wordlists / seclists the script expects
[[ -d /usr/share/seclists ]] || { WANT_PKG[seclists]=1; info "Missing: seclists wordlists"; }
[[ -e /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt ]] \
    || { WANT_PKG[wordlists]=1; info "Missing: dirbuster/directory-list-2.3-medium (pkg: wordlists)"; }

# ── Install apt packages ──────────────────────────────────────────────────────
if [[ ${#WANT_PKG[@]} -gt 0 ]]; then
    if command -v apt-get &>/dev/null; then
        info "apt-get update..."
        apt-get update -y
        log "Installing: ${!WANT_PKG[*]}"
        apt-get install -y "${!WANT_PKG[@]}" || err "Some apt packages failed — review output above."
    else
        err "apt-get not found. This installer targets Kali/Debian; install these manually: ${!WANT_PKG[*]}"
    fi
else
    log "All apt-provided tools already present."
fi

# ── pipx: git-dumper (not in apt) ────────────────────────────────────────────
if ! command -v git-dumper &>/dev/null; then
    info "Installing git-dumper via pipx (as $RUN_USER)..."
    command -v pipx &>/dev/null || apt-get install -y pipx
    sudo -u "$RUN_USER" bash -lc 'pipx install git-dumper && pipx ensurepath' \
        || warn "pipx install git-dumper failed — try: pipx install git-dumper"
fi

# ── kerbrute: release binary (not in apt) ────────────────────────────────────
if ! command -v kerbrute &>/dev/null; then
    info "Fetching kerbrute release binary → /usr/local/bin/kerbrute..."
    KURL=$(curl -s https://api.github.com/repos/ropnop/kerbrute/releases/latest \
        | grep -oE 'https://[^"]*kerbrute_linux_amd64' | head -1)
    if [[ -n "$KURL" ]]; then
        curl -L -o /usr/local/bin/kerbrute "$KURL" && chmod +x /usr/local/bin/kerbrute \
            && log "kerbrute installed." || warn "kerbrute download failed."
    else
        warn "Could not resolve kerbrute release URL — install manually from github.com/ropnop/kerbrute/releases"
    fi
fi

# ── mongosh: needs MongoDB's own repo — don't auto-add it, just flag ─────────
if ! command -v mongosh &>/dev/null; then
    warn "mongosh not installed (optional — only used for MongoDB/27017)."
    warn "  Install manually: see mongodb.com/docs/mongodb-shell/install/  (or skip; nmap mongodb-* still runs)"
fi

# ── Re-check: report anything still missing ──────────────────────────────────
# NOTE: this installer usually runs under sudo, so command -v uses ROOT's PATH —
# which often omits /usr/local/bin (kerbrute) and never has the invoking user's
# ~/.local/bin (pipx apps like git-dumper). So we also look in those real install
# locations before declaring a tool missing. These paths ARE on your normal
# (non-root) PATH, which is what enum.sh runs under — so enum.sh will find them.
hash -r 2>/dev/null || true
USER_HOME=$(getent passwd "$RUN_USER" 2>/dev/null | cut -d: -f6)
have() {
    command -v "$1" &>/dev/null && return 0
    [[ -x "/usr/local/bin/$1" ]] && return 0
    [[ -n "${USER_HOME:-}" && -x "${USER_HOME}/.local/bin/$1" ]] && return 0
    [[ -x "$HOME/.local/bin/$1" ]] && return 0
    return 1
}
echo ""
info "Re-checking tools enum.sh preflight looks for..."
MISSING=()
for t in nmap nxc gobuster feroxbuster ffuf nikto whatweb enum4linux-ng rpcclient \
         onesixtyone snmpwalk ldapsearch smbclient smbmap redis-cli searchsploit \
         git-dumper cewl wpscan kerbrute mongosh whois impacket-GetNPUsers wget; do
    have "$t" || MISSING+=("$t")
done
if [[ ${#MISSING[@]} -eq 0 ]]; then
    log "All enum.sh tools are installed."
else
    warn "Still genuinely missing (install manually): ${MISSING[*]}"
    warn "These were checked in PATH, /usr/local/bin, and ${USER_HOME:-\$HOME}/.local/bin."
fi

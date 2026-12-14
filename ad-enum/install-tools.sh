#!/usr/bin/env bash
# =============================================================================
# install-tools.sh — dependency installer for ad_enum.bash (Kali/Debian)
#
# Installs everything ad_enum.bash's check_tools() looks for, plus the two
# external repos it shells out to (noPac scanner, PetitPotam/SpoolSample for
# the printed coercion suggestions). Idempotent: every step is `command -v`
# or path gated, so re-running only fills gaps.
#
# Run with sudo:  sudo ./install-tools.sh
#
# IMPORTANT: the re-check list at the bottom MUST stay identical to the
# req/opt tool lists in ad_enum.bash's check_tools() — update both together.
# =============================================================================

set -o pipefail

GRN='\033[0;32m'; YEL='\033[1;33m'; CYN='\033[0;36m'; RED='\033[0;31m'; NC='\033[0m'
log()  { echo -e "${GRN}[+]${NC} $*"; }
info() { echo -e "${CYN}[*]${NC} $*"; }
warn() { echo -e "${YEL}[!]${NC} $*"; }
err()  { echo -e "${RED}[X]${NC} $*"; }

# ── Resolve the unprivileged caller so pipx/go installs land in THEIR home ───
# (ad_enum.bash rebuilds PATH from ~/.local/bin and ~/go/bin under sudo, so we
# install there — not into root's home where the script wouldn't find them.)
CALLER="${SUDO_USER:-$USER}"
CALLER_HOME="$(getent passwd "$CALLER" | cut -d: -f6)"
[[ -z "$CALLER_HOME" ]] && CALLER_HOME="$HOME"
info "Installing user tools for: ${CALLER} (${CALLER_HOME})"

run_as_caller() { sudo -u "$CALLER" -H "$@"; }

# ── apt packages ─────────────────────────────────────────────────────────────
# ldap-utils→ldapsearch; samba-common-bin+smbclient→rpcclient/smbclient;
# krb5-user→kinit/klist + system Kerberos; freerdp3-x11→xfreerdp3.
APT_PKGS=(ldap-utils smbclient samba-common-bin smbmap nmap krb5-user \
          sshpass freerdp3-x11 ntpdate enum4linux-ng bloodhound-ce-python \
          python3-pip pipx git curl)

if command -v apt-get &>/dev/null; then
    info "apt-get update..."
    apt-get update -y >/dev/null 2>&1 || warn "apt update had warnings — continuing"
    for pkg in "${APT_PKGS[@]}"; do
        if dpkg -s "$pkg" &>/dev/null; then
            log "[apt] $pkg already installed"
        else
            info "[apt] installing $pkg..."
            apt-get install -y "$pkg" >/dev/null 2>&1 && log "[apt] $pkg installed" \
                || warn "[apt] $pkg failed — install manually if a step needs it"
        fi
    done
else
    warn "apt-get not found — install the APT_PKGS equivalents for your distro by hand."
fi

# ── netexec (nxc) — apt on Kali, else pipx ───────────────────────────────────
if command -v nxc &>/dev/null || command -v netexec &>/dev/null; then
    log "netexec/nxc already present"
elif apt-get install -y netexec >/dev/null 2>&1 && command -v nxc &>/dev/null; then
    log "[apt] netexec installed"
else
    info "[pipx] installing netexec..."
    run_as_caller pipx install netexec >/dev/null 2>&1 && log "[pipx] netexec installed" \
        || warn "netexec install failed — see https://github.com/Pennyw0rth/NetExec"
fi

# ── pipx Python tooling (impacket, certipy, coercer) ─────────────────────────
# impacket provides the impacket-GetUserSPNs / -GetNPUsers / -findDelegation /
# -getTGT wrappers the script calls by name. BloodHound collection now uses the
# apt package bloodhound-ce-python (installed above), not pipx bloodhound-python.
declare -A PIPX_PKGS=(
    [impacket]="impacket-GetUserSPNs"
    [certipy-ad]="certipy-ad"
    [coercer]="coercer"
)
run_as_caller pipx ensurepath >/dev/null 2>&1 || true
for pkg in "${!PIPX_PKGS[@]}"; do
    probe="${PIPX_PKGS[$pkg]}"
    if command -v "$probe" &>/dev/null; then
        log "$pkg already present (${probe})"
    else
        info "[pipx] installing $pkg..."
        run_as_caller pipx install "$pkg" >/dev/null 2>&1 && log "[pipx] $pkg installed" \
            || warn "[pipx] $pkg failed — install manually"
    fi
done

# ── kerbrute — release binary into /opt/kerbrute (on ad_enum's PATH fix) ─────
if command -v kerbrute &>/dev/null; then
    log "kerbrute already present"
else
    info "Installing kerbrute → /opt/kerbrute ..."
    mkdir -p /opt/kerbrute
    KB_URL="https://github.com/ropnop/kerbrute/releases/latest/download/kerbrute_linux_amd64"
    if curl -fsSL "$KB_URL" -o /opt/kerbrute/kerbrute 2>/dev/null; then
        chmod +x /opt/kerbrute/kerbrute
        ln -sf /opt/kerbrute/kerbrute /usr/local/bin/kerbrute
        log "kerbrute installed → /usr/local/bin/kerbrute"
    else
        warn "kerbrute download failed — grab a release from https://github.com/ropnop/kerbrute/releases"
    fi
fi

# ── External repos the script shells out to ──────────────────────────────────
# noPac scanner (check_nopac looks in ~/tools/noPac/scanner.py by default, or
# $NOPAC_PATH, or ./noPac/ beside the script).
NOPAC_DIR="${CALLER_HOME}/tools/noPac"
if [[ -f "${NOPAC_DIR}/scanner.py" ]]; then
    log "noPac scanner already present (${NOPAC_DIR})"
else
    info "Cloning noPac → ${NOPAC_DIR} ..."
    run_as_caller git clone --depth 1 https://github.com/Ridter/noPac "$NOPAC_DIR" >/dev/null 2>&1 \
        && log "noPac cloned (scanner.py)" \
        || warn "noPac clone failed — check_nopac will SKIP. Repo: https://github.com/Ridter/noPac"
fi

# PetitPotam / SpoolSample are only referenced in PRINTED suggestions, not run,
# so they are optional. Clone them for convenience if the user wants.
IMPACKET_EXAMPLES="${CALLER_HOME}/tools"
for repo in "topotam/PetitPotam"; do
    name="${repo##*/}"
    if [[ -d "${IMPACKET_EXAMPLES}/${name}" ]]; then
        log "${name} already cloned"
    else
        info "Cloning ${name} (optional, used in printed coercion hints)..."
        run_as_caller git clone --depth 1 "https://github.com/${repo}" \
            "${IMPACKET_EXAMPLES}/${name}" >/dev/null 2>&1 \
            && log "${name} cloned → ${IMPACKET_EXAMPLES}/${name}" \
            || warn "${name} clone failed (optional)"
    fi
done

# ── Final re-check — KEEP THIS LIST IN SYNC WITH ad_enum.bash check_tools() ──
echo
info "Verifying tools (mirrors ad_enum.bash check_tools)..."
REQUIRED=(ldapsearch rpcclient smbclient smbmap nmap impacket-getTGT \
          impacket-GetUserSPNs impacket-GetNPUsers impacket-findDelegation)
OPTIONAL=(bloodhound-ce-python certipy-ad coercer kerbrute sshpass xfreerdp3 enum4linux-ng)

# nxc binary (any of the three names)
if command -v nxc &>/dev/null || command -v netexec &>/dev/null || command -v crackmapexec &>/dev/null; then
    log "nxc/netexec present"
else
    err "nxc/netexec MISSING (required) — the script's core enumeration needs it"
fi

missing_req=()
for t in "${REQUIRED[@]}"; do
    command -v "$t" &>/dev/null && log "$t" || { err "$t MISSING (required)"; missing_req+=("$t"); }
done
for t in "${OPTIONAL[@]}"; do
    command -v "$t" &>/dev/null && log "$t" || warn "$t missing (optional — that check will SKIP)"
done

echo
if [[ ${#missing_req[@]} -eq 0 ]]; then
    log "All required tools present. ad_enum.bash is ready."
else
    warn "Missing required tools: ${missing_req[*]}"
    warn "Re-run this script, or install them by hand, before relying on ad_enum.bash."
fi
warn "pipx installs land in ${CALLER_HOME}/.local/bin — open a new shell (or 'hash -r') if a tool isn't found yet."

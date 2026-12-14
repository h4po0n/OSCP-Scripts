#!/bin/bash
# linux_privesc_unified.sh — OSCP Linux PrivEsc Enumeration (unified)
# Run as the compromised user. No root required. Detection only, no exploits.
#
# 62 checks: the 49 validated checks from linux_privesc_check.sh, 9 gap checks
# (git hooks, package-manager hooks, /lib/modules, systemd user services,
# MySQL/PostgreSQL passwordless, interpreter-path hijack, Makefile, man-page),
# and 4 added gap checks (readable shadow/password backups, at-job scheduler,
# writable root-owned files/dirs, Kerberos config/keytabs/ticket caches), each
# linked to a methodology note under 04-Post-Exploitation/Linux-PrivEsc/. Check
# #7 (credential hunting) and #44 (local services) were also broadened — see
# those blocks and GROUP H.
#
# Companion files (optional — bundle in the SAME directory for full coverage):
#   les.sh   — Linux Exploit Suggester (kernel CVE matching, check #6)
#   pspy64   — process monitor (root cron/process detection, check #4)
# Missing companions degrade only their checks to CMD ERROR; everything else runs.
#
# Usage: ./linux_privesc_unified.sh [-p <password>]
#   -p <password>  Current user's password. Lets password-gated checks run —
#                  notably 'sudo -l' (checks 3, 8, 47) and DB credential reuse.
#                  NOTE: -p is visible to other local users via `ps aux` and lands
#                  in shell history. Env var PE_PASS is honored as an alternative.
#   -h             Help.
#
# Transfer: zip bundle.zip linux_privesc_unified.sh les.sh pspy64
#           scp bundle.zip user@target:/tmp/   (never copy-paste — preserves LF)
#           cd /tmp && unzip bundle.zip && chmod +x *.sh pspy64 && ./linux_privesc_unified.sh

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YEL='\033[1;33m'; GRN='\033[0;32m'
MAG='\033[0;35m'; CYN='\033[0;36m'; BLU='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'
SEP=$(printf '═%.0s' {1..74})
SEC=$(printf '─%.0s' {1..60})

# ── Companion files ───────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LES="${SCRIPT_DIR}/les.sh"
PSPY="${SCRIPT_DIR}/pspy64"

# pspy64 runs backgrounded for PSPY_DURATION seconds, started before check #1 so
# its window overlaps the whole sweep (CTF boxes often cron a job every minute —
# 90s guarantees at least one full minute boundary). check_cron (#4) only reads
# the crontab files; the pspy64 result is folded in by finalize_cron_result(),
# called after check #62, which is what actually blocks on it.
PSPY_DURATION=90
PSPY_BG_PID=""
PSPY_START_EPOCH=""
# Overridden in main() to "$(pwd)/pspy64_full_log.txt" — kept (not cleaned up on
# exit) so the full, unfiltered, every-UID log can be pulled back later.
PSPY_OUT_FILE="/tmp/.pe_pspy_bg_out"
CRON_ROOT_CRON=""
CRON_FALLBACK_PSPY_OUT=""
declare -a CRON_VULN_SCRIPTS=()

# ── Credentials (optional, via -p or PE_PASS) ─────────────────────────────────
CRED_PASS="${PE_PASS:-}"

# ── Result storage ────────────────────────────────────────────────────────────
# Format: "NUM|NAME|STATUS|DETAIL"   (vault note looked up by NUM in VAULT_MAP)
declare -a RESULTS=()

# ── Vault methodology map: check NUM → note under 04-Post-Exploitation/Linux-PrivEsc/
# print_summary appends "-> <note>" to VULNERABLE/INVESTIGATE findings. Blank/absent
# entries print no link (e.g. the les.sh extra "-" rows). Keeps the 49 result calls
# untouched — links are attached centrally here instead of at every call site.
declare -A VAULT_MAP=(
    ["1"]="SUID-SGID.md"                       ["2"]="Capabilities.md"
    ["3"]="Sudo-Abuse.md"                       ["4"]="Cron-Jobs.md"
    ["5"]="Service-Files.md"                    ["6"]="Kernel-Exploits.md"
    ["7"]="Linux-Credential-Hunting.md"         ["8"]="Race-Condition.md"
    ["9"]="Restricted-Shell-Escape.md"          ["10"]="Container-Escape.md"
    ["11"]="CUPS.md"                            ["12"]="Fail2ban.md"
    ["13"]="Wildcard-Injection.md"              ["14"]="PwnKit-CVE-2021-4034.md"
    ["15"]="Dirty-Sock-CVE-2019-7304.md"        ["16"]="Group-Abuse-Docker.md"
    ["17"]="Group-Abuse-LXC-LXD.md"             ["18"]="Group-Abuse-Video.md"
    ["19"]="Group-Abuse-Disk.md"                ["20"]="Group-Abuse-Adm.md"
    ["21"]="Group-Abuse-Staff.md"               ["22"]="TMUX-Socket-Hijacking.md"
    ["23"]="NFS-UID-Spoofing.md"                ["24"]="Update-MOTD-Injection.md"
    ["25"]="SSH-CA-Certificate-Signing.md"      ["26"]="PHP-Disabled-Functions-Bypass.md"
    ["27"]="NodeJS-Module-Hijacking.md"         ["28"]="Postfix-Disclaimer-Abuse.md"
    ["29"]="CP-Wildcard-Injection.md"           ["30"]="Rsyslog-SQL-Injection.md"
    ["31"]="DNS-SSH-Restriction-Bypass.md"      ["32"]="LD-SO-Hijacking.md"
    ["33"]="OpenBSD-Doas.md"                    ["34"]="AuthPF.md"
    ["35"]="PRNG-Exploitation.md"               ["36"]="Vendor-Diff-Backdoor.md"
    ["37"]="Third-Party-Consul.md"              ["38"]="Third-Party-Redis.md"
    ["39"]="Third-Party-Vault.md"               ["40"]="Third-Party-Docker-API.md"
    ["41"]="Third-Party-Kubernetes.md"          ["42"]="Writable-System-Files.md"
    ["43"]="PATH-Hijacking.md"                  ["44"]="_Linux-PrivEsc-Methodology.md"
    ["45"]="Baron-Samedit-CVE-2021-3156.md"     ["46"]="Dirty-Pipe-CVE-2022-0847.md"
    ["47"]="LD-Preload-Sudo-Env-Keep.md"        ["48"]="Systemd-Timer-Abuse.md"
    ["49"]="Shell-Startup-File-Hijacking.md"
    ["50"]="Git-Hooks-Abuse.md"                 ["51"]="Package-Manager-Hook-Injection.md"
    ["52"]="Kernel-Module-Injection.md"         ["53"]="Systemd-User-Service-Abuse.md"
    ["54"]="MySQL-Passwordless-Access.md"       ["55"]="PostgreSQL-Passwordless-Access.md"
    ["56"]="Python-Module-Import-Hijacking.md"  ["57"]="Makefile-Injection.md"
    ["58"]="Man-Page-Hijacking.md"
    ["59"]="Linux-Credential-Hunting.md"       ["60"]="Cron-Jobs.md"
    ["61"]="Writable-System-Files.md"          ["62"]="Kerberos-Keytab-Abuse.md"
    ["63"]="Sudo-Chroot-NSS-LPE.md"
)

# ── Helpers ───────────────────────────────────────────────────────────────────
result()  { RESULTS+=("$1|$2|$3|$4"); }   # result NUM NAME STATUS DETAIL
section() { echo -e "\n${BOLD}${CYN}[ $* ]${NC}\n${CYN}${SEC}${NC}"; }
found()   { echo -e "  ${RED}[!]${NC} $*"; }
invest()  { echo -e "  ${YEL}[?]${NC} $*"; }
cmderr()  { echo -e "  ${MAG}[X]${NC} $*"; }
info()    { echo -e "  ${CYN}[*]${NC} $*"; }
ok()      { echo -e "  ${GRN}[-]${NC} $*"; }
# cmd(): print the exact command a check is about to run, with variables already
# resolved, so a finding can be traced straight to a paste-ready command for the
# report. Call it as its own statement immediately before (or after setting up)
# the real command — never nest it inside a $(...) capture, or its own output
# would pollute that capture.
cmd()     { echo -e "  ${BLU}[CMD]${NC} $*"; }

# Run "sudo -l": use the supplied password (sudo -S) when available, else the
# non-interactive form. This is what lets sudo enumeration work on the common
# case where the account has a password-gated sudo entry.
run_sudo_l() {
    if [ -n "$CRED_PASS" ]; then
        echo "$CRED_PASS" | sudo -S -l 2>/dev/null
    else
        sudo -l -n 2>/dev/null
    fi
}

# Print the command run_sudo_l actually used, without echoing the password itself.
cmd_sudo_l() {
    if [ -n "$CRED_PASS" ]; then
        cmd "echo <password> | sudo -S -l"
    else
        cmd "sudo -l -n"
    fi
}

# Read a root-only file with the supplied password if direct read fails.
cred_cat() {
    cat "$@" 2>/dev/null && return 0
    [ -n "$CRED_PASS" ] && echo "$CRED_PASS" | sudo -S cat "$@" 2>/dev/null
}

# Print the command(s) cred_cat actually used, without echoing the password itself.
cmd_cred_cat() {
    cmd "cat $*"
    [ -n "$CRED_PASS" ] && cmd "echo <password> | sudo -S cat $*"
}

# Note: PSPY_OUT_FILE is deliberately NOT cleaned up here — it's the full,
# unfiltered pspy64 log, kept on disk so it can be pulled back after the run.
trap 'kill "$PSPY_BG_PID" 2>/dev/null; rm -f /tmp/.pe_snap1 /tmp/.pe_snap2 2>/dev/null' EXIT

# ── Preflight ─────────────────────────────────────────────────────────────────
preflight() {
    local missing=()
    [ ! -x "$LES" ]  && missing+=("les.sh")
    [ ! -x "$PSPY" ] && missing+=("pspy64")

    if [ ${#missing[@]} -gt 0 ]; then
        echo -e "\n${YEL}[!] Missing companion files in ${SCRIPT_DIR}:${NC}"
        for f in "${missing[@]}"; do
            echo -e "    ${MAG}✗${NC} $f"
        done
        echo -e "\n    ${YEL}Those checks will show CMD ERROR in the summary.${NC}"
        echo -ne "\n    Continue anyway? [y/N] "
        read -r ans
        [[ ! "$ans" =~ ^[Yy]$ ]] && { echo "Aborted."; exit 1; }
    fi
}

# Start pspy64 in the background for PSPY_DURATION seconds, writing to its own
# file (not the tee'd stdout) so it doesn't interleave with the other 61 checks'
# output. finalize_cron_result() blocks on PSPY_BG_PID after check #62.
start_pspy_bg() {
    [ -x "$PSPY" ] || return
    info "Starting pspy64 in the background for ${PSPY_DURATION}s (results fold into check 4 after the full sweep)..."
    cmd "timeout $PSPY_DURATION $PSPY -i 1000 > $PSPY_OUT_FILE &"
    timeout "$PSPY_DURATION" "$PSPY" -i 1000 > "$PSPY_OUT_FILE" 2>/dev/null &
    PSPY_BG_PID=$!
    PSPY_START_EPOCH=$(date +%s)
}

# ── Banner ────────────────────────────────────────────────────────────────────
banner() {
    local os; os=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2 || uname -s)
    local cred_line
    if [ -n "$CRED_PASS" ]; then
        cred_line="provided (sudo -l runs with password)"
    else
        cred_line="none (sudo -l limited to passwordless; pass -p <password>)"
    fi
    echo -e "\n${BOLD}${RED}${SEP}${NC}"
    echo -e "${BOLD}${RED}  LINUX PRIVESC UNIFIED${NC}"
    echo -e "${BOLD}${RED}${SEP}${NC}"
    echo -e "  ${CYN}User    :${NC} $(id)"
    echo -e "  ${CYN}Hostname:${NC} $(hostname 2>/dev/null)"
    echo -e "  ${CYN}Kernel  :${NC} $(uname -r)"
    echo -e "  ${CYN}OS      :${NC} ${os}"
    echo -e "  ${CYN}Date    :${NC} $(date)"
    echo -e "  ${CYN}Creds   :${NC} ${cred_line}"
    echo -e "${BOLD}${RED}${SEP}${NC}\n"
    if [ -n "$CRED_PASS" ]; then
        echo -e "  ${YEL}[!] -p password is visible to other local users via 'ps aux' and in shell history.${NC}\n"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP A — CORE TECHNIQUES
# ═══════════════════════════════════════════════════════════════════

# 1 — SUID/SGID Binaries
check_suid() {
    section "1. SUID/SGID Binaries"
    # pkexec intentionally omitted — covered by dedicated PwnKit check (#14)
    local GTFO="bash dash sh ash ksh csh zsh find vim vi nmap python python2 python3
        perl ruby lua awk gawk nawk mawk php env cp mv cat tee more less man ftp wget
        curl socat nc netcat ncat telnet screen git zip tar rsync strace ltrace gdb
        tclsh node nodejs openssl base64 base32 nice ionice start-stop-daemon
        exim exim4 pip pip3 make gcc cc taskset xargs ed emacs busybox"

    # Exclude /snap — containerized copies of system binaries, not directly exploitable
    cmd "find / -perm -4000 -type f 2>/dev/null | grep -v '^/snap/'"
    local suid_bins; suid_bins=$(find / -perm -4000 -type f 2>/dev/null | grep -v "^/snap/")

    if [ -z "$suid_bins" ]; then
        ok "No SUID binaries found"
        result "1" "SUID/SGID Binaries" "NOT_VULN" "none found"
        return
    fi

    local vuln_found=() unknown_found=()
    while IFS= read -r bin; do
        local bname; bname=$(basename "$bin")
        if echo "$GTFO" | grep -qw "$bname"; then
            found "GTFOBins match: $bin"
            vuln_found+=("$bname")
        else
            info "Non-standard SUID: $bin"
            unknown_found+=("$bname")
        fi
    done <<< "$suid_bins"

    # SGID — exclude common legitimate binaries
    cmd "find / -perm -2000 -type f 2>/dev/null | grep -vE '/usr/bin/(wall|write|ssh-agent|crontab|chage|expiry|at|newgrp)|^/snap/'"
    local sgid_bins; sgid_bins=$(find / -perm -2000 -type f 2>/dev/null \
        | grep -vE "/usr/bin/(wall|write|ssh-agent|crontab|chage|expiry|at|newgrp)|^/snap/")
    [ -n "$sgid_bins" ] && { invest "SGID binaries (verify exploitability):"; echo "$sgid_bins"; }

    if [ ${#vuln_found[@]} -gt 0 ]; then
        result "1" "SUID/SGID Binaries" "VULNERABLE" "${vuln_found[*]}"
    elif [ ${#unknown_found[@]} -gt 0 ]; then
        result "1" "SUID/SGID Binaries" "INVESTIGATE" "non-standard SUID: ${unknown_found[*]}"
    else
        ok "No GTFOBins matches in SUID set"
        result "1" "SUID/SGID Binaries" "NOT_VULN" "no GTFOBins matches"
    fi
}

# 2 — Capabilities
check_capabilities() {
    section "2. Linux Capabilities"
    if ! command -v getcap &>/dev/null; then
        cmderr "getcap not found"
        result "2" "Capabilities" "CMD_ERROR" "getcap not installed"
        return
    fi

    cmd "getcap -r / 2>/dev/null"
    local caps; caps=$(getcap -r / 2>/dev/null | grep -v "^$")

    if [ -z "$caps" ]; then
        ok "No capabilities set"
        result "2" "Capabilities" "NOT_VULN" "no capabilities found"
        return
    fi

    info "Capabilities found:"; echo "$caps"

    # " =ep" (space before =ep) means ALL capabilities — truly root-equivalent
    # Named dangerous caps: setuid, dac_read_search, dac_override, sys_admin
    local danger; danger=$(echo "$caps" | grep -iE "cap_setuid|cap_dac_read_search|cap_dac_override|cap_sys_admin| =ep")
    if [ -n "$danger" ]; then
        found "Dangerous capability:"
        echo "$danger" | while IFS= read -r l; do found "  $l"; done
        result "2" "Capabilities" "VULNERABLE" "$(echo "$danger" | head -1 | xargs)"
    else
        invest "Capabilities found but not directly dangerous — check GTFOBins"
        result "2" "Capabilities" "INVESTIGATE" "non-critical caps — verify via GTFOBins"
    fi
}

# 3 — Sudo Abuse
check_sudo() {
    section "3. Sudo Abuse"
    if ! command -v sudo &>/dev/null; then
        cmderr "sudo not found"
        result "3" "Sudo Abuse" "CMD_ERROR" "sudo not installed"
        return
    fi

    # -n = non-interactive; exit code 1 with "password required" means sudo IS configured
    cmd "sudo -l -n"
    local sudo_err; sudo_err=$(sudo -l -n 2>&1 >/dev/null)
    cmd_sudo_l
    local sudo_l;   sudo_l=$(run_sudo_l)   # uses -p password when supplied

    if [ -z "$sudo_l" ]; then
        if echo "$sudo_err" | grep -qiE "password is required|a password is required"; then
            invest "sudo requires password — run 'sudo -l' manually after obtaining password"
            result "3" "Sudo Abuse" "INVESTIGATE" "sudo configured, password required — check manually"
        else
            ok "No sudo privileges"
            result "3" "Sudo Abuse" "NOT_VULN" "no sudo entries"
        fi
        return
    fi

    info "Sudo entries:"; echo "$sudo_l"

    if echo "$sudo_l" | grep -qiE "NOPASSWD|\(ALL:ALL\) ALL|\(ALL\) ALL"; then
        found "Privileged sudo entry detected"
        echo "$sudo_l" | grep -iE "NOPASSWD|\(ALL" | while IFS= read -r l; do found "  $l"; done
        result "3" "Sudo Abuse" "VULNERABLE" "$(echo "$sudo_l" | grep -iE "NOPASSWD|\(ALL" | head -1 | xargs)"
    else
        invest "Sudo entries found — check each binary against GTFOBins"
        result "3" "Sudo Abuse" "INVESTIGATE" "limited sudo — verify via GTFOBins"
    fi
}

# 4 — Cron Jobs
check_cron() {
    section "4. Cron Jobs"
    local root_cron=""

    for f in /etc/crontab /etc/cron.d/*; do
        [ -r "$f" ] || continue
        cmd "grep -v '^#\|^\$' $f | grep -iE root"
        local hits; hits=$(grep -v "^#\|^$" "$f" 2>/dev/null | grep -iE "root")
        [ -n "$hits" ] && root_cron+="[$f]"$'\n'"$hits"$'\n'
    done
    if [ -r /var/spool/cron/crontabs/root ]; then
        cmd "cat /var/spool/cron/crontabs/root"
        root_cron+="[root crontab]"$'\n'"$(cat /var/spool/cron/crontabs/root 2>/dev/null)"$'\n'
    fi
    [ -n "$root_cron" ] && { info "Root cron entries:"; echo "$root_cron"; }
    CRON_ROOT_CRON="$root_cron"

    # pspy64 (if present) was already started in the background before check #1
    # (see start_pspy_bg) and keeps running under the other checks below; its
    # output is read and folded into this check's result by finalize_cron_result,
    # called after check #62, so the sweep never stalls waiting on it here.
    if [ ! -x "$PSPY" ]; then
        cmd "ps aux | awk '\$1==\"root\"{print \$0}' | sort -u   # snapshot 1, then again after sleep 3, diffed"
        ps aux 2>/dev/null | awk '$1=="root"{print $0}' | sort -u > /tmp/.pe_snap1 2>/dev/null
        sleep 3
        ps aux 2>/dev/null | awk '$1=="root"{print $0}' | sort -u > /tmp/.pe_snap2 2>/dev/null
        CRON_FALLBACK_PSPY_OUT=$(diff /tmp/.pe_snap1 /tmp/.pe_snap2 2>/dev/null | grep '^>' | sed 's/^> //')
        [ -n "$CRON_FALLBACK_PSPY_OUT" ] && { invest "New root processes (ps snapshot):"; echo "$CRON_FALLBACK_PSPY_OUT"; }
    fi

    local vuln_scripts=()
    while IFS= read -r line; do
        # Match any absolute path (with or without extension) as the script field
        local script; script=$(echo "$line" | grep -oP '/[a-zA-Z0-9_./-]+' \
            | grep -vE "^/usr/sbin/cron|^/bin/|^/usr/bin/" | head -1)
        [ -z "$script" ] && continue
        [ -f "$script" ] || continue
        [ -w "$script" ] && { found "Writable cron script: $script"; vuln_scripts+=("$script"); }
    done <<< "$root_cron"
    CRON_VULN_SCRIPTS=("${vuln_scripts[@]}")

    # at job queue — often overlooked alternative to cron
    if command -v atq &>/dev/null; then
        cmd "atq"
        local at_jobs; at_jobs=$(atq 2>/dev/null)
        if [ -n "$at_jobs" ]; then
            invest "Pending at jobs:"; echo "$at_jobs"
            invest "Inspect with: at -c <job_number>"
        fi
    fi

    # result "4" is NOT called here — see finalize_cron_result().
}

# Finalizes check #4 (Cron Jobs): blocks on the backgrounded pspy64 run started
# by start_pspy_bg (or uses the ps-snapshot fallback check_cron already ran
# synchronously when pspy64 wasn't present), then calls result "4" exactly once.
# Called after check #62 so pspy64's full PSPY_DURATION window overlaps the rest
# of the sweep instead of stalling it right at check 4.
finalize_cron_result() {
    section "4. Cron Jobs — pspy64 results"
    local pspy_out=""
    if [ -n "$PSPY_BG_PID" ]; then
        info "Waiting on backgrounded pspy64 (started before check 1) to finish..."
        wait "$PSPY_BG_PID" 2>/dev/null
        info "Full pspy64 log (every UID, untruncated): $PSPY_OUT_FILE"

        # pspy64 dumps the entire pre-existing process table at startup (stamped
        # with the startup second) before it ever sees a new spawn, so neither a
        # head cap (shows only that stale dump) nor a tail cap (can silently drop
        # earlier real activity if there's more of it than the cap) is right here.
        # Instead drop everything up through PSPY_START_EPOCH+2s (buffer for a
        # busy /proc dump spanning more than one second) and keep every line
        # after it — pspy64's "YYYY/MM/DD HH:MM:SS" timestamp sorts correctly as
        # a plain string, so no per-line date parsing is needed.
        local cutoff="" new_events=""
        [ -n "$PSPY_START_EPOCH" ] && cutoff=$(date -d "@$((PSPY_START_EPOCH + 2))" "+%Y/%m/%d %H:%M:%S" 2>/dev/null)
        if [ -n "$cutoff" ]; then
            new_events=$(grep -v "grep" "$PSPY_OUT_FILE" 2>/dev/null \
                | awk -v cutoff="$cutoff" '{ ts=$1" "$2; if (ts > cutoff) print }')
        else
            new_events=$(grep -v "grep" "$PSPY_OUT_FILE" 2>/dev/null)
        fi

        # Split by UID: root activity decides this check's VULNERABLE/INVESTIGATE
        # status same as before; other-user activity is a pivot lead (an
        # intermediate service account you'd need before reaching root) and is
        # shown separately, informational only. Our own UID is excluded from the
        # "other" bucket — that's just us running the sweep, not a pivot target.
        local self_uid; self_uid=$(id -u)
        local pspy_root="" pspy_other=""
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            local uid; uid=$(echo "$line" | grep -oP 'UID=\K[0-9]+')
            [ -z "$uid" ] && continue
            if [ "$uid" = "0" ]; then
                pspy_root+="$line"$'\n'
            elif [ "$uid" != "$self_uid" ]; then
                pspy_other+="$line"$'\n'
            fi
        done <<< "$new_events"
        pspy_out="$pspy_root"

        if [ -n "$pspy_root" ]; then
            invest "pspy64 — root processes seen:"; echo -n "$pspy_root"
        else
            ok "pspy64: no new root processes observed"
        fi
        if [ -n "$pspy_other" ]; then
            invest "pspy64 — other-user activity (potential pivot targets — doesn't affect this check's status):"
            echo -n "$pspy_other"
        fi
    else
        pspy_out="$CRON_FALLBACK_PSPY_OUT"
    fi

    if [ -z "$CRON_ROOT_CRON" ] && [ -z "$pspy_out" ]; then
        ok "No root cron jobs found"
        result "4" "Cron Jobs" "NOT_VULN" "no root cron jobs"
        return
    fi

    if [ ${#CRON_VULN_SCRIPTS[@]} -gt 0 ]; then
        result "4" "Cron Jobs" "VULNERABLE" "writable: ${CRON_VULN_SCRIPTS[0]}"
    else
        invest "Root crons/processes found — check script and directory writability"
        result "4" "Cron Jobs" "INVESTIGATE" "root crons present, manual writability check needed"
    fi
}

# 5 — Writable Service Files
check_services() {
    section "5. Writable Service Files"
    if ! command -v systemctl &>/dev/null; then
        cmderr "systemctl not found (non-systemd host)"
        result "5" "Service Files" "CMD_ERROR" "systemctl not available"
        return
    fi

    cmd "find /etc/systemd /lib/systemd /usr/lib/systemd -name '*.service' | grep -v '^/snap/'"
    local writable_svc=()
    while IFS= read -r svc; do
        [ -w "$svc" ] && writable_svc+=("$svc")
    done < <(find /etc/systemd /lib/systemd /usr/lib/systemd -name "*.service" 2>/dev/null \
        | grep -v "^/snap/")

    if [ ${#writable_svc[@]} -gt 0 ]; then
        local count=${#writable_svc[@]}
        for svc in "${writable_svc[@]}"; do found "Writable service file: $svc"; done
        result "5" "Service Files" "VULNERABLE" "$count writable .service files (first: ${writable_svc[0]##*/})"
        return
    fi

    cmd "grep -rh '^ExecStart=' /etc/systemd /lib/systemd /usr/lib/systemd | grep -oP '/[^ ]+' | sort -u"
    local vuln_bin=()
    while IFS= read -r bin; do
        [ -f "$bin" ] && [ -w "$bin" ] && vuln_bin+=("$bin")
    done < <(grep -rh "^ExecStart=" /etc/systemd /lib/systemd /usr/lib/systemd 2>/dev/null \
        | grep -oP '/[^ ]+' | sort -u)

    if [ ${#vuln_bin[@]} -gt 0 ]; then
        for b in "${vuln_bin[@]}"; do found "Writable ExecStart binary: $b"; done
        result "5" "Service Files" "VULNERABLE" "writable ExecStart: ${vuln_bin[0]}"
    else
        ok "No writable service files or ExecStart binaries"
        result "5" "Service Files" "NOT_VULN" "no writable service files"
    fi
}

# 6 — Kernel Exploits (via les.sh)
check_kernel() {
    section "6. Kernel Exploits"
    local kver; kver=$(uname -r)
    info "Kernel: $kver"
    info "Sudo:   $(sudo -V 2>/dev/null | head -1 || echo 'not found')"

    if [ ! -x "$LES" ]; then
        cmderr "les.sh not found at $LES"
        result "6" "Kernel Exploits" "CMD_ERROR" "les.sh missing — kernel: $kver"
        return
    fi

    info "Running les.sh (30s timeout — no internet required)..."
    cmd "timeout 30 bash $LES"
    local les_out; les_out=$(timeout 30 bash "$LES" 2>/dev/null)
    if [ $? -eq 124 ]; then
        cmderr "les.sh timed out — wrong version? Use mzet/linux-exploit-suggester (offline)"
        result "6" "Kernel Exploits" "CMD_ERROR" "les.sh timed out — verify offline version"
        return
    fi
    echo "$les_out"

    local cves; cves=$(echo "$les_out" | grep -oP 'CVE-\d{4}-\d+' | sort -u)

    if [ -z "$cves" ]; then
        ok "les.sh found no matching CVEs for kernel $kver"
        result "6" "Kernel Exploits" "NOT_VULN" "no les.sh matches for $kver"
        return
    fi

    found "les.sh suggests: $(echo "$cves" | tr '\n' ' ')"

    # CVEs handled by their own dedicated checks — skip from extra-row list
    local HANDLED="CVE-2021-4034 CVE-2019-7304"

    local extra_cves=()
    while IFS= read -r cve; do
        echo "$HANDLED" | grep -qw "$cve" || extra_cves+=("$cve")
    done <<< "$cves"

    result "6" "Kernel Exploits" "INVESTIGATE" "les.sh: $(echo "$cves" | head -3 | tr '\n' ' ')"

    # Each unhandled CVE gets its own summary row
    for cve in "${extra_cves[@]}"; do
        local desc; desc=$(echo "$les_out" | grep -i "$cve" \
            | sed 's/.*\[//;s/\].*//' | grep -v "^$" | head -1)
        [ -z "$desc" ] && desc="les.sh identified — unable to confirm"
        result "-" "les.sh: $cve" "INVESTIGATE" "$desc"
    done
}

# 7 — Credential Hunting
check_credentials() {
    section "7. Credential Hunting"
    local vuln_creds=() invest_creds=()

    # Shell history
    cmd "cat ~/.bash_history ~/.zsh_history ~/.mysql_history ~/.psql_history | grep -iE 'pass|su |ssh |mysql|psql'"
    local hist_hits; hist_hits=$(cat ~/.bash_history ~/.zsh_history \
        ~/.mysql_history ~/.psql_history 2>/dev/null \
        | grep -iE "pass|su |ssh |mysql|psql" | grep -v "^#" | head -10)
    [ -n "$hist_hits" ] && { found "Credentials in shell history:"; echo "$hist_hits"; vuln_creds+=("history"); }

    # .env files
    cmd "find / -name .env 2>/dev/null | xargs -r grep -liE 'password|DB_PASS|SECRET'"
    local env_hits; env_hits=$(find / -name ".env" 2>/dev/null \
        | xargs -r grep -liE "password|DB_PASS|SECRET" 2>/dev/null | head -5)
    [ -n "$env_hits" ] && { found ".env files with credentials:"; echo "$env_hits"; vuln_creds+=(".env"); }

    # Web config files
    cmd "find /var/www /opt -name wp-config.php -o -name config.php -o -name database.php | xargs -r grep -liE 'password|passwd|DB_PASS'"
    local web_hits; web_hits=$(find /var/www /opt -name "wp-config.php" \
        -o -name "config.php" -o -name "database.php" 2>/dev/null \
        | xargs -r grep -liE "password|passwd|DB_PASS" 2>/dev/null | head -5)
    [ -n "$web_hits" ] && { found "Web config with credentials:"; echo "$web_hits"; vuln_creds+=("web-config"); }

    # Service config files
    cmd "cat /etc/mysql/debian.cnf /root/.my.cnf /etc/grafana/grafana.ini | grep -iE 'password|passwd'"
    local svc_hits; svc_hits=$(cat /etc/mysql/debian.cnf /root/.my.cnf \
        /etc/grafana/grafana.ini 2>/dev/null \
        | grep -iE "password|passwd" | grep -v "^#" | head -5)
    [ -n "$svc_hits" ] && { found "Service config credentials:"; echo "$svc_hits"; vuln_creds+=("service-config"); }

    # Environment variables
    cmd "env | grep -iE 'password|pass|secret|key|token|api'"
    local env_vars; env_vars=$(env 2>/dev/null \
        | grep -iE "password|pass|secret|key|token|api" | head -10)
    [ -n "$env_vars" ] && { found "Credential env vars:"; echo "$env_vars"; vuln_creds+=("env-vars"); }

    # Mail spools — root/user mail frequently leaks creds and hints on OSCP boxes
    cmd "grep -riE 'pass(word)?|creds?|login' /var/mail /var/spool/mail"
    local mail_hits; mail_hits=$(grep -riE "pass(word)?|creds?|login" \
        /var/mail /var/spool/mail 2>/dev/null | head -10)
    [ -n "$mail_hits" ] && { found "Credentials/hints in mail spools:"; echo "$mail_hits"; vuln_creds+=("mail"); }

    # App credential files (tomcat, git, netrc, pgpass, aws, kube)
    cmd "find / -type f \( -name tomcat-users.xml -o -name .git-credentials -o -name .netrc -o -name .pgpass -o -path '*/.aws/credentials' -o -path '*/.kube/config' \)"
    local app_files; app_files=$(find / -type f \( \
        -name "tomcat-users.xml" -o -name ".git-credentials" -o -name ".netrc" \
        -o -name ".pgpass" -o -path "*/.aws/credentials" -o -path "*/.kube/config" \
        \) 2>/dev/null | head -10)
    [ -n "$app_files" ] && { found "App credential files present:"; echo "$app_files"; vuln_creds+=("app-cred-files"); }
    cmd "grep -iE 'password=|credentials=' /etc/fstab"
    local fstab_hits; fstab_hits=$(grep -iE "password=|credentials=" /etc/fstab 2>/dev/null)
    [ -n "$fstab_hits" ] && { found "SMB/mount credentials in /etc/fstab:"; echo "$fstab_hits"; vuln_creds+=("fstab-creds"); }

    # Passwords on process command lines (services started with inline creds)
    cmd "ps aux | grep -iE 'password=|pass=|PGPASSWORD|MYSQL_PWD|--password'"
    local ps_hits; ps_hits=$(ps aux 2>/dev/null \
        | grep -iE "password=|pass=|PGPASSWORD|MYSQL_PWD|--password" | grep -v "grep" | head -10)
    [ -n "$ps_hits" ] && { found "Possible credentials in process args:"; echo "$ps_hits"; vuln_creds+=("process-args"); }

    # Broad sweep for cleartext secrets in common app/config roots (bounded)
    cmd "grep -rilE 'password|passwd|secret|api[_-]?key' /var/www /opt /srv /etc"
    local broad_hits; broad_hits=$(grep -rilE "password|passwd|secret|api[_-]?key" \
        /var/www /opt /srv /etc 2>/dev/null | grep -vE "\.(1|gz|cache)$" | head -15)
    [ -n "$broad_hits" ] && { invest "Config files mentioning secrets (verify):"; echo "$broad_hits"; invest_creds+=("config-secrets"); }

    # SSH private keys — INVESTIGATE only (need to assess if unencrypted and useful)
    cmd "find /home /root \( -name id_rsa -o -name id_dsa -o -name id_ecdsa -o -name id_ed25519 -o -name '*.pem' \) -type f"
    local ssh_key_count=0
    while IFS= read -r keyfile; do
        invest "SSH private key: $(ls -la "$keyfile" 2>/dev/null)"
        ((ssh_key_count++))
    done < <(find /home /root \( -name "id_rsa" -o -name "id_dsa" -o -name "id_ecdsa" \
        -o -name "id_ed25519" -o -name "*.pem" \) -type f 2>/dev/null)
    [ "$ssh_key_count" -gt 0 ] && invest_creds+=("ssh-keys ($ssh_key_count files — verify unencrypted)")

    if [ ${#vuln_creds[@]} -gt 0 ]; then
        result "7" "Credential Hunting" "VULNERABLE" "found: ${vuln_creds[*]}"
    elif [ ${#invest_creds[@]} -gt 0 ]; then
        result "7" "Credential Hunting" "INVESTIGATE" "${invest_creds[*]}"
    else
        ok "No obvious credentials in common locations"
        result "7" "Credential Hunting" "NOT_VULN" "no credentials found"
    fi
}

# 8 — Race Condition / Logrotate
check_race_condition() {
    section "8. Race Condition / Logrotate"
    local vuln=0

    if command -v logrotate &>/dev/null; then
        cmd "find /etc/logrotate.d -type f"
        while IFS= read -r conf; do
            local logfile; logfile=$(grep -v "^#" "$conf" 2>/dev/null \
                | grep -oP '^/[^\s{]+' | head -1)
            [ -z "$logfile" ] && continue
            local logdir; logdir=$(dirname "$logfile")
            if [ -w "$logdir" ]; then
                found "Writable log directory for logrotate: $logdir ($conf)"
                vuln=1
            else
                invest "logrotate config: $conf (log dir not writable)"
            fi
        done < <(find /etc/logrotate.d -type f 2>/dev/null)
    fi

    # uses -p password when supplied, else non-interactive sudo -l
    cmd_sudo_l
    local sudo_scripts; sudo_scripts=$(run_sudo_l \
        | grep -oP '/[^\s]+\.(sh|py|pl)' | sort -u)
    if [ -n "$sudo_scripts" ]; then
        while IFS= read -r script; do
            [ -r "$script" ] || continue
            cmd "grep -q /tmp/ $script && ! grep -qE 'mktemp(\s|\$)' $script"
            if grep -q "/tmp/" "$script" && ! grep -qE "mktemp(\s|$)" "$script"; then
                found "Sudo script with insecure /tmp usage: $script"
                vuln=1
            fi
        done <<< "$sudo_scripts"
    fi

    if [ "$vuln" -eq 1 ]; then
        result "8" "Race Condition/Logrotate" "VULNERABLE" "writable log dir or insecure /tmp in sudo script"
    else
        ok "No obvious race condition targets"
        result "8" "Race Condition/Logrotate" "NOT_VULN" "no obvious targets"
    fi
}

# 9 — Restricted Shell
check_restricted_shell() {
    section "9. Restricted Shell"
    local shell; shell="$SHELL"
    info "Current shell: $shell"

    if echo "$shell" | grep -qE "rbash|rksh|rzsh"; then
        found "Restricted shell detected: $shell"
        invest "Escape: vi -> :!/bin/bash  |  python3 -c 'import pty;pty.spawn(\"/bin/bash\")'  |  ssh -t host bash"
        result "9" "Restricted Shell" "INVESTIGATE" "restricted shell ($shell) — check escape methods"
    elif [ -n "$SSH_ORIGINAL_COMMAND" ]; then
        invest "SSH forced command active: $SSH_ORIGINAL_COMMAND"
        result "9" "Restricted Shell" "INVESTIGATE" "SSH forced command — verify shell access"
    else
        ok "Standard shell: $shell"
        result "9" "Restricted Shell" "NOT_VULN" "standard shell: $shell"
    fi
}

# 10 — Container Escape
check_container() {
    section "10. Container Escape"
    local in_container=0
    [ -f "/.dockerenv" ] && in_container=1
    [ -f "/run/.containerenv" ] && in_container=1
    cmd "grep -qi 'docker\|lxc\|kubepods\|containerd' /proc/1/cgroup"
    grep -qi "docker\|lxc\|kubepods\|containerd" /proc/1/cgroup 2>/dev/null && in_container=1

    if [ "$in_container" -eq 0 ]; then
        ok "Not running in a container"
        result "10" "Container Escape" "NOT_VULN" "not in container"
        return
    fi

    found "Container environment detected"
    local vectors=()

    cmd "[ -w /var/run/docker.sock ]"
    [ -w /var/run/docker.sock ] && { found "Docker socket writable!"; vectors+=("docker.sock"); }

    cmd "cat /proc/self/status | grep CapEff"
    if cat /proc/self/status 2>/dev/null | grep CapEff | grep -qv "0000000000000000"; then
        local capeff; capeff=$(cat /proc/self/status 2>/dev/null | grep CapEff | awk '{print $2}')
        invest "Non-zero CapEff: $capeff (check for CAP_SYS_ADMIN)"
        vectors+=("capabilities")
    fi

    cmd "mount | grep -E '^/dev/(sd|vd|nvme|xvd)'"
    if mount 2>/dev/null | grep -qE "^/dev/(sd|vd|nvme|xvd)"; then
        invest "Host block device may be mounted"; vectors+=("host-mount")
    fi

    if [ ${#vectors[@]} -gt 0 ]; then
        result "10" "Container Escape" "VULNERABLE" "${vectors[*]}"
    else
        invest "In container — no obvious escape vector; check manually"
        result "10" "Container Escape" "INVESTIGATE" "in container, no obvious vector"
    fi
}

# 11 — CUPS (CVE-2024-47176)
check_cups() {
    section "11. CUPS (CVE-2024-47176)"
    local cups_running=0
    cmd "ps aux | grep cupsd"
    ps aux 2>/dev/null | grep -q "[c]upsd" && cups_running=1
    cmd "ss -tlnp | grep ':631\b'   # or: netstat -tlnp | grep ':631\b'"
    { ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; } | grep -q ":631\b" && cups_running=1

    if [ "$cups_running" -eq 0 ]; then
        ok "CUPS not running"
        result "11" "CUPS" "NOT_VULN" "cupsd not running"
        return
    fi

    cmd "ps aux | grep cupsd | awk '{print \$1}'"
    local cups_user; cups_user=$(ps aux 2>/dev/null | grep "[c]upsd" | awk '{print $1}' | head -1)
    info "CUPS running as: $cups_user"

    if [ "$cups_user" = "root" ]; then
        found "CUPS running as root on port 631 — CVE-2024-47176"
        result "11" "CUPS" "INVESTIGATE" "cupsd as root:631 — verify version < 2.4.11"
    else
        invest "CUPS running as $cups_user"
        result "11" "CUPS" "INVESTIGATE" "cupsd running as $cups_user — verify version"
    fi
}

# 12 — Fail2ban
check_fail2ban() {
    section "12. Fail2ban"
    cmd "ps aux | grep fail2ban"
    if ! ps aux 2>/dev/null | grep -q "[f]ail2ban"; then
        ok "fail2ban not running"
        result "12" "Fail2ban" "NOT_VULN" "fail2ban not running"
        return
    fi

    cmd "ps aux | grep fail2ban | awk '{print \$1}'"
    local fb_user; fb_user=$(ps aux 2>/dev/null | grep "[f]ail2ban" | awk '{print $1}' | head -1)
    info "fail2ban running as: $fb_user"

    cmd "find /etc/fail2ban/action.d -type f -name '*.conf'"
    local writable_actions=()
    while IFS= read -r f; do
        [ -w "$f" ] && writable_actions+=("$f")
    done < <(find /etc/fail2ban/action.d -type f -name "*.conf" 2>/dev/null)

    if [ ${#writable_actions[@]} -gt 0 ] && [ "$fb_user" = "root" ]; then
        for f in "${writable_actions[@]}"; do found "Writable fail2ban action: $f"; done
        result "12" "Fail2ban" "VULNERABLE" "writable action.d + running as root"
    elif [ "$fb_user" = "root" ]; then
        invest "fail2ban running as root — action.d not writable by current user"
        result "12" "Fail2ban" "INVESTIGATE" "running as root, action.d not writable"
    else
        invest "fail2ban running as $fb_user"
        result "12" "Fail2ban" "INVESTIGATE" "running as $fb_user — confirm root"
    fi
}

# 13 — Wildcard Injection (tar/rsync)
check_wildcard() {
    section "13. Wildcard Injection"
    cmd "grep -h -r '' /etc/crontab /etc/cron.d/ /var/spool/cron/crontabs/root | grep -iE '(tar|rsync)\s.*\*'"
    local wild_crons; wild_crons=$(grep -h -r "" /etc/crontab /etc/cron.d/ \
        /var/spool/cron/crontabs/root 2>/dev/null \
        | grep -v "^#" | grep -iE "(tar|rsync)\s.*\*")

    if [ -z "$wild_crons" ]; then
        ok "No tar/rsync wildcard cron patterns found"
        result "13" "Wildcard Injection" "NOT_VULN" "no wildcard cron"
        return
    fi

    info "Wildcard cron patterns:"; echo "$wild_crons"
    local vuln=0
    while IFS= read -r line; do
        local dir; dir=$(echo "$line" | grep -oP '/[a-zA-Z0-9/_.-]+' \
            | grep -vE "^/usr|^/bin|^/sbin|\.tar|\.gz" | tail -1)
        if [ -n "$dir" ] && [ -w "$dir" ]; then
            found "Writable wildcard target: $dir"; vuln=1
        else
            invest "Wildcard cron dir not writable: $dir"
        fi
    done <<< "$wild_crons"

    if [ "$vuln" -eq 1 ]; then
        result "13" "Wildcard Injection" "VULNERABLE" "writable dir with tar/rsync wildcard cron"
    else
        result "13" "Wildcard Injection" "INVESTIGATE" "wildcard cron found, check dir writability"
    fi
}

# 14 — PwnKit (CVE-2021-4034)
check_pwnkit() {
    section "14. PwnKit (CVE-2021-4034)"
    if ! command -v pkexec &>/dev/null; then
        ok "pkexec not installed"
        result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "pkexec not found"
        return
    fi

    local pkexec_path; pkexec_path=$(command -v pkexec)
    cmd "ls -la $pkexec_path"
    local perms; perms=$(ls -la "$pkexec_path" 2>/dev/null)
    info "pkexec: $perms"

    if ! echo "$perms" | grep -qE "^-rws|^-r-s"; then
        ok "pkexec does not have SUID bit"
        result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "pkexec not SUID"
        return
    fi

    # Debian/Ubuntu package changelogs record exactly when the CVE-2021-4034 fix landed —
    # authoritative, unlike comparing against the hardcoded FIRST_SAFE table below (which
    # goes stale and can misjudge an unlisted point release or an odd backport numbering,
    # producing a false VULNERABLE). Check this first and trust a hit outright.
    cmd "zcat /usr/share/doc/policykit-1/changelog.Debian.gz | grep -i CVE-2021-4034"
    local changelog_hit; changelog_hit=$(zcat /usr/share/doc/policykit-1/changelog.Debian.gz 2>/dev/null \
        | grep -i "CVE-2021-4034")
    if [ -n "$changelog_hit" ]; then
        ok "Changelog confirms CVE-2021-4034 fix is present — patched"
        info "  $(echo "$changelog_hit" | head -1 | xargs)"
        result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "changelog confirms CVE-2021-4034 patched"
        return
    fi

    # No changelog hit — doesn't confirm vulnerable (changelog may be absent, truncated,
    # or not credit the CVE by name), so fall back to the version-table heuristic.
    # Prefer dpkg for accurate version (pkexec --version only returns upstream "0.105",
    # not the distro subversion that contains backport security patches)
    cmd "dpkg -l policykit-1"
    local pkg_ver; pkg_ver=$(dpkg -l policykit-1 2>/dev/null | awk '/^ii/{print $3}' | head -1)

    if [ -n "$pkg_ver" ]; then
        info "polkit package: $pkg_ver"

        # First patched package version per Ubuntu release
        declare -A FIRST_SAFE=(
            ["14.04"]="0.105-4ubuntu3.14.04.6"
            ["16.04"]="0.105-14.1ubuntu0.5"
            ["18.04"]="0.105-20ubuntu0.18.04.6"
            ["20.04"]="0.105-26ubuntu1.2"
            ["21.10"]="0.105-31ubuntu0.1"
            ["22.04"]="0.105-33ubuntu1.1"
        )

        cmd "grep VERSION_ID /etc/os-release"
        local distro_ver; distro_ver=$(grep VERSION_ID /etc/os-release 2>/dev/null | cut -d'"' -f2)

        # Ubuntu 22.10 and later all released after the CVE-2021-4034 patch (Jan 2022)
        if dpkg --compare-versions "${distro_ver:-0}" ge "22.10" 2>/dev/null; then
            ok "Ubuntu $distro_ver — released after CVE-2021-4034 patch window"
            result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "Ubuntu $distro_ver — post-patch release"
            return
        fi

        local min_safe="${FIRST_SAFE[$distro_ver]}"

        if [ -n "$min_safe" ]; then
            if dpkg --compare-versions "$pkg_ver" ge "$min_safe" 2>/dev/null; then
                ok "polkit $pkg_ver >= $min_safe — patched (Ubuntu $distro_ver)"
                result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "polkit $pkg_ver — backport-patched"
            else
                found "polkit $pkg_ver < $min_safe — VULNERABLE (Ubuntu $distro_ver)"
                result "14" "PwnKit (CVE-2021-4034)" "VULNERABLE" "polkit $pkg_ver — unpatched, exploit: berdav/CVE-2021-4034"
            fi
        else
            # Unknown Ubuntu/Debian release — fall back to upstream version
            if dpkg --compare-versions "$pkg_ver" ge "0.120" 2>/dev/null; then
                ok "polkit $pkg_ver >= 0.120 — patched"
                result "14" "PwnKit (CVE-2021-4034)" "NOT_VULN" "polkit $pkg_ver — patched"
            else
                invest "polkit $pkg_ver — unknown distro ($distro_ver), backport status unclear"
                invest "Verify: dpkg -l policykit-1 and compare to known patched version for your OS"
                result "14" "PwnKit (CVE-2021-4034)" "INVESTIGATE" "polkit $pkg_ver — verify backport patch"
            fi
        fi
    else
        # No dpkg (non-Debian) — try rpm, fall back to binary version
        cmd "rpm -q polkit --queryformat '%{VERSION}-%{RELEASE}'"
        local rpm_ver; rpm_ver=$(rpm -q polkit --queryformat '%{VERSION}-%{RELEASE}' 2>/dev/null \
            | grep -v "not installed")
        if [ -n "$rpm_ver" ]; then
            info "polkit rpm: $rpm_ver"
            invest "RPM-based system — verify polkit version against CVE-2021-4034 advisory"
            result "14" "PwnKit (CVE-2021-4034)" "INVESTIGATE" "rpm polkit $rpm_ver — verify patch"
        else
            cmd "pkexec --version"
            local binary_ver; binary_ver=$(pkexec --version 2>/dev/null | grep -oP '\d+\.\d+' | head -1)
            info "polkit (binary only): ${binary_ver:-unknown}"
            invest "Cannot determine distro package version — run: dpkg -l policykit-1 or rpm -q polkit"
            result "14" "PwnKit (CVE-2021-4034)" "INVESTIGATE" "pkexec SUID, package version unconfirmed"
        fi
    fi
}

# 15 — Dirty Sock (CVE-2019-7304)
check_dirty_sock() {
    section "15. Dirty Sock (CVE-2019-7304 — snapd)"
    if ! command -v snap &>/dev/null && \
       [ ! -S /run/snapd.socket ] && [ ! -S /run/snapd-snap.socket ]; then
        ok "snapd not installed"
        result "15" "Dirty Sock (CVE-2019-7304)" "NOT_VULN" "snapd not installed"
        return
    fi

    cmd "snap version"
    local snap_ver; snap_ver=$(snap version 2>/dev/null | grep "^snapd" | grep -oP '[\d.]+' | head -1)
    info "snapd version: ${snap_ver:-unknown}"

    if [ -n "$snap_ver" ]; then
        local major; major=$(echo "$snap_ver" | cut -d. -f1)
        local minor; minor=$(echo "$snap_ver" | cut -d. -f2)
        if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 37 ]; }; then
            found "snapd $snap_ver < 2.37 — VULNERABLE to Dirty Sock"
            result "15" "Dirty Sock (CVE-2019-7304)" "VULNERABLE" "snapd $snap_ver — exploit available"
        else
            ok "snapd $snap_ver >= 2.37 — patched"
            result "15" "Dirty Sock (CVE-2019-7304)" "NOT_VULN" "snapd $snap_ver — patched"
        fi
    else
        invest "snapd present but version unclear"
        result "15" "Dirty Sock (CVE-2019-7304)" "INVESTIGATE" "snapd found, version unconfirmed"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP B — GROUP MEMBERSHIP
# ═══════════════════════════════════════════════════════════════════

# 16 — Docker Group
check_docker_group() {
    section "16. Docker Group"
    cmd "id"
    if ! id | grep -qw "docker"; then
        ok "Not in docker group"
        result "16" "Docker Group" "NOT_VULN" "not in docker group"
        return
    fi

    found "Current user is in docker group"
    cmd "docker info"
    if docker info &>/dev/null 2>&1; then
        found "Docker daemon accessible — can escape to root via container mount"
        result "16" "Docker Group" "VULNERABLE" "docker group + daemon accessible"
    else
        invest "In docker group but daemon unresponsive"
        result "16" "Docker Group" "INVESTIGATE" "docker group — daemon may be stopped"
    fi
}

# 17 — LXC/LXD Group
check_lxd_group() {
    section "17. LXC/LXD Group"
    cmd "id"
    if ! id | grep -qwE "lxd|lxc"; then
        ok "Not in lxd/lxc group"
        result "17" "LXC/LXD Group" "NOT_VULN" "not in lxd or lxc group"
        return
    fi

    found "Current user is in lxd/lxc group"
    cmd "lxc list"
    if command -v lxc &>/dev/null && lxc list &>/dev/null 2>&1; then
        found "lxc accessible — can mount host filesystem as root"
        result "17" "LXC/LXD Group" "VULNERABLE" "lxd group + lxc accessible"
    else
        invest "In lxd/lxc group but lxc unavailable or uninitialized"
        result "17" "LXC/LXD Group" "INVESTIGATE" "lxd group — lxc may need initializing"
    fi
}

# 18 — Video Group
check_video_group() {
    section "18. Video Group"
    cmd "id"
    if id | grep -qw "video"; then
        found "In video group — framebuffer readable (/dev/fb0)"
        info "Screenshot: cat /dev/fb0 > /tmp/screen.raw"
        result "18" "Video Group" "VULNERABLE" "video group — framebuffer readable"
    else
        ok "Not in video group"
        result "18" "Video Group" "NOT_VULN" "not in video group"
    fi
}

# 19 — Disk Group
check_disk_group() {
    section "19. Disk Group"
    cmd "id"
    if id | grep -qw "disk"; then
        found "In disk group — raw disk access via debugfs"
        cmd "ls /dev/sd* /dev/vd* /dev/nvme*"
        local disks; disks=$(ls /dev/sd* /dev/vd* /dev/nvme* 2>/dev/null | head -3 | tr '\n' ' ')
        [ -n "$disks" ] && info "Block devices: $disks"
        result "19" "Disk Group" "VULNERABLE" "disk group — debugfs /dev/sdX"
    else
        ok "Not in disk group"
        result "19" "Disk Group" "NOT_VULN" "not in disk group"
    fi
}

# 20 — Adm Group
check_adm_group() {
    section "20. Adm Group"
    cmd "id"
    if id | grep -qw "adm"; then
        found "In adm group — system logs readable"
        invest "Check /var/log/auth.log and /var/log/syslog for credentials"
        cmd "grep -iE 'password|Accepted|failed' /var/log/auth.log | tail -10"
        local auth_creds; auth_creds=$(grep -iE "password|Accepted|failed" \
            /var/log/auth.log 2>/dev/null | tail -10)
        [ -n "$auth_creds" ] && { info "Recent auth log entries:"; echo "$auth_creds"; }
        result "20" "Adm Group" "INVESTIGATE" "adm group — check logs for creds"
    else
        ok "Not in adm group"
        result "20" "Adm Group" "NOT_VULN" "not in adm group"
    fi
}

# 21 — Staff Group
check_staff_group() {
    section "21. Staff Group"
    cmd "id"
    if ! id | grep -qw "staff"; then
        ok "Not in staff group"
        result "21" "Staff Group" "NOT_VULN" "not in staff group"
        return
    fi

    found "In staff group"
    cmd "[ -w /usr/local/bin ] || [ -w /usr/local/sbin ] || [ -w /usr/local/lib ]"
    if [ -w /usr/local/bin ] || [ -w /usr/local/sbin ] || [ -w /usr/local/lib ]; then
        found "Writable /usr/local/ — PATH hijack possible"
        result "21" "Staff Group" "VULNERABLE" "staff group + /usr/local/ writable"
    else
        invest "Staff group but /usr/local/ not directly writable"
        result "21" "Staff Group" "INVESTIGATE" "staff group — check /usr/local/ write access"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP C — MISCELLANEOUS / NICHE
# ═══════════════════════════════════════════════════════════════════

# 22 — TMUX Socket Hijacking
check_tmux() {
    section "22. TMUX Socket Hijacking"
    cmd "find /tmp -name 'tmux-*' -type s"
    local sockets; sockets=$(find /tmp -name "tmux-*" -type s 2>/dev/null)

    if [ -z "$sockets" ]; then
        ok "No TMUX sockets in /tmp"
        result "22" "TMUX Socket Hijacking" "NOT_VULN" "no tmux sockets found"
        return
    fi

    info "TMUX sockets:"; echo "$sockets"

    local accessible=()
    while IFS= read -r sock; do
        [ -r "$sock" ] && accessible+=("$sock")
    done <<< "$sockets"

    if [ ${#accessible[@]} -gt 0 ]; then
        found "Accessible: ${accessible[0]}"
        found "Attach: tmux -S ${accessible[0]} attach"
        result "22" "TMUX Socket Hijacking" "VULNERABLE" "accessible socket: ${accessible[0]}"
    else
        invest "TMUX socket exists but not accessible"
        result "22" "TMUX Socket Hijacking" "INVESTIGATE" "sockets found, check permissions"
    fi
}

# 23 — NFS no_root_squash
check_nfs() {
    section "23. NFS no_root_squash"
    if [ ! -f /etc/exports ]; then
        ok "/etc/exports not found — NFS likely not configured"
        result "23" "NFS no_root_squash" "NOT_VULN" "no /etc/exports"
        return
    fi

    cmd "cat /etc/exports"
    info "/etc/exports:"; cat /etc/exports

    cmd "grep no_root_squash /etc/exports"
    if grep -q "no_root_squash" /etc/exports 2>/dev/null; then
        found "no_root_squash found in /etc/exports"
        result "23" "NFS no_root_squash" "VULNERABLE" "no_root_squash — mount and escalate"
    elif grep -qE "no_squash|insecure" /etc/exports 2>/dev/null; then
        invest "Potentially insecure NFS export options"
        result "23" "NFS no_root_squash" "INVESTIGATE" "insecure NFS options found"
    else
        ok "Root squash in effect"
        result "23" "NFS no_root_squash" "NOT_VULN" "root squash enabled"
    fi
}

# 24 — Update-MOTD Hijacking
check_motd() {
    section "24. Update-MOTD Hijacking"
    if [ ! -d /etc/update-motd.d ]; then
        ok "/etc/update-motd.d not present"
        result "24" "Update-MOTD" "NOT_VULN" "update-motd not configured"
        return
    fi

    cmd "find /etc/update-motd.d -type f"
    local writable=()
    while IFS= read -r f; do
        [ -w "$f" ] && writable+=("$f")
    done < <(find /etc/update-motd.d -type f 2>/dev/null)

    if [ ${#writable[@]} -gt 0 ]; then
        for f in "${writable[@]}"; do found "Writable MOTD script: $f"; done
        result "24" "Update-MOTD" "VULNERABLE" "writable MOTD — executes as root on SSH login"
    else
        invest "MOTD directory exists but no writable scripts"
        result "24" "Update-MOTD" "INVESTIGATE" "/etc/update-motd.d present, not writable"
    fi
}

# 25 — SSH CA Key Signing
check_ssh_ca() {
    section "25. SSH CA Key Signing"
    cmd "grep TrustedUserCAKeys /etc/ssh/sshd_config"
    local ca_key; ca_key=$(grep "TrustedUserCAKeys" /etc/ssh/sshd_config 2>/dev/null \
        | grep -v "^#" | awk '{print $2}')

    if [ -z "$ca_key" ]; then
        ok "TrustedUserCAKeys not configured in sshd_config"
        result "25" "SSH CA Signing" "NOT_VULN" "no CA key configured"
        return
    fi

    info "CA key configured: $ca_key"

    cmd "cat $ca_key"
    if [ -r "$ca_key" ]; then
        found "CA key readable: $ca_key"
        found "Can forge SSH certificates for any user including root"
        result "25" "SSH CA Signing" "VULNERABLE" "CA key readable — forge any cert"
    else
        invest "TrustedUserCAKeys found but CA key not readable"
        result "25" "SSH CA Signing" "INVESTIGATE" "CA configured — key inaccessible"
    fi
}

# 26 — PHP Disabled Functions Bypass
check_php() {
    section "26. PHP Disabled Functions Bypass"
    if ! command -v php &>/dev/null; then
        ok "PHP not installed"
        result "26" "PHP Disabled Functions" "NOT_VULN" "PHP not found"
        return
    fi

    cmd "php -v"
    local php_ver; php_ver=$(php -v 2>/dev/null | head -1 | grep -oP '[\d.]+' | head -1)
    info "PHP version: $php_ver"

    cmd "php -r \"echo ini_get('disable_functions');\""
    local disabled; disabled=$(php -r "echo ini_get('disable_functions');" 2>/dev/null)

    if [ -z "$disabled" ]; then
        ok "No disabled functions"
        result "26" "PHP Disabled Functions" "NOT_VULN" "no disabled functions"
        return
    fi

    info "Disabled: $disabled"

    if echo "$disabled" | grep -qiE "system|exec|passthru|shell_exec|popen|proc_open"; then
        invest "Execution functions disabled — check dl()/LD_PRELOAD bypass for PHP $php_ver"
        result "26" "PHP Disabled Functions" "INVESTIGATE" "exec functions disabled — bypass for $php_ver"
    else
        ok "Disabled functions are non-critical"
        result "26" "PHP Disabled Functions" "NOT_VULN" "disabled functions not critical"
    fi
}

# 27 — NodeJS Module Hijacking
check_nodejs() {
    section "27. NodeJS Module Hijacking"
    cmd "ps aux | grep -E '^root.*node'"
    local node_procs; node_procs=$(ps aux 2>/dev/null | grep -E "^root.*node" | grep -v grep)

    if [ -z "$node_procs" ]; then
        ok "No root Node.js processes"
        result "27" "NodeJS Module Hijacking" "NOT_VULN" "no root node processes"
        return
    fi

    found "Root Node.js process:"; echo "$node_procs"

    local node_script; node_script=$(echo "$node_procs" | awk '{print $NF}' | head -1)
    local app_dir; app_dir=$(dirname "$node_script" 2>/dev/null)
    local nm="${app_dir}/node_modules"

    if [ -d "$nm" ] && [ -w "$nm" ]; then
        found "Writable node_modules: $nm"
        result "27" "NodeJS Module Hijacking" "VULNERABLE" "writable node_modules for root process"
    else
        invest "Root node process — find and check writable node_modules manually"
        result "27" "NodeJS Module Hijacking" "INVESTIGATE" "root node process found"
    fi
}

# 28 — Postfix Disclaimer
check_postfix_disclaimer() {
    section "28. Postfix Disclaimer"
    cmd "id"
    if ! id | grep -qw "filter"; then
        ok "Not in filter group"
        result "28" "Postfix Disclaimer" "NOT_VULN" "not in filter group"
        return
    fi

    found "In filter group"
    local disclaimer="/etc/postfix/disclaimer"
    if [ -w "$disclaimer" ]; then
        found "Writable disclaimer script: $disclaimer"
        result "28" "Postfix Disclaimer" "VULNERABLE" "filter group + writable $disclaimer"
    else
        invest "In filter group but $disclaimer not writable — locate actual script"
        result "28" "Postfix Disclaimer" "INVESTIGATE" "filter group — locate writable disclaimer"
    fi
}

# 29 — CP Wildcard Injection
check_cp_wildcard() {
    section "29. CP Wildcard Injection"
    cmd "grep -h -r '' /etc/crontab /etc/cron.d/ /var/spool/cron/crontabs/root | grep -iE 'cp\s.*\*'"
    local cp_crons; cp_crons=$(grep -h -r "" /etc/crontab /etc/cron.d/ \
        /var/spool/cron/crontabs/root 2>/dev/null \
        | grep -v "^#" | grep -iE "cp\s.*\*")

    if [ -z "$cp_crons" ]; then
        ok "No cp wildcard cron jobs found"
        result "29" "CP Wildcard" "NOT_VULN" "no cp * in cron"
        return
    fi

    info "cp wildcard cron:"; echo "$cp_crons"

    local dir; dir=$(echo "$cp_crons" | grep -oP '/[a-zA-Z0-9/_.-]+' \
        | grep -vE "^/usr|^/bin|^/sbin" | head -1)
    if [ -n "$dir" ] && [ -w "$dir" ]; then
        found "Writable source dir for cp * cron: $dir"
        result "29" "CP Wildcard" "VULNERABLE" "writable src dir with cp * cron"
    else
        invest "cp * cron found — check directory writability"
        result "29" "CP Wildcard" "INVESTIGATE" "cp wildcard cron, dir not writable"
    fi
}

# 30 — Rsyslog SQL Injection
check_rsyslog() {
    section "30. Rsyslog SQL (ompgsql/ommysql)"
    if [ ! -f /etc/rsyslog.conf ] && ! ls /etc/rsyslog.d/*.conf &>/dev/null 2>&1; then
        ok "rsyslog not configured"
        result "30" "Rsyslog SQL" "NOT_VULN" "no rsyslog config"
        return
    fi

    cmd "grep -rh '' /etc/rsyslog.conf /etc/rsyslog.d/ | grep -iE 'ompgsql|ommysql|omsqlite'"
    local sql_plugin; sql_plugin=$(grep -rh "" /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null \
        | grep -v "^#" | grep -iE "ompgsql|ommysql|omsqlite")

    if [ -n "$sql_plugin" ]; then
        invest "SQL logging plugin in rsyslog:"; echo "$sql_plugin"
        result "30" "Rsyslog SQL" "INVESTIGATE" "SQL plugin configured — test log injection"
    else
        ok "No SQL logging plugin in rsyslog"
        result "30" "Rsyslog SQL" "NOT_VULN" "no SQL plugin"
    fi
}

# 31 — DNS-based SSH Restriction
check_dns_ssh() {
    section "31. DNS-based SSH Restriction"
    if [ ! -f /etc/ssh/sshd_config ]; then
        ok "sshd_config not found"
        result "31" "DNS SSH Restriction" "NOT_VULN" "no sshd_config"
        return
    fi

    cmd "grep -iE 'AllowUsers|AllowGroups' /etc/ssh/sshd_config | grep @"
    local allow_hosts; allow_hosts=$(grep -iE "AllowUsers|AllowGroups" /etc/ssh/sshd_config \
        2>/dev/null | grep -v "^#" | grep "@")

    if [ -z "$allow_hosts" ]; then
        ok "No hostname-restricted SSH users"
        result "31" "DNS SSH Restriction" "NOT_VULN" "no hostname-restricted AllowUsers"
        return
    fi

    info "Hostname-restricted SSH:"; echo "$allow_hosts"

    cmd "find /etc /var/named /etc/bind -name '*.key' -o -name '*.tsig'"
    local tsig_key; tsig_key=$(find /etc /var/named /etc/bind -name "*.key" \
        -o -name "*.tsig" 2>/dev/null | head -3)
    if [ -n "$tsig_key" ]; then
        invest "TSIG key files found:"; echo "$tsig_key"
        result "31" "DNS SSH Restriction" "INVESTIGATE" "hostname SSH restriction + TSIG key found"
    else
        invest "Hostname-restricted SSH — no TSIG key accessible"
        result "31" "DNS SSH Restriction" "INVESTIGATE" "hostname restriction — check DNS control"
    fi
}

# 32 — LD.so Hijacking
check_ld_hijack() {
    section "32. LD.so Hijacking"
    local vuln=0

    cmd "find /etc/ld.so.conf.d -type f"
    while IFS= read -r f; do
        [ -w "$f" ] && { found "Writable ld.so.conf.d file: $f"; vuln=1; }
    done < <(find /etc/ld.so.conf.d -type f 2>/dev/null)

    cmd "cat /etc/ld.so.conf /etc/ld.so.conf.d/*.conf"
    while IFS= read -r libdir; do
        libdir=$(echo "$libdir" | xargs)
        [ -z "$libdir" ] || [[ "$libdir" == \#* ]] && continue
        [ -d "$libdir" ] && [ -w "$libdir" ] && { found "Writable lib dir in ld path: $libdir"; vuln=1; }
    done < <(cat /etc/ld.so.conf /etc/ld.so.conf.d/*.conf 2>/dev/null)

    if [ "$vuln" -eq 1 ]; then
        result "32" "LD.so Hijacking" "VULNERABLE" "writable ld config or lib directory"
    else
        ok "No writable ld.so config or library directories"
        result "32" "LD.so Hijacking" "NOT_VULN" "ld paths not writable"
    fi
}

# 33 — OpenBSD Doas
check_doas() {
    section "33. OpenBSD Doas"
    if [ ! -f /etc/doas.conf ]; then
        ok "/etc/doas.conf not found"
        result "33" "OpenBSD Doas" "NOT_VULN" "doas not configured"
        return
    fi

    cmd "cat /etc/doas.conf"
    info "/etc/doas.conf:"; cat /etc/doas.conf

    local current_user; current_user=$(whoami)
    cmd "grep -v '^#' /etc/doas.conf | grep -iE 'permit.*${current_user}'"
    if grep -v "^#" /etc/doas.conf 2>/dev/null | grep -qiE "permit.*${current_user}"; then
        found "doas permit entry for: $current_user"
        result "33" "OpenBSD Doas" "VULNERABLE" "doas permit for $current_user"
    else
        invest "doas.conf exists — no direct entry for $current_user (check group entries)"
        result "33" "OpenBSD Doas" "INVESTIGATE" "doas configured — verify rules manually"
    fi
}

# 34 — AuthPF
check_authpf() {
    section "34. AuthPF"
    cmd "getent passwd authpf"
    if getent passwd authpf &>/dev/null 2>&1 || id authpf &>/dev/null 2>&1; then
        invest "authpf user exists — SSH-keyed firewall rules possible (OpenBSD pivoting)"
        result "34" "AuthPF" "INVESTIGATE" "authpf user present — firewall pivoting possible"
    else
        ok "authpf user not present"
        result "34" "AuthPF" "NOT_VULN" "authpf user not found"
    fi
}

# 35 — PRNG Exploitation
check_prng() {
    section "35. PRNG Exploitation"
    if ! command -v strings &>/dev/null; then
        cmderr "strings not found"
        result "35" "PRNG Exploitation" "CMD_ERROR" "strings not available"
        return
    fi

    # Exclude standard system paths and snap (snap contains copies of system binaries)
    cmd "find / -perm -4000 -type f | grep -vE '^/usr/bin|^/usr/sbin|^/bin|^/sbin|^/snap/'"
    local non_std_suid; non_std_suid=$(find / -perm -4000 -type f 2>/dev/null \
        | grep -vE "^/usr/bin|^/usr/sbin|^/bin|^/sbin|^/snap/")

    if [ -z "$non_std_suid" ]; then
        ok "No non-standard SUID binaries to inspect"
        result "35" "PRNG Exploitation" "NOT_VULN" "no unusual SUID binaries"
        return
    fi

    local prng_found=()
    while IFS= read -r bin; do
        cmd "strings $bin | grep -E 'srand|rand\(\)|time\(NULL\)'"
        strings "$bin" 2>/dev/null | grep -qE "srand|rand\(\)|time\(NULL\)" \
            && { invest "SUID with PRNG strings (manual review): $bin"; prng_found+=("$bin"); }
    done <<< "$non_std_suid"

    if [ ${#prng_found[@]} -gt 0 ]; then
        invest "Manual verification required — not all PRNG use is exploitable"
        result "35" "PRNG Exploitation" "INVESTIGATE" "SUID with PRNG: ${prng_found[0]##*/}"
    else
        ok "No PRNG strings in non-standard SUID binaries"
        result "35" "PRNG Exploitation" "NOT_VULN" "no PRNG issues"
    fi
}

# 36 — Vendor Diff Backdoor
check_vendor_diff() {
    section "36. Vendor Diff Backdoor"
    local web_roots=()
    for d in /var/www /srv/www /opt /srv/http; do
        [ -d "$d" ] && web_roots+=("$d")
    done

    if [ ${#web_roots[@]} -eq 0 ]; then
        ok "No web root directories found"
        result "36" "Vendor Diff Backdoor" "NOT_VULN" "no web root found"
        return
    fi

    invest "Web root(s): ${web_roots[*]}"

    cmd "find ${web_roots[*]} -name VERSION -o -name version.txt -o -name CHANGELOG -o -name composer.json -o -name package.json"
    local ver_files; ver_files=$(find "${web_roots[@]}" \
        -name "VERSION" -o -name "version.txt" -o -name "CHANGELOG" \
        -o -name "composer.json" -o -name "package.json" 2>/dev/null | head -5)

    if [ -n "$ver_files" ]; then
        invest "Version files — compare vs vendor source for backdoors:"
        echo "$ver_files"
        result "36" "Vendor Diff Backdoor" "INVESTIGATE" "web root + version files — diff vs vendor"
    else
        ok "No version files for comparison"
        result "36" "Vendor Diff Backdoor" "NOT_VULN" "no version files found"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP D — THIRD-PARTY SERVICES
# ═══════════════════════════════════════════════════════════════════

# 37 — HashiCorp Consul
check_consul() {
    section "37. HashiCorp Consul"
    cmd "ps aux | grep consul"
    if ! ps aux 2>/dev/null | grep -q "[c]onsul"; then
        ok "Consul not running"
        result "37" "Consul" "NOT_VULN" "consul not running"
        return
    fi

    info "Consul is running"
    cmd "curl -sf http://127.0.0.1:8500/v1/agent/info"
    local api_resp; api_resp=$(curl -sf http://127.0.0.1:8500/v1/agent/info 2>/dev/null)

    if [ -n "$api_resp" ]; then
        if echo "$api_resp" | grep -qiE "enable_script_checks.*true|EnableScriptChecks.*true"; then
            found "Consul API accessible + script_checks enabled"
            local data_dir; data_dir=$(echo "$api_resp" \
                | grep -oP '"DataDir"\s*:\s*"[^"]+"' | grep -oP '"[^"]+"$' | tr -d '"')
            if [ -n "$data_dir" ] && [ -w "$data_dir" ]; then
                found "Consul data dir writable: $data_dir"
                result "37" "Consul" "VULNERABLE" "API + script_checks + writable conf dir"
            else
                invest "script_checks enabled but conf dir not writable"
                result "37" "Consul" "INVESTIGATE" "API up, script_checks on, conf not writable"
            fi
        else
            invest "Consul API accessible — check script_checks config"
            result "37" "Consul" "INVESTIGATE" "consul API accessible"
        fi
    else
        invest "Consul running but API not responding on 8500"
        result "37" "Consul" "INVESTIGATE" "consul running, API inaccessible"
    fi
}

# 38 — Redis
check_redis() {
    section "38. Redis"
    cmd "ps aux | grep redis"
    if ! ps aux 2>/dev/null | grep -q "[r]edis"; then
        ok "Redis not running"
        result "38" "Redis" "NOT_VULN" "redis not running"
        return
    fi

    local redis_user; redis_user=$(ps aux 2>/dev/null | grep "[r]edis" | awk '{print $1}' | head -1)
    info "Redis running as: $redis_user"

    local ping_resp=""
    if command -v redis-cli &>/dev/null; then
        cmd "redis-cli ping"
        ping_resp=$(redis-cli ping 2>/dev/null)
    elif command -v nc &>/dev/null; then
        cmd "printf '*1\r\n\$4\r\nPING\r\n' | nc -w 1 127.0.0.1 6379"
        ping_resp=$(printf '*1\r\n$4\r\nPING\r\n' | nc -w 1 127.0.0.1 6379 2>/dev/null \
            | tr -d '\r\n')
    fi

    if echo "$ping_resp" | grep -qi "PONG"; then
        if [ "$redis_user" = "root" ]; then
            found "Redis as root + no auth — can write authorized_keys"
            result "38" "Redis" "VULNERABLE" "redis root + unauthenticated"
        else
            invest "Redis unauthenticated as $redis_user"
            result "38" "Redis" "INVESTIGATE" "redis no auth, user: $redis_user"
        fi
    else
        invest "Redis running — auth required or not responding"
        result "38" "Redis" "INVESTIGATE" "redis running, auth status unclear"
    fi
}

# 39 — HashiCorp Vault
check_vault() {
    section "39. HashiCorp Vault"
    cmd "ps aux | grep vault"
    if ! ps aux 2>/dev/null | grep -q "[v]ault" && ! command -v vault &>/dev/null; then
        ok "Vault not running"
        result "39" "HashiCorp Vault" "NOT_VULN" "vault not running"
        return
    fi

    info "Vault process or binary detected"

    local token=""
    for f in ~/.vault-token /etc/vault/vault.env /opt/vault/.env /root/.vault-token \
              /var/lib/vault/token; do
        if [ -r "$f" ]; then
            cmd "cat $f"
            token=$(cat "$f" 2>/dev/null | head -1); break
        fi
    done
    if [ -z "$token" ]; then
        cmd "env | grep -iE '^VAULT_TOKEN='"
        token=$(env 2>/dev/null | grep -iE "^VAULT_TOKEN=" | cut -d= -f2)
    fi

    if [ -n "$token" ]; then
        found "Vault token found: $token"
        result "39" "HashiCorp Vault" "VULNERABLE" "vault token accessible — enumerate secrets"
    else
        invest "Vault running but no token found"
        result "39" "HashiCorp Vault" "INVESTIGATE" "vault running, token not found"
    fi
}

# 40 — Docker TCP API
check_docker_tcp() {
    section "40. Docker TCP API (2375/2376)"
    local port=""
    cmd "ss -tlnp   # or: netstat -tlnp"
    local port_check; port_check=$({ ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; })
    echo "$port_check" | grep -q ":2375\b" && port="2375"
    echo "$port_check" | grep -q ":2376\b" && port="2376"

    if [ -z "$port" ]; then
        ok "Docker TCP API not listening on 2375/2376"
        result "40" "Docker TCP API" "NOT_VULN" "port 2375/2376 not open"
        return
    fi

    invest "Docker TCP port open: $port"
    cmd "curl -sf http://127.0.0.1:${port}/info"
    local api_resp; api_resp=$(curl -sf "http://127.0.0.1:${port}/info" 2>/dev/null | head -c 100)

    if [ -n "$api_resp" ]; then
        found "Docker TCP API responding on :$port — unauthenticated"
        result "40" "Docker TCP API" "VULNERABLE" "Docker API open on :$port — no auth"
    else
        invest "Port open but API not responding (may be TLS)"
        result "40" "Docker TCP API" "INVESTIGATE" "port $port open, API unresponsive"
    fi
}

# 41 — Kubernetes
check_kubernetes() {
    section "41. Kubernetes"
    local k8s_found=0
    local vectors=()

    if [ -d /var/run/secrets/kubernetes.io/serviceaccount ]; then
        k8s_found=1
        found "Kubernetes service account directory found"
        local token_file="/var/run/secrets/kubernetes.io/serviceaccount/token"
        cmd "cat $token_file"
        [ -r "$token_file" ] && { found "SA token readable: $token_file"; vectors+=("sa-token"); }
        local ns_file="/var/run/secrets/kubernetes.io/serviceaccount/namespace"
        [ -r "$ns_file" ] && info "Namespace: $(cat "$ns_file")"
    fi

    cmd "env | grep -iE '^KUBERNETES|^K8S|^KUBE_'"
    if env 2>/dev/null | grep -qiE "^KUBERNETES|^K8S|^KUBE_"; then
        k8s_found=1
        invest "Kubernetes environment variables:"
        env 2>/dev/null | grep -iE "^KUBERNETES|^K8S|^KUBE_" | head -5
        vectors+=("k8s-env")
    fi

    if [ "$k8s_found" -eq 0 ]; then
        ok "No Kubernetes indicators"
        result "41" "Kubernetes" "NOT_VULN" "no K8s environment detected"
        return
    fi

    if [ ${#vectors[@]} -gt 0 ]; then
        result "41" "Kubernetes" "VULNERABLE" "${vectors[*]}"
    else
        invest "K8s detected but no service account accessible"
        result "41" "Kubernetes" "INVESTIGATE" "K8s env — no service account token"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP E — QUICK WINS (common OSCP targets)
# ═══════════════════════════════════════════════════════════════════

# 42 — Writable System Files (/etc/passwd, /etc/shadow, /etc/sudoers)
check_writable_sysfiles() {
    section "42. Writable System Files"
    local vuln=0 inv=0 vuln_list=()

    cmd "[ -w /etc/passwd ]"
    if [ -w /etc/passwd ]; then
        found "/etc/passwd writable — add root user directly"
        found "  openssl passwd -1 'pass' → append: newroot:HASH:0:0:root:/root:/bin/bash"
        vuln=1; vuln_list+=("/etc/passwd")
    fi

    cmd "[ -w /etc/shadow ]"
    if [ -w /etc/shadow ]; then
        found "/etc/shadow writable — overwrite root hash"
        vuln=1; vuln_list+=("/etc/shadow")
    elif [ -r /etc/shadow ]; then
        invest "/etc/shadow readable — extract hashes: cat /etc/shadow | grep root"
        inv=1
    fi

    cmd "[ -w /etc/sudoers ]"
    if [ -w /etc/sudoers ]; then
        found "/etc/sudoers writable — append: $(whoami) ALL=(ALL) NOPASSWD:ALL"
        vuln=1; vuln_list+=("/etc/sudoers")
    fi

    cmd "find /etc/sudoers.d -type f"
    local writable_sudoersd=()
    while IFS= read -r f; do
        [ -w "$f" ] && { found "Writable sudoers.d file: $f"; writable_sudoersd+=("$f"); vuln=1; vuln_list+=("$f"); }
    done < <(find /etc/sudoers.d -type f 2>/dev/null)

    local writable_crond=()
    for d in /etc/cron.daily /etc/cron.weekly /etc/cron.hourly /etc/cron.monthly; do
        [ -w "$d" ] && { found "Writable cron directory: $d"; writable_crond+=("$d"); vuln=1; vuln_list+=("$d"); }
    done

    # /etc/environment and /etc/profile.d/ — execute on login for every user
    [ -w /etc/environment ] && { found "/etc/environment writable — executes on every login"; vuln=1; vuln_list+=("/etc/environment"); }
    cmd "find /etc/profile.d -type f"
    while IFS= read -r f; do
        [ -w "$f" ] && { found "Writable login script: $f — executes on every SSH login"; vuln=1; vuln_list+=("$f"); }
    done < <(find /etc/profile.d -type f 2>/dev/null)

    # UID 0 duplicates in /etc/passwd (backdoor accounts)
    cmd "awk -F: '\$3==0 && \$1!=\"root\" {print \$1}' /etc/passwd"
    local uid0; uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null)
    if [ -n "$uid0" ]; then
        found "UID 0 duplicate accounts in /etc/passwd: $uid0"
        vuln=1; vuln_list+=("uid0:$uid0")
    fi

    # /etc/passwd non-x password field (hash stored directly — older systems)
    cmd "awk -F: '\$2!=\"x\" && \$2!=\"*\" && \$2!=\"!\" && \$2!=\"\" {print \$1\":\"\$2}' /etc/passwd"
    local inline_hash; inline_hash=$(awk -F: '$2!="x" && $2!="*" && $2!="!" && $2!="" {print $1":"$2}' /etc/passwd 2>/dev/null)
    if [ -n "$inline_hash" ]; then
        found "Inline password hashes in /etc/passwd (crack with john/hashcat):"
        echo "$inline_hash" | while IFS= read -r l; do invest "  $l"; done
        inv=1
    fi

    if [ "$vuln" -eq 1 ]; then
        result "42" "Writable System Files" "VULNERABLE" "writable: ${vuln_list[*]}"
    elif [ "$inv" -eq 1 ]; then
        result "42" "Writable System Files" "INVESTIGATE" "/etc/shadow readable or inline hashes present"
    else
        ok "Critical system files protected"
        result "42" "Writable System Files" "NOT_VULN" "critical system files protected"
    fi
}

# 43 — PATH Hijacking
check_path_hijack() {
    section "43. PATH Hijacking"
    local writable_path=() cron_path_vuln=()

    info "Current PATH: $PATH"

    # Check user PATH for writable directories
    IFS=: read -ra path_dirs <<< "$PATH"
    for dir in "${path_dirs[@]}"; do
        [ -z "$dir" ] && dir="."
        if [ -w "$dir" ] 2>/dev/null; then
            found "Writable PATH directory: $dir"
            writable_path+=("$dir")
        fi
    done

    # Check cron PATH for writable directories
    cmd "grep -h '^PATH=' /etc/crontab /etc/cron.d/*"
    local cron_path_line; cron_path_line=$(grep -h "^PATH=" /etc/crontab /etc/cron.d/* 2>/dev/null | head -1)
    if [ -n "$cron_path_line" ]; then
        invest "Cron PATH: $cron_path_line"
        local cron_path_val; cron_path_val="${cron_path_line#PATH=}"
        IFS=: read -ra cron_dirs <<< "$cron_path_val"
        for dir in "${cron_dirs[@]}"; do
            if [ -w "$dir" ] 2>/dev/null; then
                found "Writable cron PATH directory: $dir"
                cron_path_vuln+=("$dir")
            fi
        done
    fi

    # Check if sudo uses secure_path (immune to PATH hijacking)
    cmd "sudo -V | grep -i 'secure_path\|PATH'"
    local secure_path; secure_path=$(sudo -V 2>/dev/null | grep -i "secure_path\|PATH" | head -2)
    [ -n "$secure_path" ] && info "Sudo path config: $secure_path"

    if [ ${#writable_path[@]} -gt 0 ] || [ ${#cron_path_vuln[@]} -gt 0 ]; then
        invest "Next: check if SUID binaries or root cron scripts call commands without full path"
        invest "  strings <suid_binary> | grep -oP '^[a-z]{2,10}$'"
        local all_vuln=("${writable_path[@]}" "${cron_path_vuln[@]}")
        result "43" "PATH Hijacking" "INVESTIGATE" "writable PATH dir: ${all_vuln[0]}"
    else
        ok "No writable directories in PATH or cron PATH"
        result "43" "PATH Hijacking" "NOT_VULN" "no writable PATH dirs"
    fi
}

# 44 — Local Services / Internal Port Enumeration
check_local_services() {
    section "44. Local Services / Internal Port Enumeration"

    if ! command -v ss &>/dev/null && ! command -v netstat &>/dev/null; then
        cmderr "ss and netstat not found"
        result "44" "Local Services" "CMD_ERROR" "no ss/netstat available"
        return
    fi

    cmd "ss -tlnp   # or: netstat -tlnp"
    local port_out
    port_out=$(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null)

    if [ -z "$port_out" ]; then
        ok "No listening TCP services found"
        result "44" "Local Services" "NOT_VULN" "no listening services"
        return
    fi

    # Port → service name lookup table
    declare -A SVC_MAP=(
        ["21"]="FTP"            ["22"]="SSH"            ["23"]="Telnet"
        ["25"]="SMTP"           ["80"]="HTTP"           ["110"]="POP3"
        ["143"]="IMAP"          ["443"]="HTTPS"         ["445"]="SMB"
        ["631"]="CUPS"          ["1433"]="MSSQL"        ["1521"]="Oracle"
        ["2375"]="Docker-API"   ["2376"]="Docker-TLS"   ["2379"]="etcd"
        ["3000"]="Grafana/Node" ["3306"]="MySQL"        ["5432"]="PostgreSQL"
        ["5601"]="Kibana"       ["5672"]="RabbitMQ"     ["5984"]="CouchDB"
        ["6379"]="Redis"        ["6443"]="K8s-API"      ["8080"]="HTTP-alt"
        ["8200"]="Vault"        ["8443"]="HTTPS-alt"    ["8500"]="Consul"
        ["9042"]="Cassandra"    ["9092"]="Kafka"        ["9200"]="Elasticsearch"
        ["11211"]="Memcached"   ["15672"]="RabbitMQ-Mgmt" ["27017"]="MongoDB"
    )

    local localhost_svcs=() allif_svcs=()

    while IFS= read -r line; do
        echo "$line" | grep -qiE "LISTEN" || continue
        # Use regex to extract address:port — avoids column-position dependency
        # across different ss/netstat/iproute2 versions (Netid column presence varies)
        local addr; addr=$(echo "$line" | grep -oP \
            '(\d{1,3}\.){3}\d{1,3}:\d+|\[?[0-9a-fA-F:]+\]?:\d+|\*:\d+' | head -1)
        [ -z "$addr" ] && continue
        local port; port=$(echo "$addr" | grep -oP '\d+$')
        [ -z "$port" ] && continue
        local host; host=$(echo "$addr" | sed "s/:${port}$//")
        local svcname="${SVC_MAP[$port]:-port-$port}"
        # Extract process name from ss users field: users:(("sshd",...))
        local proc; proc=$(echo "$line" | grep -oP 'users:\(\("[^"]+' | grep -oP '[^"(]+$' | head -1)
        [ -n "$proc" ] && svcname="$svcname ($proc)"

        if echo "$host" | grep -qE "^127\.|^\[::1\]$|^::1$|^\*$"; then
            # * binding (seen in some netstat output) acts as all-interface but include it
            if echo "$host" | grep -q "^\*$"; then
                allif_svcs+=("$port|$svcname|*")
            else
                localhost_svcs+=("$port|$svcname")
            fi
        else
            allif_svcs+=("$port|$svcname|$host")
        fi
    done <<< "$port_out"

    # ── UDP listeners ──────────────────────────────────────────────────────────
    # Localhost-only UDP services (SNMP, custom agents, some DBs) are invisible to
    # an external scan just like localhost TCP — same pivot trap, UDP side.
    # UDP sockets show state UNCONN (not LISTEN), so we filter on the addr pattern
    # and skip the header row instead of grepping for LISTEN.
    local udp_localhost=() udp_allif=()
    cmd "ss -ulnp   # or: netstat -ulnp"
    local udp_out; udp_out=$(ss -ulnp 2>/dev/null || netstat -ulnp 2>/dev/null)
    if [ -n "$udp_out" ]; then
        while IFS= read -r line; do
            echo "$line" | grep -qiE "Local Address|Netid|Proto[[:space:]]|Active" && continue
            local addr; addr=$(echo "$line" | grep -oP \
                '(\d{1,3}\.){3}\d{1,3}:\d+|\[?[0-9a-fA-F:]+\]?:\d+|\*:\d+' | head -1)
            [ -z "$addr" ] && continue
            local port; port=$(echo "$addr" | grep -oP '\d+$')
            [ -z "$port" ] && continue
            local host; host=$(echo "$addr" | sed "s/:${port}$//")
            local svcname="${SVC_MAP[$port]:-port-$port}"
            local proc; proc=$(echo "$line" | grep -oP 'users:\(\("[^"]+' | grep -oP '[^"(]+$' | head -1)
            [ -n "$proc" ] && svcname="$svcname ($proc)"
            if echo "$host" | grep -qE "^127\.|^\[::1\]$|^::1$"; then
                udp_localhost+=("$port|$svcname")
            else
                udp_allif+=("$port|$svcname|$host")
            fi
        done <<< "$udp_out"
    fi

    if [ ${#localhost_svcs[@]} -eq 0 ] && [ ${#allif_svcs[@]} -eq 0 ] \
       && [ ${#udp_localhost[@]} -eq 0 ] && [ ${#udp_allif[@]} -eq 0 ]; then
        ok "No listening TCP/UDP services parsed"
        result "44" "Local Services" "NOT_VULN" "no listening services found"
        return
    fi

    if [ ${#localhost_svcs[@]} -gt 0 ]; then
        found "Localhost-only services (not visible externally — interact locally):"
        for entry in "${localhost_svcs[@]}"; do
            IFS='|' read -r p name <<< "$entry"
            invest "  :$p  $name"
        done
    fi

    if [ ${#allif_svcs[@]} -gt 0 ]; then
        info "All-interface services (may be externally accessible):"
        for entry in "${allif_svcs[@]}"; do
            IFS='|' read -r p name host <<< "$entry"
            info "  :$p  $name  [$host]"
        done
    fi

    if [ ${#udp_localhost[@]} -gt 0 ]; then
        found "Localhost-only UDP services (invisible to external scans — interact locally):"
        for entry in "${udp_localhost[@]}"; do
            IFS='|' read -r p name <<< "$entry"
            invest "  :$p/udp  $name"
        done
    fi

    if [ ${#udp_allif[@]} -gt 0 ]; then
        info "All-interface UDP services:"
        for entry in "${udp_allif[@]}"; do
            IFS='|' read -r p name host <<< "$entry"
            info "  :$p/udp  $name  [$host]"
        done
    fi

    info "Manual follow-up:"
    info "  MySQL/MariaDB : mysql -u root --password='' 2>/dev/null || mysql -u root -p"
    info "  PostgreSQL    : psql -U postgres"
    info "  MSSQL         : sqsh -S 127.0.0.1 -U sa -P ''"
    info "  MongoDB       : mongo --port 27017 --eval 'db.adminCommand({listDatabases:1})'"
    info "  Redis         : redis-cli -h 127.0.0.1 ping"
    info "  Web admin     : curl -s http://127.0.0.1:<PORT>/ | head -20"

    local all_localhost=("${localhost_svcs[@]}" "${udp_localhost[@]}")
    if [ ${#all_localhost[@]} -gt 0 ]; then
        local names; names=$(printf '%s\n' "${all_localhost[@]}" | cut -d'|' -f2 | paste -sd ',' -)
        result "44" "Local Services" "INVESTIGATE" "localhost-only: $names"
    else
        result "44" "Local Services" "INVESTIGATE" "all-interface services present — check credentials"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP F — CVE QUICK CHECKS + SHELL STARTUP HIJACKING
# ═══════════════════════════════════════════════════════════════════

# 45 — Baron Samedit (CVE-2021-3156)
check_baron_samedit() {
    section "45. Baron Samedit (CVE-2021-3156 — sudo heap overflow)"
    if ! command -v sudo &>/dev/null; then
        cmderr "sudo not installed"
        result "45" "Baron Samedit (CVE-2021-3156)" "CMD_ERROR" "sudo not found"
        return
    fi

    cmd "sudo -V"
    local sudo_ver_str; sudo_ver_str=$(sudo -V 2>/dev/null | head -1)
    info "sudo: $sudo_ver_str"

    # Extract version like "1.8.21p2" or "1.9.5p2"
    local ver; ver=$(echo "$sudo_ver_str" | grep -oP '\d+\.\d+\.\d+p?\d*' | head -1)
    if [ -z "$ver" ]; then
        invest "Could not parse sudo version — check manually: sudo -V"
        result "45" "Baron Samedit (CVE-2021-3156)" "INVESTIGATE" "sudo version unparseable"
        return
    fi

    # Affected: 1.8.2 – 1.8.31p2 and 1.9.0 – 1.9.5p1
    # Fixed:    1.8.32, 1.9.5p2
    # Strategy: use dpkg --compare-versions for precise semver comparison
    local vuln=0
    if dpkg --compare-versions "$ver" ge "1.8.2" 2>/dev/null && \
       dpkg --compare-versions "$ver" lt "1.8.32" 2>/dev/null; then
        vuln=1
    elif dpkg --compare-versions "$ver" ge "1.9.0" 2>/dev/null && \
         dpkg --compare-versions "$ver" lt "1.9.5p2" 2>/dev/null; then
        vuln=1
    fi

    if [ "$vuln" -eq 1 ]; then
        found "sudo $ver is in vulnerable range — Baron Samedit (CVE-2021-3156)"
        found "Exploit: sudo -s 'sudoedit -s /'"
        found "PoC: blasty/CVE-2021-3156 or worawit/CVE-2021-3156"
        result "45" "Baron Samedit (CVE-2021-3156)" "VULNERABLE" "sudo $ver — exploit available"
    else
        ok "sudo $ver not in vulnerable range (>= 1.8.32 or >= 1.9.5p2)"
        result "45" "Baron Samedit (CVE-2021-3156)" "NOT_VULN" "sudo $ver — patched"
    fi
}

# 46 — Dirty Pipe (CVE-2022-0847)
check_dirty_pipe() {
    section "46. Dirty Pipe (CVE-2022-0847)"
    cmd "uname -r"
    local kver; kver=$(uname -r)
    info "Kernel: $kver"

    # Extract major.minor.patch — ignore distro suffix
    local major minor patch
    major=$(echo "$kver" | grep -oP '^\d+')
    minor=$(echo "$kver" | grep -oP '^\d+\.\K\d+')
    patch=$(echo "$kver" | grep -oP '^\d+\.\d+\.\K\d+')
    patch=${patch:-0}

    # Only Linux 5.x is affected
    if [ "$major" -ne 5 ] 2>/dev/null; then
        ok "Kernel $kver — Dirty Pipe only affects Linux 5.8–5.16.x"
        result "46" "Dirty Pipe (CVE-2022-0847)" "NOT_VULN" "kernel $kver not in affected range"
        return
    fi

    local vuln=0
    # Dirty Pipe introduced in 5.8; fixed in 5.10.102, 5.15.25, 5.16.11
    if   [ "$minor" -lt 8 ]  2>/dev/null; then vuln=0          # too old
    elif [ "$minor" -ge 17 ] 2>/dev/null; then vuln=0          # mainline fixed in 5.16.11
    elif [ "$minor" -eq 16 ] && [ "$patch" -ge 11 ] 2>/dev/null; then vuln=0
    elif [ "$minor" -eq 15 ] && [ "$patch" -ge 25 ] 2>/dev/null; then vuln=0
    elif [ "$minor" -eq 10 ] && [ "$patch" -ge 102 ] 2>/dev/null; then vuln=0
    else vuln=1
    fi

    if [ "$vuln" -eq 1 ]; then
        found "Kernel $kver in Dirty Pipe vulnerable range (5.8 – 5.16.10)"
        found "Any user can overwrite read-only SUID files — instant root"
        found "PoC: AlexisAhmed/CVE-2022-0847-DirtyPipe-Exploits"
        result "46" "Dirty Pipe (CVE-2022-0847)" "VULNERABLE" "kernel $kver — exploit available"
    else
        ok "Kernel $kver not in Dirty Pipe affected range"
        result "46" "Dirty Pipe (CVE-2022-0847)" "NOT_VULN" "kernel $kver — patched or out of range"
    fi
}

# 47 — LD_PRELOAD via sudo env_keep
check_ld_preload() {
    section "47. LD_PRELOAD via sudo env_keep"
    if ! command -v sudo &>/dev/null; then
        cmderr "sudo not installed"
        result "47" "LD_PRELOAD (sudo env_keep)" "CMD_ERROR" "sudo not found"
        return
    fi

    # Read sudoers directly, then via password (cred_cat), then fall back to the
    # Defaults line that `sudo -l` prints (works even without file read access).
    cmd_cred_cat /etc/sudoers /etc/sudoers.d/*
    local sudoers_content; sudoers_content=$(cred_cat /etc/sudoers /etc/sudoers.d/*)
    cmd_sudo_l; cmd "... | grep -i env_keep"
    sudoers_content+=$'\n'"$(run_sudo_l | grep -i 'env_keep')"
    if [ -z "$(echo "$sudoers_content" | tr -d '[:space:]')" ]; then
        ok "sudoers not readable"
        result "47" "LD_PRELOAD (sudo env_keep)" "NOT_VULN" "sudoers not readable"
        return
    fi

    local kept; kept=$(echo "$sudoers_content" | grep -v "^#" \
        | grep -iE "env_keep.*LD_(PRELOAD|LIBRARY_PATH)|LD_(PRELOAD|LIBRARY_PATH).*env_keep")

    if [ -n "$kept" ]; then
        found "env_keep allows LD_PRELOAD/LD_LIBRARY_PATH across sudo:"
        echo "$kept" | while IFS= read -r l; do found "  $l"; done
        found "Exploit: compile evil.so → sudo LD_PRELOAD=/tmp/evil.so <allowed_command>"
        info "Evil .so template:"
        info "  #include <stdio.h>"
        info "  #include <stdlib.h>"
        info "  void _init() { setuid(0); system(\"/bin/bash -p\"); }"
        info "  gcc -shared -fPIC -nostartfiles -o /tmp/evil.so evil.c"
        result "47" "LD_PRELOAD (sudo env_keep)" "VULNERABLE" "env_keep + LD_PRELOAD preserved across sudo"
    else
        ok "LD_PRELOAD not preserved across sudo (env_keep not set)"
        result "47" "LD_PRELOAD (sudo env_keep)" "NOT_VULN" "LD_PRELOAD not in env_keep"
    fi
}

# 48 — Systemd Timers
check_systemd_timers() {
    section "48. Systemd Timers"
    if ! command -v systemctl &>/dev/null; then
        cmderr "systemctl not found"
        result "48" "Systemd Timers" "CMD_ERROR" "systemctl not available"
        return
    fi

    # List active and waiting timers with their triggered units
    cmd "systemctl list-timers --all --no-pager"
    local timers; timers=$(systemctl list-timers --all --no-pager 2>/dev/null \
        | grep -v "^NEXT\|^$\|listed\|passed")

    if [ -z "$timers" ]; then
        ok "No systemd timers found"
        result "48" "Systemd Timers" "NOT_VULN" "no timers configured"
        return
    fi

    info "Active timers:"; echo "$timers"

    local vuln_units=() invest_units=()
    while IFS= read -r line; do
        # Extract the triggered unit name (last .service/.sh column)
        local unit; unit=$(echo "$line" | grep -oP '\S+\.service' | head -1)
        [ -z "$unit" ] && continue

        # Find ExecStart binary for this unit
        cmd "systemctl cat $unit | grep ^ExecStart="
        local exec_start; exec_start=$(systemctl cat "$unit" 2>/dev/null \
            | grep "^ExecStart=" | grep -oP '/[^ ]+' | head -1)
        [ -z "$exec_start" ] && continue

        if [ -w "$exec_start" ]; then
            found "Writable timer ExecStart binary: $exec_start ($unit)"
            vuln_units+=("$exec_start")
        elif [ -w "$(dirname "$exec_start")" ]; then
            invest "Writable directory for timer binary: $(dirname "$exec_start") ($unit)"
            invest_units+=("$unit")
        fi
    done <<< "$timers"

    if [ ${#vuln_units[@]} -gt 0 ]; then
        result "48" "Systemd Timers" "VULNERABLE" "writable timer binary: ${vuln_units[0]}"
    elif [ ${#invest_units[@]} -gt 0 ]; then
        result "48" "Systemd Timers" "INVESTIGATE" "timers found, check unit writability manually"
    else
        ok "No writable timer binaries found"
        result "48" "Systemd Timers" "NOT_VULN" "timer binaries not writable"
    fi
}

# 49 — Shell Startup File Hijacking + Ansible/Puppet/Chef Leftovers
check_startup_hijack() {
    section "49. Shell Startup Hijacking / Config Leftovers"
    local vuln=0 inv=0 vuln_list=()

    # Writable shell startup files in accessible home directories
    local startup_files=(".bashrc" ".bash_profile" ".profile" ".bash_logout" ".zshrc")
    cmd "awk -F: '\$3>=1000 && \$3<65534 {print \$6}' /etc/passwd"
    while IFS= read -r homedir; do
        for f in "${startup_files[@]}"; do
            local fp="${homedir}/${f}"
            [ -f "$fp" ] || continue
            if [ -w "$fp" ]; then
                found "Writable startup file: $fp"
                vuln=1; vuln_list+=("$fp")
            fi
        done
    done < <(awk -F: '$3>=1000 && $3<65534 {print $6}' /etc/passwd 2>/dev/null; echo /root)

    # Readable /root/.ssh/
    if [ -r /root/.ssh/authorized_keys ]; then
        invest "/root/.ssh/authorized_keys readable — pivot intelligence"
        inv=1
    fi
    if [ -r /root/.ssh/known_hosts ]; then
        invest "/root/.ssh/known_hosts readable — identify pivot targets:"
        cmd "grep -oP '^[^, ]+' /root/.ssh/known_hosts"
        grep -oP '^[^, ]+' /root/.ssh/known_hosts 2>/dev/null | head -10 | while IFS= read -r h; do invest "  $h"; done
        inv=1
    fi

    # Ansible / Puppet / Chef leftovers — frequently contain credentials
    for d in /etc/ansible /var/lib/puppet /etc/chef /opt/chef /var/chef; do
        [ -d "$d" ] || continue
        invest "Config mgmt directory: $d"
        cmd "grep -rliE 'password|passwd|secret|api_key|vault' $d"
        local creds; creds=$(grep -rliE "password|passwd|secret|api_key|vault" "$d" 2>/dev/null | head -5)
        if [ -n "$creds" ]; then
            found "Potential credential files in $d:"
            echo "$creds" | while IFS= read -r c; do found "  $c"; done
            vuln=1; vuln_list+=("$d")
        fi
        inv=1
    done

    # Backup/old config files with credentials
    cmd "find /etc /opt /var/www /home -maxdepth 4 \( -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.save' \) -readable -type f"
    local bak_hits; bak_hits=$(find /etc /opt /var/www /home -maxdepth 4 \
        \( -name "*.bak" -o -name "*.old" -o -name "*.orig" -o -name "*.save" \) \
        -readable -type f 2>/dev/null | head -10)
    if [ -n "$bak_hits" ]; then
        invest "Backup config files (check for credentials):"
        echo "$bak_hits" | while IFS= read -r b; do invest "  $b"; done
        inv=1
    fi

    if [ "$vuln" -eq 1 ]; then
        result "49" "Startup Hijacking/Leftovers" "VULNERABLE" "writable: ${vuln_list[*]}"
    elif [ "$inv" -eq 1 ]; then
        result "49" "Startup Hijacking/Leftovers" "INVESTIGATE" "config mgmt dirs or backup files found"
    else
        ok "No writable startup files or config management leftovers"
        result "49" "Startup Hijacking/Leftovers" "NOT_VULN" "no startup hijack vectors"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP G — GAP CHECKS (merged from comprehensive/advanced, validated)
# ═══════════════════════════════════════════════════════════════════

# 50 — Git Hooks
check_git_hooks() {
    section "50. Git Hooks"
    # A writable hook in a repo that a MORE privileged user runs git on = code exec
    # as that user. Flag writable hooks dirs/files in repos not owned by us, plus a
    # writable global core.hooksPath.
    local vuln=() inv=()

    cmd "find / -type d -name hooks -path '*/.git/hooks' | grep -v '^/proc\|^/sys'"
    while IFS= read -r hooks; do
        [ -d "$hooks" ] || continue
        [ -w "$hooks" ] || continue
        local repo; repo=$(dirname "$hooks")
        if [ ! -O "$repo" ]; then
            found "Writable hooks dir in repo you don't own: $hooks"
            vuln+=("$hooks")
        else
            inv+=("$hooks")
        fi
    done < <(find / -type d -name hooks -path '*/.git/hooks' 2>/dev/null | grep -v "^/proc\|^/sys")

    cmd "git config --global core.hooksPath"
    local global_hooks; global_hooks=$(git config --global core.hooksPath 2>/dev/null)
    [ -n "$global_hooks" ] && [ -w "$global_hooks" ] && { found "Writable global git hooksPath: $global_hooks"; vuln+=("$global_hooks"); }

    if [ ${#vuln[@]} -gt 0 ]; then
        found "Exploit: write executable ${vuln[0]}/post-commit (or pre-commit) — runs on next git op"
        result "50" "Git Hooks" "VULNERABLE" "writable hooks: ${vuln[0]}"
    elif [ ${#inv[@]} -gt 0 ]; then
        invest "Writable hooks only in repos you own (${#inv[@]}) — check if root/CI runs them"
        result "50" "Git Hooks" "INVESTIGATE" "writable hooks in own repos only"
    else
        ok "No writable git hook directories"
        result "50" "Git Hooks" "NOT_VULN" "no writable git hooks"
    fi
}

# 51 — Package-Manager Hooks
check_pkg_hooks() {
    section "51. Package-Manager Hooks"
    local vuln=()

    # APT: Pre/Post-Invoke hooks run as root on any apt operation
    for t in /etc/apt/apt.conf.d /etc/apt/apt.conf /etc/apt/sources.list.d; do
        [ -e "$t" ] && [ -w "$t" ] && { found "Writable APT config: $t (DPkg::Pre-Invoke code exec)"; vuln+=("$t"); }
    done
    cmd "find /etc/apt/apt.conf.d -type f"
    while IFS= read -r f; do
        [ -w "$f" ] && { found "Writable apt.conf.d file: $f"; vuln+=("$f"); }
    done < <(find /etc/apt/apt.conf.d -type f 2>/dev/null)

    # YUM/DNF: plugin configs + hooks
    for t in /etc/yum /etc/yum.conf /etc/dnf/dnf.conf /etc/yum/pluginconf.d /usr/lib/yum-plugins; do
        [ -e "$t" ] && [ -w "$t" ] && { found "Writable YUM/DNF config: $t"; vuln+=("$t"); }
    done

    if [ ${#vuln[@]} -gt 0 ]; then
        found "Exploit (APT): echo 'DPkg::Pre-Invoke {\"cp /bin/bash /tmp/rb; chmod +s /tmp/rb\";};' > ${vuln[0]}/00pwn"
        result "51" "Package-Manager Hooks" "VULNERABLE" "writable: ${vuln[0]}"
    else
        ok "No writable package-manager hook locations"
        result "51" "Package-Manager Hooks" "NOT_VULN" "package-manager config protected"
    fi
}

# 52 — Kernel Module Injection
check_kernel_modules() {
    section "52. Kernel Module Injection"
    local vuln=()

    [ -w /lib/modules ] && { found "/lib/modules writable — plant malicious .ko"; vuln+=("/lib/modules"); }
    cmd "find /etc/modules-load.d /etc/modprobe.d -type f"
    while IFS= read -r f; do
        [ -w "$f" ] && { found "Writable module-load config: $f"; vuln+=("$f"); }
    done < <(find /etc/modules-load.d /etc/modprobe.d -type f 2>/dev/null)
    [ -w /etc/modules ] && { found "/etc/modules writable — add module loaded at boot"; vuln+=("/etc/modules"); }

    # modules_prepare / build symlink writable → module compilation hijack (rare)
    cmd "uname -r"
    local kver; kver=$(uname -r)
    [ -w "/lib/modules/$kver/build" ] 2>/dev/null && { found "Writable module build dir for $kver"; vuln+=("build"); }

    if [ ${#vuln[@]} -gt 0 ]; then
        found "Exploit: build a .ko that spawns a root shell, place in /lib/modules, insmod on next boot/modprobe"
        result "52" "Kernel Module Injection" "VULNERABLE" "writable: ${vuln[0]}"
    else
        ok "Kernel module paths not writable"
        result "52" "Kernel Module Injection" "NOT_VULN" "module paths protected"
    fi
}

# 53 — Systemd User Services + Sockets
check_systemd_user() {
    section "53. Systemd User Services + Sockets"
    if ! command -v systemctl &>/dev/null; then
        cmderr "systemctl not found"
        result "53" "Systemd User Services" "CMD_ERROR" "systemctl not available"
        return
    fi
    local vuln=() inv=()

    # Writable user-unit directory → create a service that runs on your next login
    # (lingering user services can persist / run in other contexts)
    for d in "$HOME/.config/systemd/user" /etc/systemd/user; do
        [ -d "$d" ] && [ -w "$d" ] && { found "Writable user-unit dir: $d"; vuln+=("$d"); }
    done

    # Writable socket units (system) — socket activation launches the service unit
    cmd "find /etc/systemd/system /run/systemd/system -name '*.socket'"
    while IFS= read -r sock; do
        [ -w "$sock" ] && { found "Writable socket unit: $sock (socket activation)"; vuln+=("$sock"); }
    done < <(find /etc/systemd/system /run/systemd/system -name "*.socket" 2>/dev/null)

    # Writable ExecStart binary referenced by any .socket-activated .service
    cmd "find /etc/systemd/system -name '*.service'"
    while IFS= read -r svc; do
        local es; es=$(grep -h "^ExecStart=" "$svc" 2>/dev/null | grep -oP '/[^ ]+' | head -1)
        [ -n "$es" ] && [ -w "$es" ] && { found "Writable socket-activated ExecStart: $es"; vuln+=("$es"); }
    done < <(find /etc/systemd/system -name "*.service" 2>/dev/null)

    if [ ${#vuln[@]} -gt 0 ]; then
        result "53" "Systemd User Services" "VULNERABLE" "writable: ${vuln[0]}"
    else
        ok "No writable user services or socket units"
        result "53" "Systemd User Services" "NOT_VULN" "user/socket units protected"
    fi
}

# 54 — MySQL / MariaDB Passwordless
check_mysql_nopass() {
    section "54. MySQL / MariaDB Passwordless"
    if ! command -v mysql &>/dev/null; then
        ok "mysql client not installed"
        result "54" "MySQL Passwordless" "NOT_VULN" "mysql client not found"
        return
    fi
    cmd "ss -tlnp | grep ':3306\b'   # or: netstat -tlnp | grep ':3306\b'; ps aux | grep mysqld"
    if ! { ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; } | grep -q ":3306\b" \
         && ! ps aux 2>/dev/null | grep -q "[m]ysqld"; then
        ok "MySQL/MariaDB not running"
        result "54" "MySQL Passwordless" "NOT_VULN" "mysqld not running"
        return
    fi

    local svc_user; svc_user=$(ps aux 2>/dev/null | grep "[m]ysqld" | awk '{print $1}' | head -1)
    info "mysqld running as: ${svc_user:-unknown}"

    # Try empty root password, then the supplied credential (reuse)
    local ok_auth=""
    cmd "mysql -u root --password='' -e 'SELECT 1;'"
    if mysql -u root --password='' -e "SELECT 1;" 2>/dev/null | grep -q "1"; then
        ok_auth="root:(empty)"
    elif [ -n "$CRED_PASS" ]; then
        cmd "mysql -u root --password=<supplied password> -e 'SELECT 1;'"
        if mysql -u root --password="$CRED_PASS" -e "SELECT 1;" 2>/dev/null | grep -q "1"; then
            ok_auth="root:(supplied password)"
        fi
    fi

    if [ -n "$ok_auth" ]; then
        found "MySQL accessible as $ok_auth"
        if [ "$svc_user" = "root" ]; then
            found "mysqld runs as root — UDF or 'SELECT ... INTO OUTFILE' → root code exec"
            result "54" "MySQL Passwordless" "VULNERABLE" "auth $ok_auth, mysqld as root"
        else
            invest "MySQL accessible but mysqld runs as $svc_user — dump creds / file read"
            result "54" "MySQL Passwordless" "INVESTIGATE" "auth $ok_auth, mysqld as $svc_user"
        fi
    else
        ok "MySQL requires a password (empty/supplied both rejected)"
        result "54" "MySQL Passwordless" "NOT_VULN" "password required"
    fi
}

# 55 — PostgreSQL Passwordless
check_postgres_nopass() {
    section "55. PostgreSQL Passwordless"
    if ! command -v psql &>/dev/null; then
        ok "psql client not installed"
        result "55" "PostgreSQL Passwordless" "NOT_VULN" "psql client not found"
        return
    fi
    cmd "ss -tlnp | grep ':5432\b'   # or: netstat -tlnp | grep ':5432\b'; ps aux | grep postgres"
    if ! { ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; } | grep -q ":5432\b" \
         && ! ps aux 2>/dev/null | grep -q "[p]ostgres"; then
        ok "PostgreSQL not running"
        result "55" "PostgreSQL Passwordless" "NOT_VULN" "postgres not running"
        return
    fi

    local ok_auth=""
    cmd "PGPASSWORD='' psql -h 127.0.0.1 -U postgres -d postgres -tAc 'SELECT 1;'"
    if PGPASSWORD='' psql -h 127.0.0.1 -U postgres -d postgres -tAc "SELECT 1;" 2>/dev/null | grep -q "1"; then
        ok_auth="postgres:(empty/trust)"
    elif [ -n "$CRED_PASS" ]; then
        cmd "PGPASSWORD=<supplied password> psql -h 127.0.0.1 -U postgres -d postgres -tAc 'SELECT 1;'"
        if PGPASSWORD="$CRED_PASS" psql -h 127.0.0.1 -U postgres -d postgres -tAc "SELECT 1;" 2>/dev/null | grep -q "1"; then
            ok_auth="postgres:(supplied password)"
        fi
    fi

    if [ -n "$ok_auth" ]; then
        found "PostgreSQL accessible as $ok_auth"
        found "Exploit: COPY (SELECT '') TO PROGRAM 'id' — command exec as the postgres user"
        result "55" "PostgreSQL Passwordless" "VULNERABLE" "auth $ok_auth — COPY ... PROGRAM RCE"
    else
        ok "PostgreSQL requires a password"
        result "55" "PostgreSQL Passwordless" "NOT_VULN" "password required"
    fi
}

# 56 — Interpreter Path Hijack (PYTHONPATH / PERL5LIB)
check_interp_path() {
    section "56. Interpreter Path Hijack (PYTHONPATH / PERL5LIB)"
    local vuln=() inv=()

    # Writable directory already on python sys.path / perl @INC = module hijack for
    # any script that imports a module resolvable from that dir.
    if command -v python3 &>/dev/null; then
        cmd "python3 -c 'import sys;[print(p) for p in sys.path if p]'"
        while IFS= read -r d; do
            [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && { found "Writable dir in python3 sys.path: $d"; vuln+=("py:$d"); }
        done < <(python3 -c "import sys;[print(p) for p in sys.path if p]" 2>/dev/null)
    fi
    if command -v perl &>/dev/null; then
        cmd "perl -e 'print join(\"\\n\",@INC)'"
        while IFS= read -r d; do
            [ -n "$d" ] && [ "$d" != "." ] && [ -d "$d" ] && [ -w "$d" ] && { found "Writable dir in perl @INC: $d"; vuln+=("pl:$d"); }
        done < <(perl -e 'print join("\n",@INC)' 2>/dev/null)
    fi

    # PYTHONPATH/PERL5LIB preserved across sudo → hijack a root-run script
    cmd_sudo_l; cmd "... | grep -iE 'env_keep.*(PYTHONPATH|PERL5LIB)'"
    local kept; kept=$(run_sudo_l | grep -iE "env_keep.*(PYTHONPATH|PERL5LIB)")
    [ -n "$kept" ] && { found "sudo env_keep preserves PYTHONPATH/PERL5LIB: $kept"; vuln+=("sudo-env_keep"); }

    if [ ${#vuln[@]} -gt 0 ]; then
        found "Exploit: drop a malicious module (e.g. os.py / a used name) in the writable path"
        result "56" "Interpreter Path Hijack" "VULNERABLE" "writable interpreter path: ${vuln[0]}"
    else
        ok "No writable directories on python/perl module paths"
        result "56" "Interpreter Path Hijack" "NOT_VULN" "interpreter paths not writable"
    fi
}

# 57 — Writable Makefile
check_makefile() {
    section "57. Writable Makefile"
    # A Makefile a privileged user runs `make` on = command injection as that user.
    # Flag writable Makefiles in root cron/service dirs and common build locations.
    local vuln=()
    cmd "find /opt /srv /var /usr/local /root -maxdepth 4 \( -name Makefile -o -name makefile -o -name GNUmakefile \)"
    while IFS= read -r mf; do
        [ -w "$mf" ] || continue
        [ -O "$mf" ] && continue   # skip ones we own (running make ourselves isn't privesc)
        found "Writable Makefile (not owned by you): $mf"
        vuln+=("$mf")
    done < <(find /opt /srv /var /usr/local /root -maxdepth 4 \( -name Makefile -o -name makefile -o -name GNUmakefile \) 2>/dev/null)

    if [ ${#vuln[@]} -gt 0 ]; then
        found "Exploit: add a recipe line 'all:\\n\\tcp /bin/bash /tmp/rb; chmod +s /tmp/rb' — runs when root builds"
        result "57" "Writable Makefile" "VULNERABLE" "writable: ${vuln[0]}"
    else
        ok "No writable Makefiles in privileged paths"
        result "57" "Writable Makefile" "NOT_VULN" "no writable Makefiles"
    fi
}

# 58 — Man-Page Hijacking
check_manpage() {
    section "58. Man-Page Hijacking"
    local vuln=() inv=()

    # Writable man directory → plant a page whose formatter/preprocessor runs code
    for d in /usr/share/man /usr/local/share/man /usr/local/man; do
        [ -d "$d" ] && [ -w "$d" ] && { found "Writable man directory: $d"; vuln+=("$d"); }
    done
    # MANPAGER / PAGER / LESSOPEN preserved across sudo → command exec when root reads a man page
    cmd_sudo_l; cmd "... | grep -iE 'env_keep.*(MANPAGER|PAGER|LESSOPEN)'"
    local kept; kept=$(run_sudo_l | grep -iE "env_keep.*(MANPAGER|PAGER|LESSOPEN)")
    [ -n "$kept" ] && { found "sudo env_keep preserves MANPAGER/PAGER/LESSOPEN: $kept"; vuln+=("sudo-env_keep"); }

    if [ ${#vuln[@]} -gt 0 ]; then
        result "58" "Man-Page Hijacking" "VULNERABLE" "writable man path or MANPAGER via sudo: ${vuln[0]}"
    else
        ok "Man directories not writable, MANPAGER not preserved via sudo"
        result "58" "Man-Page Hijacking" "NOT_VULN" "man paths protected"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# GROUP H — ADDED GAP CHECKS
# ═══════════════════════════════════════════════════════════════════

# 59 — Readable Shadow / Password Backups
check_readable_shadow() {
    section "59. Readable Shadow / Password Backups"
    local hits=()

    # /etc/shadow itself readable (should be 640 root:shadow) — straight offline crack
    if [ -r /etc/shadow ]; then
        cmd "head -5 /etc/shadow"
        local sh; sh=$(head -5 /etc/shadow 2>/dev/null)
        if [ -n "$sh" ]; then
            found "/etc/shadow is READABLE — unshadow + crack offline (hashcat -m 1800 / john)"
            echo "$sh"
            hits+=("/etc/shadow")
        fi
    fi

    # Stale / backup copies that still carry hashes
    local bak
    for bak in /etc/shadow- /etc/gshadow- /etc/shadow.bak /etc/passwd- \
               /var/backups/shadow.bak /var/backups/passwd.bak \
               /var/backups/group.bak /var/backups/gshadow.bak; do
        [ -r "$bak" ] && cmd "grep -E '^[^:]+:\\\$[0-9a-z]' $bak"
        if [ -r "$bak" ] && grep -qE '^[^:]+:\$[0-9a-z]' "$bak" 2>/dev/null; then
            found "Readable password hashes in backup: $bak"
            hits+=("$bak")
        fi
    done

    # Any other readable TEXT file carrying real crypt hashes ($id$salt$hash) in common
    # spots. -I skips binaries (VM images, .so files trip a loose pattern); the crypt-id
    # set ($1/$2*/$5/$6/$7/$y/$gy$) avoids matching arbitrary "word:$x$" lines.
    cmd "grep -rlIE '^[a-zA-Z0-9._-]+:\\\$(1|2[aby]?|5|6|7|y|gy)\\\$' /var/backups /tmp /opt"
    local stray; stray=$(grep -rlIE '^[a-zA-Z0-9._-]+:\$(1|2[aby]?|5|6|7|y|gy)\$' \
        /var/backups /tmp /opt 2>/dev/null | head -5)
    [ -n "$stray" ] && { invest "Files containing shadow-style hashes (verify):"; echo "$stray"; }

    if [ ${#hits[@]} -gt 0 ]; then
        result "59" "Readable Shadow/Backups" "VULNERABLE" "crackable hashes: ${hits[*]}"
    elif [ -n "$stray" ]; then
        result "59" "Readable Shadow/Backups" "INVESTIGATE" "hash-bearing files found — verify"
    else
        ok "No readable shadow file or password backups"
        result "59" "Readable Shadow/Backups" "NOT_VULN" "shadow not readable, no backups"
    fi
}

# 60 — At Jobs (atd scheduler) — the scheduled-task vector cron check #4 doesn't cover
check_at_jobs() {
    section "60. At Jobs (atd scheduler)"
    local hits=()

    command -v at &>/dev/null && info "at present: $(command -v at)"

    # Queued jobs — root's queued jobs are the interesting ones
    cmd "at -l; atq"
    local atq; atq=$( { at -l; atq; } 2>/dev/null | sort -u)
    [ -n "$atq" ] && { invest "Queued at jobs:"; echo "$atq"; hits+=("queued-jobs"); }

    # Writable/readable at spool
    local spool
    for spool in /var/spool/cron/atjobs /var/spool/at /var/spool/atjobs; do
        [ -d "$spool" ] || continue
        if [ -w "$spool" ]; then
            found "Writable at spool dir: $spool"
            hits+=("writable:$spool")
        fi
        cmd "find $spool -type f -readable"
        local rj; rj=$(find "$spool" -type f -readable 2>/dev/null | head -5)
        [ -n "$rj" ] && { invest "Readable at job files in $spool:"; echo "$rj"; hits+=("readable-jobs"); }
    done

    if printf '%s\n' "${hits[@]}" | grep -q "^writable:"; then
        result "60" "At Jobs" "VULNERABLE" "writable at spool"
    elif [ ${#hits[@]} -gt 0 ]; then
        result "60" "At Jobs" "INVESTIGATE" "at jobs/spool present — inspect: ${hits[*]}"
    else
        ok "No at jobs or writable at spool"
        result "60" "At Jobs" "NOT_VULN" "no at jobs found"
    fi
}

# 61 — Writable Root-Owned Files & Dirs (catch-all for the odd writable script)
check_writable_root_files() {
    section "61. Writable Root-Owned Files & Dirs"
    local hits=()

    # World-writable files owned by root — the classic dangerous case
    cmd "find / -xdev -type f -user root -perm -o+w | grep -vE '^/(proc|sys|snap)/'"
    local wf; wf=$(find / -xdev -type f -user root -perm -o+w 2>/dev/null \
        | grep -vE "^/(proc|sys|snap)/" | head -20)
    [ -n "$wf" ] && { found "World-writable root-owned files:"; echo "$wf"; hits+=("world-writable-root"); }

    # Files we can write (any mechanism) outside our own expected dirs — verify what runs them
    cmd "find / -xdev -type f -writable | grep -vE '^/(proc|sys|snap|tmp|dev|run|var/tmp|var/crash|var/log)/|/\.cache/|^${HOME}/'"
    local wg; wg=$(find / -xdev -type f -writable 2>/dev/null \
        | grep -vE "^/(proc|sys|snap|tmp|dev|run|var/tmp|var/crash|var/log)/|/\.cache/|^${HOME}/" | head -20)
    [ -n "$wg" ] && { invest "Writable files outside expected dirs (verify who executes them):"; echo "$wg"; hits+=("writable-files"); }

    # World-writable directories in system paths (file-planting / replacement).
    # ! -perm -1000 excludes sticky-bit dirs (/tmp, /var/tmp, /var/crash) — those are
    # world-writable by design and not a privesc on their own.
    cmd "find /etc /usr /opt /var -xdev -type d -perm -o+w ! -perm -1000"
    local wd; wd=$(find /etc /usr /opt /var -xdev -type d -perm -o+w ! -perm -1000 2>/dev/null | head -10)
    [ -n "$wd" ] && { found "World-writable dirs in system paths:"; echo "$wd"; hits+=("world-writable-dir"); }

    if printf '%s\n' "${hits[@]}" | grep -q "world-writable"; then
        result "61" "Writable Root Files" "VULNERABLE" "world-writable root files/dirs present"
    elif [ ${#hits[@]} -gt 0 ]; then
        result "61" "Writable Root Files" "INVESTIGATE" "writable files found — verify execution path"
    else
        ok "No unexpected writable root-owned files/dirs"
        result "61" "Writable Root Files" "NOT_VULN" "none found"
    fi
}

# 62 — Kerberos Files & Keytabs — a readable keytab is password-equivalent
# material for whatever principal it holds (often a service/computer account);
# a readable ticket cache is a stealable, already-authenticated session. Both
# let you impersonate the principal without ever knowing its password.
check_kerberos() {
    section "62. Kerberos Files & Keytabs"
    local hits=() invest_hits=()

    # krb5.conf — not a vuln by itself, but discloses realm/KDC topology
    if [ -r /etc/krb5.conf ]; then
        info "Kerberos config found: /etc/krb5.conf"
        cmd "grep -iE 'default_realm|kdc|admin_server' /etc/krb5.conf"
        grep -iE "default_realm|kdc|admin_server" /etc/krb5.conf 2>/dev/null | grep -v "^#" | head -10
        invest_hits+=("krb5.conf present")
    fi

    # Default system keytab — host/service key material if we can read it
    if [ -r /etc/krb5.keytab ]; then
        found "Readable system keytab: /etc/krb5.keytab"
        cmd "klist -kte /etc/krb5.keytab"
        command -v klist &>/dev/null && klist -kte /etc/krb5.keytab 2>/dev/null | head -20
        hits+=("/etc/krb5.keytab")
    fi

    # Any other keytab files on disk (app/service-account keytabs)
    cmd "find / -xdev -name '*.keytab' -readable | grep -vx /etc/krb5.keytab"
    local kt; kt=$(find / -xdev -name "*.keytab" -readable 2>/dev/null \
        | grep -vx "/etc/krb5.keytab" | head -10)
    [ -n "$kt" ] && { found "Readable keytab file(s):"; echo "$kt"; hits+=("extra-keytabs"); }

    # Credential caches (active tickets) — replayable without the password
    cmd "find /tmp /run/user -maxdepth 2 \( -name 'krb5cc_*' -o -name 'krb5cc.*' \) -readable"
    local cc; cc=$(find /tmp /run/user -maxdepth 2 \
        \( -name "krb5cc_*" -o -name "krb5cc.*" \) -readable 2>/dev/null | head -10)
    [ -n "$cc" ] && { found "Readable Kerberos ticket cache(s):"; echo "$cc"; hits+=("ccache"); }

    # KRB5CCNAME pointing at a cache — flag for manual klist/export
    [ -n "$KRB5CCNAME" ] && { invest "KRB5CCNAME set: $KRB5CCNAME"; invest_hits+=("KRB5CCNAME env"); }

    if [ ${#hits[@]} -gt 0 ]; then
        result "62" "Kerberos Files/Keytabs" "VULNERABLE" "readable keytab/ticket material: ${hits[*]}"
    elif [ ${#invest_hits[@]} -gt 0 ]; then
        result "62" "Kerberos Files/Keytabs" "INVESTIGATE" "${invest_hits[*]}"
    else
        ok "No Kerberos config, keytabs, or ticket caches found"
        result "62" "Kerberos Files/Keytabs" "NOT_VULN" "none found"
    fi
}

# 63 — Sudo chroot LPE (CVE-2025-32463)
check_cve_2025_32463() {
    section "63. Sudo chroot LPE (CVE-2025-32463 — sudo -R NSS hijack)"
    if ! command -v sudo &>/dev/null; then
        cmderr "sudo not installed"
        result "63" "Sudo chroot LPE (CVE-2025-32463)" "CMD_ERROR" "sudo not found"
        return
    fi

    cmd "sudo -V"
    local sudo_ver_str; sudo_ver_str=$(sudo -V 2>/dev/null | head -1)
    info "sudo: $sudo_ver_str"

    # Extract version like "1.9.14" or "1.9.17p1"
    local ver; ver=$(echo "$sudo_ver_str" | grep -oP '\d+\.\d+\.\d+p?\d*' | head -1)
    if [ -z "$ver" ]; then
        invest "Could not parse sudo version — check manually: sudo -V"
        result "63" "Sudo chroot LPE (CVE-2025-32463)" "INVESTIGATE" "sudo version unparseable"
        return
    fi

    # Affected: 1.9.14 – 1.9.17
    # Fixed:    1.9.17p1
    local vuln=0
    if dpkg --compare-versions "$ver" ge "1.9.14" 2>/dev/null && \
       dpkg --compare-versions "$ver" lt "1.9.17p1" 2>/dev/null; then
        vuln=1
    fi

    if [ "$vuln" -eq 1 ]; then
        found "sudo $ver is in vulnerable range — chroot LPE (CVE-2025-32463)"
        found "sudo --chroot (-R) loads an attacker-controlled /etc/nsswitch.conf and NSS libs as root before policy checks complete"
        found "PoC: https://github.com/kh4sh3i/CVE-2025-32463"
        result "63" "Sudo chroot LPE (CVE-2025-32463)" "VULNERABLE" "sudo $ver — exploit available"
    else
        ok "sudo $ver not in vulnerable range (>= 1.9.17p1 or < 1.9.14)"
        result "63" "Sudo chroot LPE (CVE-2025-32463)" "NOT_VULN" "sudo $ver — patched"
    fi
}

# ═══════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════

print_summary() {
    local vuln=0 inv=0 clean=0 err=0

    echo -e "\n${BOLD}${SEP}${NC}"
    echo -e "${BOLD}  PRIVILEGE ESCALATION SUMMARY${NC}"
    echo -e "${BOLD}${SEP}${NC}"

    # Print in priority order: VULNERABLE → INVESTIGATE → NOT_VULN → CMD_ERROR
    # VULNERABLE/INVESTIGATE findings get a "-> <vault note>" line via VAULT_MAP.
    for pass in VULNERABLE INVESTIGATE NOT_VULN CMD_ERROR; do
        for entry in "${RESULTS[@]}"; do
            IFS='|' read -r num name status detail <<< "$entry"
            [ "$status" != "$pass" ] && continue
            local vault="${VAULT_MAP[$num]}"
            case "$status" in
                VULNERABLE)
                    printf "  ${RED}[VULNERABLE]${NC}   %-4s %-33s %s\n" "$num" "$name" "$detail"
                    [ -n "$vault" ] && echo -e "       ${MAG}-> ${vault}${NC}"
                    ((vuln++)) ;;
                INVESTIGATE)
                    printf "  ${YEL}[INVESTIGATE]${NC}  %-4s %-33s %s\n" "$num" "$name" "$detail"
                    [ -n "$vault" ] && echo -e "       ${MAG}-> ${vault}${NC}"
                    ((inv++)) ;;
                NOT_VULN)
                    printf "  ${GRN}[NOT VULN]${NC}     %-4s %-33s %s\n" "$num" "$name" "$detail"
                    ((clean++)) ;;
                CMD_ERROR)
                    printf "  ${MAG}[CMD ERROR]${NC}    %-4s %-33s %s\n" "$num" "$name" "$detail"
                    ((err++)) ;;
            esac
        done
    done

    echo -e "${BOLD}${SEP}${NC}"
    printf "  ${RED}VULNERABLE: %-3d${NC} | ${YEL}INVESTIGATE: %-3d${NC} | ${GRN}NOT VULN: %-3d${NC} | ${MAG}CMD ERROR: %d${NC}\n" \
        "$vuln" "$inv" "$clean" "$err"
    echo -e "${BOLD}${SEP}${NC}\n"
}

# ═══════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════

usage() {
    echo "Usage: $0 [-p <password>]"
    echo "  -p <password>  current user's password (enables password-gated checks, e.g. sudo -l)"
    echo "                 WARNING: visible via 'ps aux' and shell history. Env PE_PASS also works."
    echo "  -h             this help"
    exit 0
}

main() {
    while getopts ":p:h" opt; do
        case "$opt" in
            p) CRED_PASS="$OPTARG" ;;
            h) usage ;;
            :) echo "Option -$OPTARG requires an argument." >&2; exit 1 ;;
            \?) echo "Unknown option -$OPTARG" >&2; exit 1 ;;
        esac
    done

    local outfile; outfile="$(pwd)/Linux_Privesc_check_output.txt"
    exec > >(tee "$outfile") 2>&1
    PSPY_OUT_FILE="$(pwd)/pspy64_full_log.txt"

    preflight
    banner
    echo -e "  ${CYN}Output  :${NC} $outfile\n"
    start_pspy_bg

    # Group A — Core
    check_suid
    check_capabilities
    check_sudo
    check_cron
    check_services
    check_kernel
    check_credentials
    check_race_condition
    check_restricted_shell
    check_container
    check_cups
    check_fail2ban
    check_wildcard
    check_pwnkit
    check_dirty_sock

    # Group B — Group Membership
    check_docker_group
    check_lxd_group
    check_video_group
    check_disk_group
    check_adm_group
    check_staff_group

    # Group C — Miscellaneous
    check_tmux
    check_nfs
    check_motd
    check_ssh_ca
    check_php
    check_nodejs
    check_postfix_disclaimer
    check_cp_wildcard
    check_rsyslog
    check_dns_ssh
    check_ld_hijack
    check_doas
    check_authpf
    check_prng
    check_vendor_diff

    # Group D — Third-Party Services
    check_consul
    check_redis
    check_vault
    check_docker_tcp
    check_kubernetes

    # Group E — Quick Wins
    check_writable_sysfiles
    check_path_hijack
    check_local_services

    # Group F — CVE Quick Checks + Shell Startup Hijacking
    check_baron_samedit
    check_dirty_pipe
    check_ld_preload
    check_systemd_timers
    check_startup_hijack

    # Group G — Gap checks (merged from comprehensive/advanced)
    check_git_hooks
    check_pkg_hooks
    check_kernel_modules
    check_systemd_user
    check_mysql_nopass
    check_postgres_nopass
    check_interp_path
    check_makefile
    check_manpage

    # Group H — Added gap checks
    check_readable_shadow
    check_at_jobs
    check_writable_root_files
    check_kerberos
    check_cve_2025_32463

    finalize_cron_result
    print_summary
}

main "$@"

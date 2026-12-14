#!/usr/bin/env bash
# cleanup.sh — Post-engagement cleanup for ad_enum.bash
# Usage: ./cleanup.sh <OUTDIR> [--full]
#
# Reverses the system-wide side effects ad_enum.bash leaves behind on your Kali
# box once you're done with a box. Best-effort, non-fatal (no set -euo
# pipefail) — matches ad_enum.bash's own style.
#
# Always runs — safe even if you're moving on to another box in the SAME
# engagement, because ad_enum.bash recreates all of these on its own next run:
#   - resync the system clock to real NTP (ad_enum.bash steps it to the DC's
#     clock for Kerberos; the next run's preflight_check re-syncs it again
#     regardless of what you do here)
#   - report any stray <user>.ccache left in the current directory (dropped
#     there if impacket-getTGT's move into OUTDIR ever failed)
#   - remind you to unset KRB5CCNAME — a child process can't unset a variable
#     in your interactive shell's environment, so this is printed, not run
#
# Gated behind --full — only do this once you're fully done with the DOMAIN,
# not just this one box:
#   - remove the /etc/hosts entry ad_enum.bash injected for the DC
#   - restore /etc/krb5.conf from THIS run's snapshot (OUTDIR/00-validation/
#     krb5.conf.orig — taken once per run by ad_enum.bash's _configure_krb5, so
#     it can't go stale the way a single shared backup file can)
# These two ARE self-healing as well (the next ad_enum.bash run recreates
# them), but restoring krb5.conf early will break any manual Kerberos-dependent
# command (smbclient -k, ldapsearch GSSAPI, etc.) you run by hand before the
# next ad_enum.bash invocation — so it's opt-in rather than automatic.

RED='\033[0;31m'; YEL='\033[1;33m'; GRN='\033[0;32m'; CYN='\033[0;36m'; MAG='\033[0;35m'; BOLD='\033[1m'; NC='\033[0m'
info()   { echo -e "  ${CYN}[*]${NC} $*"; }
ok()     { echo -e "  ${GRN}[-]${NC} $*"; }
invest() { echo -e "  ${YEL}[?]${NC} $*"; }
cmderr() { echo -e "  ${MAG}[X]${NC} $*"; }

OUTDIR=""
FULL=0
for a in "$@"; do
    case "$a" in
        --full) FULL=1 ;;
        *) [[ -z "$OUTDIR" ]] && OUTDIR="$a" ;;
    esac
done

if [[ -z "$OUTDIR" ]]; then
    echo "Usage: $0 <OUTDIR> [--full]"
    exit 1
fi
if [[ ! -d "$OUTDIR" ]]; then
    cmderr "OUTDIR '$OUTDIR' not found"
    exit 1
fi
OUTDIR="$(realpath "$OUTDIR")"
LOGFILE="${OUTDIR}/full_output.log"

echo -e "${CYN}${BOLD}Cleaning up after: ${OUTDIR}${NC}"

# ─── Clock: resync to real time ───────────────────────────────────────────────
info "Resyncing system clock to real NTP..."
if command -v ntpdate &>/dev/null && sudo ntpdate -u pool.ntp.org &>/dev/null; then
    ok "Clock resynced via ntpdate"
elif command -v chronyc &>/dev/null && sudo chronyc makestep &>/dev/null; then
    ok "Clock resynced via chronyc"
elif command -v timedatectl &>/dev/null && sudo timedatectl set-ntp true &>/dev/null; then
    ok "Clock resync requested via timedatectl"
else
    invest "Could not resync the clock automatically — check it by hand (date)"
fi

# ─── Stray ccache in the current directory ────────────────────────────────────
shopt -s nullglob
stray=(*.ccache)
shopt -u nullglob
if [[ ${#stray[@]} -gt 0 ]]; then
    invest "Stray ccache file(s) in $(pwd):"
    for f in "${stray[@]}"; do invest "  $f"; done
else
    ok "No stray .ccache files in $(pwd)"
fi

# ─── KRB5CCNAME reminder ───────────────────────────────────────────────────────
if [[ -n "${KRB5CCNAME:-}" ]]; then
    invest "KRB5CCNAME is still set in this shell (${KRB5CCNAME}) — a script can't unset it for you, run:"
    invest "  unset KRB5CCNAME"
fi

# ─── /etc/hosts + /etc/krb5.conf (--full only) ─────────────────────────────────
if [[ $FULL -eq 0 ]]; then
    echo
    info "Skipping /etc/hosts and /etc/krb5.conf cleanup (pass --full once you're done with this domain)"
    exit 0
fi

if [[ ! -f "$LOGFILE" ]]; then
    cmderr "No full_output.log in ${OUTDIR} — can't recover the DC hostname that was injected into /etc/hosts"
else
    # ad_enum.bash logs exactly: "[-] /etc/hosts updated — '<fqdn>' now resolves to <ip>"
    # (color codes stripped from the file already — see setup_dirs in ad_enum.bash).
    dc_fqdn=$(grep -oP "'\K[^']+(?=' now resolves to )" "$LOGFILE" | tail -1)
    if [[ -n "$dc_fqdn" ]]; then
        if grep -qF "$dc_fqdn" /etc/hosts 2>/dev/null; then
            info "Removing the /etc/hosts entry for '${dc_fqdn}'..."
            if awk -v fqdn="$dc_fqdn" '$2 != fqdn' /etc/hosts | sudo tee /etc/hosts >/dev/null; then
                ok "/etc/hosts entry removed"
            else
                cmderr "Could not update /etc/hosts"
            fi
        else
            ok "No matching /etc/hosts entry found for ${dc_fqdn} (already clean)"
        fi
    else
        ok "ad_enum.bash never injected an /etc/hosts entry for this run (already resolvable)"
    fi
fi

krb5_snapshot="${OUTDIR}/00-validation/krb5.conf.orig"
if [[ -f "$krb5_snapshot" ]]; then
    info "Restoring /etc/krb5.conf from this run's snapshot (${krb5_snapshot})..."
    if sudo cp "$krb5_snapshot" /etc/krb5.conf; then
        ok "/etc/krb5.conf restored"
    else
        cmderr "Could not restore /etc/krb5.conf"
    fi
elif [[ -f /etc/krb5.conf.adenum.bak ]]; then
    invest "No per-run snapshot in this OUTDIR (made with an older ad_enum.bash) — falling back to"
    invest "the legacy shared /etc/krb5.conf.adenum.bak. This file is only correct if it has never"
    invest "survived a second engagement without a restore in between -- verify its realm by hand"
    invest "before trusting it:"
    invest "  sudo cat /etc/krb5.conf.adenum.bak"
    read -r -p "    Restore from it anyway? [y/N] " _confirm
    if [[ "$_confirm" =~ ^[Yy]$ ]]; then
        if sudo mv /etc/krb5.conf.adenum.bak /etc/krb5.conf; then
            ok "/etc/krb5.conf restored from the legacy backup"
        else
            cmderr "Could not restore /etc/krb5.conf"
        fi
    else
        info "Left /etc/krb5.conf and /etc/krb5.conf.adenum.bak untouched"
    fi
else
    ok "No krb5.conf snapshot found (nothing to restore)"
fi

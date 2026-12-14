# ad-enum

Single-file Bash orchestrator for **credentialed Active Directory enumeration**. Runs
from your attacker box against a Domain Controller once you already hold a valid domain
credential — the post-foothold companion to [initial-enum](../initial-enum/) (which is
pre-foothold and creds-free).

## Usage

```
./ad_enum.bash -d <DOMAIN> -u <USER> -p <PASS> -dc-ip <DC_IP> [OPTIONS]
```

Auth also accepts an NTLM hash (`-H`) for pass-the-hash, or runs via Kerberos ticket as a
fallback when NTLM/password is rejected on LDAP. Key options:

- `-t <TARGET_IP>` — a specific box to validate credential access against (defaults to the DC).
- `-s <SUBNET>` — needed for network discovery / SMB-relay-target detection / the
  user-access sweep.
- `-R <PRIOR_OUTDIR>` — rerun mode: test a *different* credential without re-running the
  checks whose result doesn't depend on which valid credential ran them (DNS, network
  discovery, password policy, BloodHound, kerberoasting, delegation, etc.) — only
  credential-specific checks (share access, ADCS, MSSQL, user-access sweep) re-run in full.
- `-P` — pivot-safe nmap timing for a fragile tunnel (ligolo-ng, chisel, sshuttle) that
  multiplexes everything over one TCP connection; the default parallel-probe burst can
  starve the tunnel's own keepalive and drop the whole session.

## What it does

Pre-flight (DC reachability, FQDN discovery, `/etc/hosts` injection, `krb5.conf` write,
clock-skew auto-sync), then: credential validation across SMB/LDAP/WinRM/RDP/MSSQL/SSH/
NFS/VNC, DNS, network discovery (ping sweep + port scan + SMB-relay-target detection),
password policy, users/groups/computers, LAPS/PSO, SPN & pre-auth account enumeration,
BloodHound collection (`bloodhound-ce-python`), Kerberoasting + AS-REP roasting (hash
capture only), SMB share enum + SYSVOL/GPP cpassword hunting, a bounded C$ credential
content sweep, ADCS vulnerable-template discovery (`certipy`), delegation (unconstrained/
constrained/RBCD) + Machine Account Quota, and read-only CVE probes (Zerologon, MS17-010,
SMBGhost, PrintNightmare detection, NoPac detection). Ends with a summary plus copy-paste
suggested next steps, auto-filled from what was actually found.

## Setup

```
sudo ./install-tools.sh
```

Installs everything via apt/pipx/git clone: `impacket`, `certipy-ad`, `coercer`,
`bloodhound-ce-python`, `kerbrute`, the `noPac` scanner, and the base apt tools
(`ldap-utils`, `smbclient`, `smbmap`, `nmap`, `krb5-user`, `enum4linux-ng`, …). Idempotent.

## Cleanup

`ad_enum.bash` modifies system state on your attacker box: it overwrites `/etc/krb5.conf`
(snapshotting the previous one into that run's output directory first), appends a line to
`/etc/hosts` for the DC's FQDN, and steps your system clock to the DC's time for Kerberos.

```
./cleanup.sh <OUTDIR>            # resync clock, flag stray ccache files, KRB5CCNAME reminder
./cleanup.sh <OUTDIR> --full     # also restore /etc/hosts and /etc/krb5.conf
```

Use `--full` once you're done with this domain, not between boxes in the same engagement
— restoring `krb5.conf` early can break a manual Kerberos-dependent command you run by
hand before the next `ad_enum.bash` run.

## Output

Everything lands under `OUTDIR` (default `./ad_enum_<timestamp>`), in numbered
subdirectories (`00-validation` … `08-quick-wins`), plus a full transcript at
`OUTDIR/full_output.log` and a `summary.txt`.

## Safety

Hash capture is fine; cracking is offline (hashcat). NoPac, Coercer, and Print Spooler
checks are detection only — the actual exploit commands are printed as suggestions, never
executed. The user-access sweep is single-credential validation across a subnet, not
password spraying against multiple accounts. No automated exploitation, no `sqlmap`/
Metasploit, no credential brute-forcing. Needs `sudo` for the `/etc/hosts`,
`/etc/krb5.conf`, and clock-sync steps; everything else runs as the supplied domain user.

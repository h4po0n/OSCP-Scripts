# initial-enum

Single-file Bash orchestrator for **pre-foothold external recon** against one target.
Runs from your attacker box against a remote IP. Not a privilege-escalation or
post-exploitation tool — see [linux-privesc](../linux-privesc/) / [windows-privesc](../windows-privesc/)
for that stage.

## Usage

```
sudo ./enum.sh [-f|--force] [--tunnel] [-o DIR] <IP> [DOMAIN]
```

Needs root (UDP/SNMP require raw sockets). Output lands under `recon/<IP>/` by default
(`-o` to change it), with the full run transcript at `recon/<IP>/enum.log` and a triage
rollup at `recon/<IP>/FINDINGS.txt`.

- `-f` / `--force` re-runs the slow scans even if cached output already exists. Without
  it, a crashed or interrupted run resumes instead of redoing work — safe to re-run freely.
- `--tunnel` makes nmap pivot-safe for a target reached over ligolo/chisel/sshuttle (drops
  ICMP host discovery, uses `-sT -Pn`, skips the UDP scan).
- `[DOMAIN]` is optional — if omitted, the script tries to auto-detect an AD domain from
  the initial scan (LDAP/RDP banners) and sets up `/etc/hosts` itself.

## What it does

1. Quick TCP scan (top 1000 ports) in the foreground — drives everything else.
2. Full TCP (`-p-`) + UDP top-100 launched in the background immediately.
3. Per-service enumeration over whatever the quick scan found: HTTP/HTTPS (whatweb, curl
   probes, directory/vhost fuzzing, nikto, wpscan), SMB/RPC/LDAP, FTP (auto-downloads
   anonymous-readable shares), SSH, SNMP, DNS, an AD-DC block (null-session LDAP + user
   harvest, Kerberos pre-auth username validation via kerbrute, then AS-REP roasting
   against only the validated usernames — never a raw wordlist), MongoDB, and more.
4. Targeted re-scan once the full TCP scan finishes, picking up anything the quick scan
   missed, plus `searchsploit` (offline exploit-DB search) against both scans.
5. End-of-run `FINDINGS.txt` rollup and summary.

Ctrl+C skips the current step and moves on; a second Ctrl+C within 2 seconds aborts the
whole run.

## Setup

```
sudo ./install-tools.sh      # installs everything enum.sh needs (idempotent)
cp enum.conf.example enum.conf   # optional: wpscan API token, kerbrute userlist tuning
```

`enum.conf` is gitignored — put your own wpscan token there, never in the script.
`requirements.txt` is only the pip/pipx-installable Python subset, for a non-Kali host.

## Safety

Active scanning only, against a target you're authorized to test. Enumeration-lane only:
no exploit execution, no credential spraying, no online brute-forcing. `searchsploit` is
fully offline. Kerberos username enumeration (`kerbrute userenum`) sends no passwords;
AS-REP roasting only ever targets accounts confirmed to exist and have pre-auth disabled,
and only ever gets cracked offline. A handful of default-credential checks (MySQL, a few
nmap `*-brute` scripts) are low-volume known-combo tests, not spraying.

# OSCP-Scripts

A small toolkit of single-file enumeration scripts built for OSCP exam/lab prep and
authorized penetration testing. Every script here is **detection only** — none of them
run an exploit, crack a password, or brute-force a credential. They find leads; you act
on them by hand.

| Tool | Runs on | Runs against | What it finds |
|---|---|---|---|
| [initial-enum](initial-enum/) | your attacker box | one remote IP, pre-foothold | Open-port service enum, web content/vuln leads, AD user enum, offline exploit-DB search |
| [linux-privesc](linux-privesc/) | the compromised Linux box | itself, post-foothold | 62 local privilege-escalation checks (SUID, sudo, cron, capabilities, CVEs, credential files, …) |
| [windows-privesc](windows-privesc/) | the compromised Windows box | itself, post-foothold | Service/registry/token/credential/CVE privesc checks, plus AD context if domain-joined |
| [ad-enum](ad-enum/) | your attacker box | a Domain Controller, post-foothold | Credentialed AD enumeration — users/groups/shares, Kerberoasting, BloodHound collection, delegation, ADCS |
| [windows-credhunt](windows-credhunt/) | a Windows box you have access to | itself | Pivot-focused credential discovery — GPP, saved sessions, DPAPI blobs, a broad file inventory sweep |

A typical flow: `initial-enum` against an external IP → foothold → `linux-privesc` or
`windows-privesc` on that box → if it's domain-joined, `windows-credhunt` for anything
plantable/discoverable, then `ad-enum` from your attacker box once you have a domain
credential to push further into the AD set.

## Safety model (applies to every script here)

- **Enumeration and detection only.** No exploit execution, no `sqlmap`/Metasploit, no
  password spraying or brute-forcing of real credentials, no LSASS/in-memory credential
  dumping, no bundled mimikatz. Where a secret needs an offline step (a registry hive, a
  DPAPI blob, a captured hash), the script locates it and prints the exact command to run
  yourself — it never runs that command for you.
- Every script reports what it found with an explicit status (`FOUND`/`VULNERABLE` vs.
  `LOCATED`/`INVESTIGATE` vs. clean) rather than silently guessing — see each tool's own
  README for its exact status model.
- Built for a target you are **authorized to test**: OSCP labs/exam, HTB, or a sanctioned
  engagement. Nothing here is meant for use against a system you don't have permission to
  test.

## Each tool's companions

A few of these scripts lean on well-known third-party tools as optional companions
(placed next to the script, never required):

- **linux-privesc** vendors [les.sh](linux-privesc/les.sh)
  ([linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester) by mzet-,
  GPL) and [pspy64](linux-privesc/pspy64)
  ([pspy](https://github.com/DominicBreuker/pspy) by DominicBreuker, MIT) directly, since
  the tool actively depends on them. Check their upstream repos for the current release
  before relying on either.
- **windows-privesc** and **ad-enum** reference PowerSploit's `PowerUp.ps1`/`PowerView.ps1`,
  GhostPack's `Rubeus.exe`, Sysinternals' `accesschk.exe`, and impacket/certipy/BloodHound —
  none of these are bundled; see each tool's own README for what to install and where.

## Repo layout

Each directory is self-contained: its own script(s) and its own `README.md`. There's no
shared build step or dependency across tools — clone the whole repo or just grab the one
script you need.

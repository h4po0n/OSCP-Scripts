# windows-privesc

Single-file PowerShell enumerator for **post-foothold Windows privilege escalation**.
Runs on the compromised box, at any privilege level, not necessarily admin. The Windows
counterpart to [linux-privesc](../linux-privesc/) — **detection only**, no exploits.

## Usage

```
powershell -ExecutionPolicy Bypass -File WindowsPrivEsc.ps1 [-OutFile <path>] [-NoFileOutput] [-SkipSlow]
```

- `-OutFile <path>` — where the report is written (defaults to the current directory).
- `-NoFileOutput` — skip writing a report file; console output only.
- `-SkipSlow` — skip the heavier checks for a faster pass.

If policy blocks script execution (e.g. over Evil-WinRM), either
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` first, or load it
straight into memory with `Get-Content .\WindowsPrivEsc.ps1 -Raw | Invoke-Expression`.

## What it checks

- **A — Services:** unquoted service paths, weak service binary permissions, modifiable
  service configuration, service registry ACL/ImagePath, non-standard service accounts.
- **B — Tokens & groups:** dangerous token privileges, Potato-attack eligibility, sensitive
  group membership, local administrators, other local group membership.
- **C — Scheduled tasks** run with elevated privilege and a modifiable definition/binary.
- **D — Registry:** AlwaysInstallElevated, AutoRun/startup keys, AutoLogon credentials,
  registry-stored credentials.
- **E — Credential hunting:** stored credentials (`cmdkey`) + DPAPI blobs, GPP cPassword,
  file-based credential hunting, browser credential stores, LSASS protection/WDigest
  posture.
- **F — Filesystem:** writable PATH directories (DLL/binary hijack), writable program
  directories, startup folder abuse, sensitive file read access.
- **G — CVE quick checks:** HiveNightmare/SeriousSAM, PrintNightmare, MS17-010
  (EternalBlue), MS16-032, known-vulnerable kernel drivers.
- **H — Environment:** OS/patch level, UAC configuration, AppLocker/PowerShell language
  mode, AV status, installed apps, listening ports, network shares, mounted drives, shadow
  copies.
- **I — Context:** RPC services, Windows Search, Group Policy, and — if the box is
  domain-joined — Active Directory context (domain object/trust enumeration, ACL abuse
  paths, SPN/pre-auth account discovery for Kerberoasting/AS-REP roasting setups).

**Design rule:** a finding is only reported `VULNERABLE` when exploitability has actually
been validated (a writable path/key/binary confirmed against the full token SID set, an
enabled dangerous privilege, or a confirmed writable service DACL). Anything merely
present-but-unconfirmed is `INVESTIGATE` — this is what keeps the unquoted-service-path
check from printing hundreds of false positives on a normal host.

## Companions (optional, not bundled — place next to the script)

- **PowerUp.ps1** (PowerSploit) — richer service checks.
- **accesschk.exe** (Sysinternals) — service DACL + registry key ACL queries. Falls back to
  parsing SDDL from `sc.exe sdshow` when absent.
- **PowerView.ps1** (PowerSploit) — domain object/trust enumeration, `Find-InterestingDomainAcl`.
- **Rubeus.exe** (GhostPack) — actually requests/dumps Kerberoast and AS-REP hashes for the
  SPN/pre-auth-less accounts the AD checks find.

Every check runs natively without any of these; where a companion is present, results
layer on top for extra depth.

## Output

Console output plus a report file (`windows_privesc_unified_report.txt` by default, next
to the script, unless `-OutFile`/`-NoFileOutput` say otherwise). Ends with a summary and a
suggested next-steps attack plan built from what was actually found.

## Encoding note

This file is deliberately pure 7-bit ASCII — Windows PowerShell 5.1 misreads BOM-less
UTF-8 as the system ANSI codepage, which turns box-drawing characters into mojibake and
causes parser errors far from the real line. Don't reintroduce non-ASCII characters if
you edit it.

## Safety

Detection only. CVE checks version-detect and report "exploit available" — they never
fetch or run the exploit. No LSASS/in-memory credential access, no bundled mimikatz; where
a secret needs an offline step (a hive, a DPAPI blob), the script prints the exact command
to run yourself rather than running it. Run only against a host you're authorized to test.

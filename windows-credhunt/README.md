# windows-credhunt

Single-file PowerShell credential hunter, **pivot-focused**. Runs on a Windows box you
already have some access to (any privilege level, not necessarily admin). Finds secrets
that let you pivot to the next machine in the AD set — a different mission from
[windows-privesc](../windows-privesc/) (escalating to SYSTEM *on this box*), which is why
it's a separate script. Detection/discovery only.

## Usage

```
powershell -ExecutionPolicy Bypass -File WindowsCredHunt.ps1 [-OutFile <path>] [-NoFileOutput] [-SkipSlow]
```

- `-OutFile <path>` / `-NoFileOutput` — same report-output controls as the other scripts
  here.
- `-SkipSlow` — skips the content sweep and the full file inventory (the two heaviest
  checks). Both are safe to leave on; they're just the slowest.

If policy blocks script execution, either
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` first, or load it
straight into memory with `Get-Content .\WindowsCredHunt.ps1 -Raw | Invoke-Expression`.

## What it checks

GPP cpassword (SYSVOL, decoded inline via the published MS14-025 key), unattend/sysprep
answer files, saved RDP/WinSCP/PuTTY sessions (including stray registry values on the
parent key, not just child subkeys), `cmdkey`-stored credentials, saved WiFi profiles
(decoded), AutoLogon registry credentials, scheduled tasks with a stored password logon
type, browser credential store locations, KeePass (`.kdbx`) discovery, PowerShell history
+ misc artifacts (mRemoteNG, Sticky Notes, WSL bash history), git-credentials/cloud CLI
configs, SAM/SYSTEM/SECURITY hive location (SYSTEM only), DPAPI masterkeys/blobs, a
targeted config/script/data/backup content sweep (greps inside `.zip` natively, `.7z`
with the optional `7z.exe` companion), and a full, filtered file inventory across `C:\`
(CSV of every file outside `Windows`/`Program Files*`, since OSCP boxes often plant a
clue — a `reminders.xlsx` on a Desktop, an odd folder dropped straight into `C:\` — rather
than hiding it in a path a targeted sweep would think to check).

## Status model

- `FOUND` — a real, readable secret or directly usable artifact.
- `LOCATED` — exists and reachable, but needs an offline step (an encrypted file, a DPAPI
  blob, a hive that needs `reg save` first). The exact follow-up command is always printed.
- `SKIPPED` — the check needs a privilege level the current token doesn't have. Reported
  explicitly, never silently dropped.
- `CMD_ERROR` — the underlying tool/API call failed.

## Companion (optional, same directory as the script)

`7z.exe` — lets the content sweep grep inside `.7z` archives. Without it, `.7z` files are
still located (path reported), just not searched inside. `.zip` needs no companion
(native `System.IO.Compression` support). Every check runs natively without `7z.exe`.

## Output

Console output plus a report file (`windows_credhunt_report.txt`) and, from the file
inventory check, `file_inventory.csv` — both default to the current directory unless
`-OutFile`/`-NoFileOutput` say otherwise.

## Encoding note

This file is deliberately pure 7-bit ASCII — Windows PowerShell 5.1 misreads BOM-less
UTF-8 as the system ANSI codepage, which turns box-drawing characters into mojibake and
causes parser errors far from the real line. Don't reintroduce non-ASCII characters if
you edit it.

## Safety

No LSASS/in-memory credential access of any kind. Never bundles or invokes mimikatz (or
any tool) to decrypt/dump a credential — where a secret needs an offline step, the script
locates it and prints the exact command to run yourself, never running it for you. The
file inventory check deliberately avoids a full `C:\` walk of system/program directories
(only `Windows`/`Program Files`/`Program Files (x86)` are excluded at the top level; the
rest is a plain, non-privileged recursive listing, not a privilege-escalation probe). Run
only against a target you're authorized to test.

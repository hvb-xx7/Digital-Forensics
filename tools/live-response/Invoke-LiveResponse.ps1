<#
.SYNOPSIS
    Read-only Windows live-response collection, in order of volatility, with a hashed manifest.

.DESCRIPTION
    Collects the volatile and semi-volatile state of a suspect Windows host before it is isolated,
    rebooted or imaged. Nothing on the host is modified: every command only reads, and all output
    goes to -OutputRoot (use external media or a network share, not the suspect disk).

    Order of collection (most volatile first):
      01 Collection metadata and system clock (UTC + offset)
      02 Network: TCP connections with owning process, UDP endpoints, ARP cache, DNS cache, routes
      03 Processes: command line, parent, path, start time, SHA-256 of each executable
      04 Logged-on users and sessions
      05 Persistence: services, scheduled tasks, Run/RunOnce keys, Startup folders
      06 Accounts: local users and local Administrators members
      07 Event logs: Security, System, PowerShell and Sysmon exported as .evtx (if present)
      08 Manifest: SHA-256 of every collected file

.PARAMETER OutputRoot
    Folder that receives the collection. A sub-folder <HOST>_<UTC timestamp> is created inside it.

.PARAMETER SkipEventLogs
    Do not export event logs (faster, smaller).

.EXAMPLE
    .\Invoke-LiveResponse.ps1 -OutputRoot E:\IR
    Run from an elevated PowerShell prompt. Requires Windows PowerShell 5.1 or PowerShell 7.

.NOTES
    Author: Hichem Belguendouz
    Read-only by design. Running any tool still changes some state (memory, prefetch for powershell.exe);
    record the collection time so analysts can separate your activity from the attacker's.
    Capture memory with a dedicated tool BEFORE running this script if memory analysis is needed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputRoot,
    [switch]$SkipEventLogs
)

$ErrorActionPreference = 'Continue'
$start = (Get-Date).ToUniversalTime()
$hostName = $env:COMPUTERNAME
$out = Join-Path $OutputRoot ("{0}_{1}" -f $hostName, $start.ToString('yyyyMMddTHHmmssZ'))
New-Item -ItemType Directory -Path $out -Force | Out-Null
$log = Join-Path $out 'collection.log'

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $msg
    Add-Content -Path $log -Value $line
    Write-Host $line
}

function Save-Csv($data, [string]$name) {
    $path = Join-Path $out $name
    if ($null -eq $data) { Set-Content -Path $path -Value '' } else { $data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8 }
    Write-Log "saved $name"
}

function Invoke-Step([string]$label, [scriptblock]$action) {
    try { & $action } catch { Write-Log "ERROR in ${label}: $($_.Exception.Message)" }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Log "Live response started on $hostName by $env:USERDOMAIN\$env:USERNAME (admin: $isAdmin)"
if (-not $isAdmin) { Write-Log 'WARNING: not elevated; some process paths, tasks and logs will be missing' }

# 01 metadata and clock
Invoke-Step 'metadata' {
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        Host              = $hostName
        CollectorUser     = "$env:USERDOMAIN\$env:USERNAME"
        CollectionStartUtc = $start.ToString('o')
        LocalTime         = (Get-Date).ToString('o')
        TimeZone          = (Get-TimeZone).Id
        UtcOffset         = (Get-TimeZone).BaseUtcOffset.ToString()
        OS                = $os.Caption
        OSVersion         = $os.Version
        LastBootUtc       = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        PowerShell        = $PSVersionTable.PSVersion.ToString()
    } | ConvertTo-Json | Set-Content (Join-Path $out '01_metadata.json')
    Write-Log 'saved 01_metadata.json'
}

# 02 network (most volatile after memory)
Invoke-Step 'network' {
    $procNames = @{}
    Get-Process | ForEach-Object { $procNames[$_.Id] = $_.ProcessName }
    $tcp = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State,
        OwningProcess, @{n = 'ProcessName'; e = { $procNames[[int]$_.OwningProcess] } },
        @{n = 'CreationTimeUtc'; e = { if ($_.CreationTime) { $_.CreationTime.ToUniversalTime().ToString('o') } } }
    Save-Csv $tcp '02_net_tcp.csv'
    $udp = Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess,
        @{n = 'ProcessName'; e = { $procNames[[int]$_.OwningProcess] } }
    Save-Csv $udp '02_net_udp.csv'
    Save-Csv (Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State) '02_net_arp.csv'
    Save-Csv (Get-DnsClientCache | Select-Object Entry, Name, Type, Data, TimeToLive) '02_net_dnscache.csv'
    Save-Csv (Get-NetRoute | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric) '02_net_routes.csv'
}

# 03 processes with hashes of their executables
Invoke-Step 'processes' {
    $hashCache = @{}
    $procs = Get-CimInstance Win32_Process | ForEach-Object {
        $path = $_.ExecutablePath
        $hash = $null
        if ($path -and (Test-Path -LiteralPath $path)) {
            if (-not $hashCache.ContainsKey($path)) {
                $hashCache[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            }
            $hash = $hashCache[$path]
        }
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        [pscustomobject]@{
            ProcessId       = $_.ProcessId
            ParentProcessId = $_.ParentProcessId
            Name            = $_.Name
            ExecutablePath  = $path
            CommandLine     = $_.CommandLine
            Owner           = if ($owner -and $owner.User) { "$($owner.Domain)\$($owner.User)" } else { $null }
            CreationDateUtc = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { $null }
            SHA256          = $hash
        }
    }
    Save-Csv $procs '03_processes.csv'
}

# 04 sessions
Invoke-Step 'sessions' {
    $q = Join-Path $out '04_sessions_quser.txt'
    try { & quser.exe 2>&1 | Out-File -FilePath $q -Encoding utf8 } catch { 'quser not available' | Out-File $q }
    Save-Csv (Get-CimInstance Win32_LogonSession | Select-Object LogonId, LogonType, AuthenticationPackage,
        @{n = 'StartTimeUtc'; e = { if ($_.StartTime) { $_.StartTime.ToUniversalTime().ToString('o') } } }) '04_logon_sessions.csv'
}

# 05 persistence
Invoke-Step 'persistence' {
    Save-Csv (Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName) '05_services.csv'
    Save-Csv (Get-ScheduledTask | ForEach-Object {
            $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
            [pscustomobject]@{
                TaskPath      = $_.TaskPath
                TaskName      = $_.TaskName
                State         = $_.State
                Author        = $_.Author
                Actions       = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
                Triggers      = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ' | '
                LastRunTime   = if ($info) { $info.LastRunTime } else { $null }
            }
        }) '05_scheduled_tasks.csv'
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $runs = foreach ($k in $runKeys) {
        if (Test-Path $k) {
            $item = Get-ItemProperty -Path $k
            foreach ($p in $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
                [pscustomobject]@{ Key = $k; Name = $p.Name; Value = $p.Value }
            }
        }
    }
    Save-Csv $runs '05_run_keys.csv'
    $startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") +
        (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
    $startup = foreach ($d in $startupDirs) {
        if (Test-Path -LiteralPath $d) {
            Get-ChildItem -LiteralPath $d -File -Force | Select-Object FullName, Length,
                @{n = 'CreationTimeUtc'; e = { $_.CreationTimeUtc.ToString('o') } },
                @{n = 'LastWriteTimeUtc'; e = { $_.LastWriteTimeUtc.ToString('o') } },
                @{n = 'SHA256'; e = { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } }
        }
    }
    Save-Csv $startup '05_startup_folders.csv'
}

# 06 accounts
Invoke-Step 'accounts' {
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        Save-Csv (Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description) '06_local_users.csv'
        Save-Csv (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
            Select-Object Name, ObjectClass, PrincipalSource) '06_local_admins.csv'
    } else { Write-Log 'Get-LocalUser not available on this host' }
}

# 07 event logs
if (-not $SkipEventLogs) {
    Invoke-Step 'eventlogs' {
        $logDir = Join-Path $out '07_eventlogs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $channels = @('Security', 'System', 'Microsoft-Windows-PowerShell/Operational',
                      'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
                      'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational')
        foreach ($c in $channels) {
            $file = Join-Path $logDir (($c -replace '[/\\ ]', '_') + '.evtx')
            & wevtutil.exe epl $c $file 2>$null
            if ($LASTEXITCODE -eq 0) { Write-Log "exported $c" } else { Write-Log "skipped $c (missing or access denied)" }
        }
    }
}

# 08 manifest
$end = (Get-Date).ToUniversalTime()
Write-Log "Collection finished at $($end.ToString('o'))"
Get-ChildItem -Path $out -Recurse -File | Where-Object { $_.Name -ne 'manifest.csv' } | ForEach-Object {
    [pscustomobject]@{
        File   = $_.FullName.Substring($out.Length + 1)
        Bytes  = $_.Length
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
} | Export-Csv -Path (Join-Path $out 'manifest.csv') -NoTypeInformation -Encoding UTF8
Write-Host "`nDone. Collection: $out"
Write-Host "Record the SHA-256 of manifest.csv on your chain-of-custody form:"
(Get-FileHash -LiteralPath (Join-Path $out 'manifest.csv') -Algorithm SHA256).Hash

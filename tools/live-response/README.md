# live-response

`Invoke-LiveResponse.ps1` is a read-only Windows triage collector. It captures the volatile state of a
suspect host **before** it is isolated, rebooted or imaged, in order of volatility, and writes a SHA-256
manifest for chain of custody.

| Step | Output | Why it matters in an investigation |
| --- | --- | --- |
| 01 | `01_metadata.json` | Collector, UTC time, time zone, last boot: anchors every timestamp in the timeline |
| 02 | `02_net_*.csv` | TCP connections with owning process, UDP, ARP, DNS cache, routes: active C2 and lateral movement disappear first |
| 03 | `03_processes.csv` | Command line, parent PID, owner, start time and SHA-256 of each executable: parent/child anomalies, LOLBins, hashes to pivot on |
| 04 | `04_*` | Logged-on users and logon sessions (type, package) |
| 05 | `05_*` | Services, scheduled tasks, Run/RunOnce keys, Startup folders: the usual persistence locations |
| 06 | `06_*` | Local users and members of local Administrators: rogue accounts |
| 07 | `07_eventlogs/` | Security, System, PowerShell, Sysmon, Task Scheduler and RDP logs as `.evtx` |
| 08 | `manifest.csv` | SHA-256 of every collected file; record its own hash on the custody form |

## When to use it

- **An alert fires on a Windows host** (EDR, SIEM, user report) and you must capture what is happening *now*, before the host is isolated, rebooted or re-imaged.
- **You cannot deploy a full agent** (no Velociraptor or EDR on that host) but you can run PowerShell as administrator.
- **Scoping**: run it on the first host and on neighbours to see whether the same process, task or connection appears elsewhere.

Do not use it instead of a memory capture or a disk image. It is the quick first step, not the full acquisition.

## How to use it, step by step

1. **Prepare.** Copy the script to a clean USB drive or a share. Write down the case number, host and your name.
2. **Memory first, if needed.** Capture RAM with WinPmem or DumpIt before anything else.
3. **Run it** from an elevated PowerShell, with output on the external drive:
   `.\Invoke-LiveResponse.ps1 -OutputRoot E:\IR`
4. **Record the hash** printed at the end (the hash of `manifest.csv`) on your chain-of-custody form.
5. **Isolate the host** only after the collection is finished.
6. **Analyse** on your workstation, not on the suspect host (see the tips below). Start with network → processes → persistence.

## Commands

From an elevated PowerShell prompt, writing to external media or a share, never to the suspect disk:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Invoke-LiveResponse.ps1 -OutputRoot E:\IR
.\Invoke-LiveResponse.ps1 -OutputRoot \\forensics-share\cases\2026-001 -SkipEventLogs
```

The output folder is named `<HOST>_<UTC timestamp>`, so several hosts can be collected into the same case folder.

## Design choices

- **Read-only.** No changes to the host, no installation, no network calls.
- **Every step is isolated.** A failing step is logged in `collection.log` and the rest continues.
- **UTC everywhere**, with the local offset recorded once.
- **Memory first.** The script does not capture RAM. If memory analysis is needed, capture it with a dedicated
  tool (e.g. WinPmem, DumpIt) before running this collector.

## Analysis tips

- Sort `03_processes.csv` by `ParentProcessId` and look for Office, browsers or `wmiprvse.exe` spawning
  `powershell.exe`, `cmd.exe`, `rundll32.exe` or `mshta.exe`.
- Join `02_net_tcp.csv` to processes on `OwningProcess` and look for unexpected processes with established
  external connections.
- In `05_scheduled_tasks.csv` and `05_run_keys.csv`, look for paths in `AppData`, `ProgramData`, `Temp` or
  `Users\Public`, and encoded PowerShell.
- Load the `.evtx` files into Hayabusa or Chainsaw for a first timeline.

## Related tools

For real cases at scale, use KAPE, Velociraptor, CyLR or DFIR-ORC. This script covers the same first-response logic in one readable file and was built to understand what those tools collect and why.

## Status

Tested on: _add your Windows versions here after running it in your lab (Windows 10 / 11 / Server 2019 / 2022)._

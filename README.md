# Digital Forensics

My DFIR workbench: small tools I wrote for triage, investigation write-ups from public labs, and the
digital forensics talk I give to IT and security practitioners.

| Folder | What is inside |
| --- | --- |
| [`tools/elf-triage`](tools/elf-triage) | Static triage of Linux and IoT ELF binaries: architecture, packing, network indicators, botnet behaviour hints, optional grayscale image (from my CNN malware research) |
| [`tools/live-response`](tools/live-response) | Read-only Windows live-response collector in order of volatility, with a SHA-256 manifest for chain of custody |
| [`writeups`](writeups) | Investigations of memory, network, endpoint and disk evidence from public labs, each with a timeline, indicators and detection opportunities |
| [`talks`](talks) | Slides of my talk "Digital forensics: investigations, tools and techniques" |

## How the pieces fit

```mermaid
flowchart LR
    A[Suspect host] -->|volatile state| B[live-response]
    A -->|memory / disk image| C[Volatility, EZ Tools, Autopsy]
    D[Suspicious ELF sample] --> E[elf-triage]
    B --> F[Timeline and findings]
    C --> F
    E --> F
    F --> G[Write-up: indicators + detection]
```

## Quick start

```bash
# ELF triage (Python 3.10+)
python tools/elf-triage/elf_triage.py sample.elf
python tools/elf-triage/elf_triage.py samples/ --csv summary.csv

# Windows live response (elevated PowerShell, output to external media)
.\tools\live-response\Invoke-LiveResponse.ps1 -OutputRoot E:\IR
```

## The talk

Slides and summary of my talk "Digital forensics: investigations, tools and techniques" are in [`talks/`](talks).

## Safety

This repository contains no malware. Test files are harmless programs that only contain indicator-like strings.
Analyse real samples on an isolated machine and never execute them.

# Write-ups

Investigations I solved, written the way I would hand a case to another analyst: scenario, timeline,
evidence for each conclusion, indicators, and the detection that would have caught it earlier.
Every write-up follows [TEMPLATE.md](TEMPLATE.md).

## Index

| # | Lab | Evidence | Focus | Status |
| --- | --- | --- | --- | --- |
| 01 | | | | planned |

## Lab backlog

Public labs chosen to cover the main evidence types an L2 analyst meets:

| Evidence | Labs |
| --- | --- |
| Memory | [MemLabs](https://github.com/stuxnet999/MemLabs) (labs 1 to 6), CyberDefenders memory challenges |
| Network | [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html) exercises |
| Windows endpoint | CyberDefenders endpoint challenges, Splunk [Boss of the SOC](https://github.com/splunk/botsv3) datasets |
| Disk | NIST [CFReDS](https://cfreds.nist.gov/) images |
| Linux / IoT | ELF samples from [MalwareBazaar](https://bazaar.abuse.ch/) triaged with [elf-triage](../tools/elf-triage) in an isolated VM |

Rules I follow: no flags for active challenges, no live malware in this repository, and sample hashes only.

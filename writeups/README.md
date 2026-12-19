# Write-ups

Investigations I solved, written the way I would hand a case to another analyst: scenario, timeline,
evidence for each conclusion, indicators, and the detection that would have caught it earlier.
Every write-up follows [TEMPLATE.md](TEMPLATE.md).

## Index

| # | Lab | Evidence | Focus | Status |
| --- | --- | --- | --- | --- |
| 01 | | | | planned |

## How I work a lab

1. Read the scenario and write the questions before touching the evidence.
2. Hash the evidence files and note the tools and versions used.
3. Build the timeline first, then answer each question with the artefact that proves it.
4. Extract indicators and map each step to MITRE ATT&CK.
5. Write the detection that would have caught it (Sigma or SPL), and test it if the lab provides logs.
6. Fill in the template the same day, while the reasoning is fresh.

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

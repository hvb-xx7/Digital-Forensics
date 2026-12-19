# Talk: Digital Forensics, Investigations, Tools & Techniques

An introduction to digital forensics for IT staff, security engineers and junior analysts: what an
investigation is, how evidence is collected without destroying it, which tools are used, and how
attackers try to defeat the process.

| | |
| --- | --- |
| Speaker | Hichem Belguendouz |
| Date | September 2021 |
| Event | <!-- TODO: event or organiser --> |
| Audience | IT professionals, security engineers, students |
| Format | 31 slides, followed by Q&A |

📄 [Slides (PDF)](digital-forensics-investigations-tools-techniques.pdf)

## Agenda

1. Introduction to digital forensics
2. Who uses digital forensics
3. Volatile vs non-volatile data
4. First responder
5. Digital forensics process
6. Defeating anti-forensics techniques
7. Forensic tools (hardware and software)
8. Disk imaging
9. Memory analysis
10. Windows forensics
11. Q&A

## Content in detail

### 1. What digital forensics is

Four activities: **identify** the suspected evidence, **preserve** its integrity, **analyse** the
acquired media, and **report** the findings to stakeholders, and sometimes to a lawyer or a court.
The talk maps its fields: OS/disk, memory, network, mobile forensics and reverse engineering.

### 2. Who uses it, and for which crimes

Private forensic firms, military and law enforcement, security engineers and IT teams, universities.
Crimes are split into **internal** (espionage, intellectual-property theft, record manipulation) and
**external** (SQL injection, brute force, identity theft, phishing, trojans, denial of service).

### 3. Challenges for investigators

Speed, attacker anonymity, the volatile nature of data, evidence size and complexity, anti-forensics,
and the global origin of attacks with different laws in each country.

### 4. The investigation process

| Phase | Key points |
| --- | --- |
| Pre-investigation | Forensic lab, team and approval from the relevant authority, mission goal, securing the case |
| Investigation | Acquire, preserve and analyse; examine, document and preserve findings; results must be repeatable and reproducible |
| Post-investigation | A report the audience can understand, with adequate and acceptable evidence, compliant with local laws and standards |

### 5. Order of volatility

Collect the most volatile data first, because it is lost at shutdown:

1. CPU registers and cache
2. ARP cache, routing table, processes and memory
3. Temporary file systems
4. Disk and other storage media
5. Remote logging and monitoring data
6. Physical configuration and network topology
7. Archival media

### 6. First responder

Prepare the tool kit, secure the scene, identify potential evidence, preserve the data, and photograph
and document the scene.

### 7. Questions every investigation must answer

Was the system compromised? How, when and why? Was malware involved? Which persistence mechanisms?
Was there lateral movement inside the LAN? What is the root cause? Was sensitive data accessed or
exfiltrated?

### 8. Tools

- **Hardware:** write blocker, Faraday cage, forensic imager
- **Software:** Autopsy, SANS SIFT, Volatility, ProDiscover, Wireshark, FTK Imager

### 9. Acquisition and imaging

**Live acquisition** collects volatile data from RAM, cache and registries; **static acquisition**
collects data that survives power-off. What to image: files and folders, deleted space, OS files, boot
partition, partition table, file system, ideally a bit-by-bit copy. An image contains the data,
metadata (source device, investigator, date and time, case number) and a cryptographic hash to prove
nothing changed. It can be split across files and compressed.

### 10. Memory analysis

Memory dumping with DumpIt (alternatives: FastDump, Memoryze), then analysis for network connections,
suspicious processes and DLLs, listening services, malware, registry content, decryption keys, injected
code and hooked APIs.

### 11. Anti-forensics

| Topic | Content |
| --- | --- |
| Why it matters | Evidence becomes hard or impossible to recover, collection is limited, normal and malicious activity look alike, attackers stay stealthy |
| Methods | Encryption (storage and network), steganography, file wiping, disk destruction |
| Detection | Live forensics (OS scan, memory dump, dedicated tooling) and dead forensics (full disk image) |
| Countermeasures | Know the techniques, verify results with several tools, store data where the attacker cannot reach it, fix weaknesses in the process, follow MITRE ATT&CK, keep skills current |

### 12. Windows forensics

Key artefacts: Master File Table (MFT), alternate data streams, registry hives, Prefetch, event logs,
ThumbCache and LNK files. Goals: build a timeline of what happened before the incident, find the root
cause, collect all related artefacts and restore deleted files.

## What I would add today

Since 2021 my work moved to SOC and incident response, so a new version of this talk would add:

- Endpoint telemetry (Sysmon, EDR) as a forensic source next to disk and memory
- More Windows artefacts: Amcache, Shimcache, SRUM, UserAssist, RunMRU
- Volatility 3 instead of Volatility 2, and triage collectors such as KAPE and Velociraptor
- Cloud and identity forensics (Entra ID / Azure, AWS CloudTrail, Microsoft 365 audit logs)
- A short hands-on demo, using the tools in [`../tools`](../tools)

## Where to go next

The [tools](../tools) and [write-ups](../writeups) in this repository are the hands-on follow-up to this talk.

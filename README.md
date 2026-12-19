# Digital forensics: investigations, tools and techniques (talk)

Slides of a talk I gave introducing digital forensics to IT and security practitioners.
<!-- TODO: add where and when you gave it (event, OWASP Algiers / CSA chapter meetup, date). -->

📄 [Slides (PDF, 31 pages)](Digital%20Forensics%20Presentation.pdf)

## What it covers

| Part | Content |
| --- | --- |
| Foundations | What DF is (identify, preserve, analyse, report); its fields: disk/OS, memory, network, mobile, reverse engineering |
| The investigation | Pre-investigation, investigation and post-investigation phases; challenges (speed, anonymity, volatility, size, anti-forensics, jurisdiction) |
| Volatility | Volatile vs non-volatile data and the order of volatility |
| First responder | Tool kit, securing the scene, identifying and preserving evidence, documentation |
| Questions every investigation answers | Was the system compromised? How, when, why? Malware, persistence, lateral movement, root cause, data access, exfiltration |
| Tools | Hardware (write blocker, Faraday bag, imager) and software (Autopsy, SIFT, Volatility, FTK Imager, Wireshark) |
| Acquisition | Live vs static acquisition, what to image, what an image contains (metadata, hashes, split files, compression) |
| Memory forensics | Memory dumping (DumpIt and others) and what memory holds: connections, processes, DLLs, injected code, keys |

## Audience

IT staff and junior analysts who need a map of the discipline before hands-on work.

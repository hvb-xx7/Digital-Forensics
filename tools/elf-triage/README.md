# elf-triage

Fast static triage of Linux and IoT ELF binaries. It answers the first questions an analyst asks
about a suspicious sample, **without executing it**:

| Question | What the tool checks |
| --- | --- |
| What is it? | MD5 / SHA-1 / SHA-256, ELF class, endianness, file type, **CPU architecture** (ARM, MIPS, PowerPC, SPARC, SuperH, m68k, x86…), static or dynamic linking, stripped or not |
| Is it packed? | UPX markers, missing section headers, whole-file and per-section entropy |
| What does it contain? | Printable strings (FLOSS when installed, which also decodes obfuscated strings), IPv4 addresses, URLs, domains |
| What might it do? | Behaviour hints common in IoT botnets: busybox / wget / tftp droppers, `chmod 777`, `/proc/net/tcp` enumeration, watchdog disabling, flood commands, persistence paths |
| What does it look like? | Optional grayscale image of the first n×n bytes, the representation used in my [CommNet'22 paper](https://ieeexplore.ieee.org/document/9993956) for CNN family classification |

Why it exists: IoT malware is compiled for many architectures, so it often won't run in a standard
sandbox. Static triage still gives an analyst the architecture, the packing state and the network
indicators to pivot on within seconds.

## When to use it

- **An unknown file is found on a Linux server, router, NAS or camera** during an incident, and you need to know quickly what it is.
- **A sample arrives from a colleague, a ticket or a threat-intel feed** and you must decide whether it needs deeper analysis.
- **Many samples at once** (e.g. everything dropped in `/tmp` on several devices): folder mode gives one CSV line per file.
- **Before sandboxing**: the architecture field tells you which emulator (ARM, MIPS…) the sample needs.

Do not use it as a verdict engine. It gives leads; confirm with VirusTotal/MalwareBazaar, YARA, capa or dynamic analysis.

## How to use it, step by step

1. **Isolate.** Copy the sample to an analysis VM with no network access. Never run it.
2. **Triage.** `python elf_triage.py sample.bin`
3. **Read the report from top to bottom:**
   - *Hashes*: search the SHA-256 on VirusTotal or MalwareBazaar. Known family? You may stop here.
   - *Architecture*: tells you which devices are targeted (ARM/MIPS → routers, cameras).
   - *Packing*: UPX found → `upx -d` on a copy and triage again. High entropy without UPX → custom packer, needs dynamic analysis.
   - *Network indicators*: probable C2 servers. Block them and search for them in firewall, proxy and DNS logs.
   - *Behaviour hints*: describe what the bot is likely to do (download, persist, kill rivals, DDoS).
4. **Act.** Put the indicators into your SIEM search or blocklist, and note them in the case.
5. **Record.** Save the JSON (`--json > report.json`) with the case evidence.

## Commands

```bash
python elf_triage.py sample.elf                    # Markdown report
python elf_triage.py sample.elf --json             # JSON (for SIEM / SOAR ingestion)
python elf_triage.py samples/ --csv summary.csv    # one line per sample for a whole folder
python elf_triage.py sample.elf --image 128 --image-out sample.png
```

Requirements: Python 3.10+. Optional: `pip install pillow` for `--image`;
[FLOSS](https://github.com/mandiant/flare-floss) on the PATH for obfuscated-string recovery.

## Example output

Report for `tests/fake_bot.c`, a harmless test program that only *contains* bot-like strings:

```markdown
# ELF triage: fake_bot

| Field | Value |
| --- | --- |
| Size | 16,096 bytes |
| MD5 | `12e9691891f2221e694281e2c7a7f160` |
| SHA-1 | `b8f4f3ad0acb1f2fdd812f8cfc029c4b37e24359` |
| SHA-256 | `6bdfb773491e12a4f935de37f17bfbb84a45ee75269b3b7bc949fa6cc7b7832d` |
| Format | ELF64, little-endian, shared object / PIE |
| Architecture | **x86-64** |
| Linking | dynamic |
| Symbols | present (.symtab) |
| Entry point | `0x1060` |
| Whole-file entropy | 1.593 / 8 |

## Packing

- no packing indicators

(section table omitted)

## Network indicators (64 strings via built-in ASCII extractor)

- **IPv4:** `198.51.100.7`
- **URLs:** `http://198.51.100.7/bins/x.arm`
- **Domains:** `cnc.bad-example.xyz`

## Behaviour hints

- '/bin/busybox': busybox usage (typical of IoT droppers and self-checks)
- 'wget ': downloads payloads with wget
- 'chmod 777': makes dropped files executable
- '/proc/net/tcp': enumerates network connections (often to kill competing bots)
- '/dev/watchdog': disables the hardware watchdog to avoid reboot
- '/tmp/': writes to /tmp

```

## Tests

```bash
pip install pytest pillow
python -m pytest -q tests
```

The tests build synthetic headers for ARM, MIPS, PowerPC, SuperH, SPARC and m68k, check UPX and entropy
detection, indicator extraction and the image output, and compile the harmless test program when `gcc`
is available.

## Related tools

On real cases also use `file`, `readelf`, Detect It Easy, FLOSS, capa and YARA. This tool puts the first answers in one report and was built to understand what those tools look at.

## Limitations

- Entropy and UPX checks find common packers, not custom ones.
- Behaviour hints are string matches: leads for an analyst, not verdicts.
- Indicators are extracted from readable bytes only; encrypted configurations need dynamic analysis.

## Safety

Never execute samples. Run triage on an isolated analysis machine. This repository contains no malware.

#!/usr/bin/env python3
"""elf_triage: fast static triage of Linux / IoT ELF binaries.

Answers the first questions an analyst asks about a suspicious ELF file, without executing it:
  - What is it?        hashes, size, ELF class, endianness, CPU architecture, type, static/dynamic, stripped
  - Is it packed?      UPX markers, missing section headers, whole-file and per-section entropy
  - What does it say?  printable strings, network indicators (IPs, URLs, domains), IoT-botnet behaviour hints
  - Image view         optional grayscale image of the first n*n bytes (the representation used in my
                       CommNet'22 paper for CNN-based family classification)

Pure standard library; Pillow is only needed for --image. If FLOSS is installed it is used for strings
(it also recovers obfuscated strings); otherwise a built-in ASCII extractor is used.

Usage:
  python elf_triage.py sample.elf
  python elf_triage.py sample.elf --json
  python elf_triage.py samples/ --csv summary.csv
  python elf_triage.py sample.elf --image 128 --image-out sample.png

Never run the samples. Use an isolated analysis machine.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import math
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

MACHINES = {
    2: "SPARC", 3: "x86", 4: "Motorola 68000", 8: "MIPS", 18: "SPARC32+", 20: "PowerPC",
    21: "PowerPC64", 40: "ARM", 42: "SuperH", 43: "SPARC V9", 62: "x86-64", 94: "Xtensa",
    113: "Nios II", 183: "AArch64", 189: "MicroBlaze", 243: "RISC-V",
}
ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
PT_INTERP = 3

# Behaviour hints frequently seen in Mirai/Gafgyt-style IoT malware. A hint is a lead, not a verdict.
HINTS = {
    "/bin/busybox": "busybox usage (typical of IoT droppers and self-checks)",
    "wget ": "downloads payloads with wget",
    "tftp": "downloads payloads with tftp",
    "chmod 777": "makes dropped files executable",
    "/proc/net/tcp": "enumerates network connections (often to kill competing bots)",
    "/dev/watchdog": "disables the hardware watchdog to avoid reboot",
    "iptables": "modifies firewall rules",
    "killall": "kills processes (competition removal)",
    "/etc/rc.d": "boot persistence",
    "/etc/init.d": "boot persistence",
    "crontab": "cron persistence",
    "telnet": "telnet scanning or brute force",
    "xmhdipc": "default IoT credential list (Mirai-style brute force)",
    "admin1234": "default credential list",
    "HTTPFLOOD": "DDoS flood command",
    "UDPFLOOD": "DDoS flood command",
    "SYNFLOOD": "DDoS flood command",
    "/tmp/": "writes to /tmp",
    "LD_PRELOAD": "library preload (hooking / rootkit behaviour)",
}

RE_IPV4 = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
RE_URL = re.compile(rb"(?:https?|ftp|tftp)://[\x21-\x7e]{4,200}")
RE_DOMAIN = re.compile(rb"\b(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|info|biz|xyz|top|ru|cn|io|cc|tk|pw|su|de|fr|uk|in|br|onion)\b", re.I)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def parse_elf(data: bytes) -> dict:
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError("corrupted ELF identification bytes")
    is64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"
    if is64:
        (e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(end + "HHIQQQIHHHHHH", data, 16)
    else:
        (e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(end + "HHIIIIIHHHHHH", data, 16)

    info = {
        "class": "ELF64" if is64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "type": ELF_TYPES.get(e_type, f"unknown ({e_type})"),
        "machine": MACHINES.get(e_machine, f"unknown ({e_machine})"),
        "entry_point": hex(e_entry),
        "linking": "static",
        "section_count": e_shnum,
        "sections": [],
        "stripped": True,
        "anomalies": [],
    }

    # program headers: an interpreter means dynamic linking
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 4 > len(data):
            info["anomalies"].append("program header table runs past end of file")
            break
        if struct.unpack_from(end + "I", data, off)[0] == PT_INTERP:
            info["linking"] = "dynamic"

    # section headers
    if e_shnum == 0 or e_shoff == 0:
        info["anomalies"].append("no section headers (common after packing or deliberate stripping)")
        return info
    if e_shoff + e_shnum * e_shentsize > len(data):
        info["anomalies"].append("section header table runs past end of file (truncated or tampered)")
        return info
    fmt = end + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII")
    raw = [struct.unpack_from(fmt, data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    strtab = raw[e_shstrndx] if e_shstrndx < e_shnum else None
    for sh in raw:
        name = ""
        if strtab is not None:
            start = strtab[4] + sh[0]
            name = data[start:data.find(b"\x00", start)].decode("ascii", "replace") if start < len(data) else ""
        s_type, s_off, s_size = sh[1], sh[4], sh[5]
        body = data[s_off:s_off + s_size] if s_type != 8 else b""  # 8 = NOBITS (.bss)
        info["sections"].append({"name": name, "size": s_size, "entropy": round(entropy(body), 2)})
        if name == ".symtab":
            info["stripped"] = False
    return info


def extract_strings(path: Path, data: bytes, min_len: int = 6) -> tuple[list[str], str]:
    floss = shutil.which("floss")
    if floss:
        try:
            out = subprocess.run([floss, "-q", "-n", str(min_len), str(path)], capture_output=True,
                                 text=True, timeout=300).stdout
            return [s for s in out.splitlines() if s.strip()], "FLOSS"
        except (subprocess.SubprocessError, OSError):
            pass
    found = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [s.decode("ascii") for s in found], "built-in ASCII extractor"


def indicators(data: bytes) -> dict:
    ips = set()
    for m in RE_IPV4.findall(data):
        try:
            ip = ipaddress.ip_address(m.decode())
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip).startswith("255.")):
                ips.add(str(ip))
        except ValueError:
            continue
    urls = {m.decode("ascii", "replace").rstrip("\"'),;") for m in RE_URL.findall(data)}
    domains = {m.decode().lower() for m in RE_DOMAIN.findall(data)}
    domains -= {u.split("/")[2].split(":")[0].lower() for u in urls if "/" in u}
    return {"ipv4": sorted(ips), "urls": sorted(urls), "domains": sorted(domains)}


def behaviour_hints(strings: list[str]) -> list[str]:
    blob = "\n".join(strings)
    return [f"{k!r}: {v}" for k, v in HINTS.items() if k.lower() in blob.lower()]


def packing_assessment(data: bytes, elf: dict, file_entropy: float) -> list[str]:
    reasons = []
    if b"UPX!" in data:
        reasons.append("UPX magic 'UPX!' present")
    if any(s["name"].upper().startswith("UPX") for s in elf["sections"]):
        reasons.append("UPX section names")
    if file_entropy > 7.2:
        reasons.append(f"high whole-file entropy ({file_entropy:.2f} / 8)")
    if elf["section_count"] == 0:
        reasons.append("no section headers")
    return reasons


def save_image(data: bytes, n: int, out: Path) -> str:
    from PIL import Image  # pip install pillow
    chunk = data[:n * n]
    note = "" if len(chunk) == n * n else f" (file shorter than {n*n} bytes: zero-padded)"
    Image.frombytes("L", (n, n), chunk.ljust(n * n, b"\x00")).save(out)
    return f"{out}{note}"


def triage(path: Path, image: int | None = None, image_out: Path | None = None) -> dict:
    data = path.read_bytes()
    report = {
        "file": str(path),
        "size_bytes": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    report["elf"] = parse_elf(data)
    report["entropy"] = round(entropy(data), 3)
    report["packing_indicators"] = packing_assessment(data, report["elf"], report["entropy"])
    strings, method = extract_strings(path, data)
    report["strings_method"] = method
    report["strings_count"] = len(strings)
    report["indicators"] = indicators(data)
    report["behaviour_hints"] = behaviour_hints(strings)
    if image:
        report["image"] = save_image(data, image, image_out or path.with_suffix(f".{image}px.png"))
    return report


def to_markdown(r: dict) -> str:
    e = r["elf"]
    lines = [
        f"# ELF triage: {Path(r['file']).name}",
        "",
        "| Field | Value |", "| --- | --- |",
        f"| Size | {r['size_bytes']:,} bytes |",
        f"| MD5 | `{r['md5']}` |", f"| SHA-1 | `{r['sha1']}` |", f"| SHA-256 | `{r['sha256']}` |",
        f"| Format | {e['class']}, {e['endianness']}-endian, {e['type']} |",
        f"| Architecture | **{e['machine']}** |",
        f"| Linking | {e['linking']} |",
        f"| Symbols | {'stripped' if e['stripped'] else 'present (.symtab)'} |",
        f"| Entry point | `{e['entry_point']}` |",
        f"| Whole-file entropy | {r['entropy']} / 8 |",
        "",
        "## Packing",
        "",
    ]
    lines += [f"- {p}" for p in r["packing_indicators"]] or ["- no packing indicators"]
    if e["anomalies"]:
        lines += ["", "## Structural anomalies", ""] + [f"- {a}" for a in e["anomalies"]]
    if e["sections"]:
        lines += ["", "## Sections", "", "| Name | Size | Entropy |", "| --- | --- | --- |"]
        lines += [f"| `{s['name'] or '(none)'}` | {s['size']:,} | {s['entropy']} |" for s in e["sections"] if s["size"]]
    ind = r["indicators"]
    lines += ["", f"## Network indicators ({r['strings_count']} strings via {r['strings_method']})", ""]
    for k, label in (("ipv4", "IPv4"), ("urls", "URLs"), ("domains", "Domains")):
        lines.append(f"- **{label}:** " + (", ".join(f"`{v}`" for v in ind[k]) if ind[k] else "none"))
    lines += ["", "## Behaviour hints", ""]
    lines += [f"- {h}" for h in r["behaviour_hints"]] or ["- none"]
    if "image" in r:
        lines += ["", f"Grayscale image: `{r['image']}`"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="ELF file or a folder of samples")
    ap.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    ap.add_argument("--csv", metavar="FILE", help="folder mode: write a one-line-per-sample summary")
    ap.add_argument("--image", type=int, metavar="N", help="save an N x N grayscale image of the first N*N bytes")
    ap.add_argument("--image-out", type=Path, help="image path (single-file mode)")
    args = ap.parse_args()

    target = Path(args.target)
    files = sorted(p for p in target.rglob("*") if p.is_file()) if target.is_dir() else [target]
    reports, errors = [], 0
    for f in files:
        try:
            reports.append(triage(f, args.image, args.image_out if len(files) == 1 else None))
        except ValueError as exc:
            errors += 1
            print(f"[skip] {f}: {exc}", file=sys.stderr)

    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "sha256", "size", "arch", "class", "linking", "stripped", "entropy",
                        "packed_indicators", "ipv4", "urls", "domains", "hints"])
            for r in reports:
                w.writerow([r["file"], r["sha256"], r["size_bytes"], r["elf"]["machine"], r["elf"]["class"],
                            r["elf"]["linking"], r["elf"]["stripped"], r["entropy"], len(r["packing_indicators"]),
                            ";".join(r["indicators"]["ipv4"]), ";".join(r["indicators"]["urls"]),
                            ";".join(r["indicators"]["domains"]), len(r["behaviour_hints"])])
        print(f"{len(reports)} samples written to {args.csv} ({errors} skipped)")
    elif args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0] if reports else {}, indent=2))
    else:
        for r in reports:
            print(to_markdown(r))
    return 0 if reports else 1


if __name__ == "__main__":
    sys.exit(main())

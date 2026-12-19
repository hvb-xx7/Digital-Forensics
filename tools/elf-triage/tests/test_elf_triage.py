"""Tests for elf_triage. Run from tools/elf-triage: python -m pytest -q"""
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import elf_triage as et  # noqa: E402

HERE = Path(__file__).parent


def synthetic_elf32(machine: int, big_endian: bool, payload: bytes = b"") -> bytes:
    """Minimal 32-bit ELF header with no section headers, like many packed IoT samples."""
    end = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([1, 2 if big_endian else 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(end + "HHIIIIIHHHHHH", 2, machine, 1, 0x8000, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    return ident + header + payload


@pytest.mark.parametrize("machine,big,name", [(40, False, "ARM"), (8, True, "MIPS"), (20, True, "PowerPC"),
                                               (42, False, "SuperH"), (2, True, "SPARC"), (4, True, "Motorola 68000")])
def test_iot_architectures(tmp_path, machine, big, name):
    p = tmp_path / "s.elf"
    p.write_bytes(synthetic_elf32(machine, big))
    r = et.triage(p)
    assert r["elf"]["machine"] == name
    assert r["elf"]["class"] == "ELF32"
    assert r["elf"]["endianness"] == ("big" if big else "little")
    assert "no section headers" in r["packing_indicators"]


def test_upx_and_entropy_detected(tmp_path):
    p = tmp_path / "packed.elf"
    p.write_bytes(synthetic_elf32(40, False, b"UPX!" + os.urandom(20000)))
    r = et.triage(p)
    joined = " ".join(r["packing_indicators"])
    assert "UPX magic" in joined and "high whole-file entropy" in joined


def test_indicators_ignore_loopback(tmp_path):
    p = tmp_path / "i.elf"
    p.write_bytes(synthetic_elf32(40, False, b"\x00 127.0.0.1 203.0.113.9 http://203.0.113.9/a.sh evil.example.xyz \x00"))
    ind = et.triage(p)["indicators"]
    assert ind["ipv4"] == ["203.0.113.9"]
    assert ind["urls"] == ["http://203.0.113.9/a.sh"]
    assert "evil.example.xyz" in ind["domains"]


def test_rejects_non_elf(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hello")
    with pytest.raises(ValueError):
        et.triage(p)


@pytest.mark.skipif(not shutil.which("gcc"), reason="gcc not installed")
def test_real_binary_with_sections(tmp_path):
    out = tmp_path / "fake_bot"
    subprocess.run(["gcc", "-O0", "-o", str(out), str(HERE / "fake_bot.c")], check=True)
    r = et.triage(out)
    assert r["elf"]["sections"] and r["elf"]["stripped"] is False
    assert "198.51.100.7" in r["indicators"]["ipv4"]
    assert any("watchdog" in h for h in r["behaviour_hints"])
    md = et.to_markdown(r)
    assert "## Behaviour hints" in md and "x86-64" in md


def test_image(tmp_path):
    pytest.importorskip("PIL")
    p = tmp_path / "s.elf"
    p.write_bytes(synthetic_elf32(40, False, b"A" * 5000))
    r = et.triage(p, image=64, image_out=tmp_path / "s.png")
    from PIL import Image
    assert Image.open(tmp_path / "s.png").size == (64, 64)
    assert "zero-padded" not in r["image"]

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

rm -rf build/isofiles
mkdir -p build/isofiles/boot/grub build/iso-verify

echo "==> [1/5] Assembling Multiboot2 bootstrap & normalized exception stubs..."
nasm -f elf64 kernel/src/boot.S -o build/boot.o
nasm -f elf64 kernel/src/exceptions.S -o build/exceptions.o
nasm -f elf64 kernel/src/usercopy.S -o build/usercopy.o
nasm -f elf64 kernel/src/usermode.S -o build/usermode.o

echo "==> [2/5] Building independent no_std user ELF64 (x86_64-unknown-none, code-model=small)..."
USER_LINKER_PATH="$ROOT_DIR/user/linker.ld"
RUSTFLAGS="-C code-model=small -C relocation-model=static -C link-arg=-T$USER_LINKER_PATH -C link-arg=-z -C link-arg=max-page-size=0x1000 -C link-arg=--fatal-warnings -C link-arg=--build-id=none" \
    cargo build --manifest-path user/Cargo.toml --bin aegis-user-m2d --release --target x86_64-unknown-none
cp user/target/x86_64-unknown-none/release/aegis-user-m2d build/aegis-user-m2d.elf

if ! command -v readelf >/dev/null 2>&1; then
    echo "ERROR: readelf is required to verify the M2D-02 user ELF." >&2
    exit 1
fi

echo "==> [M2D-02] Inspecting standalone user ELF headers, program headers, relocations, and symbols..."
readelf -hW build/aegis-user-m2d.elf | tee build/readelf-user-headers.txt
readelf -lW build/aegis-user-m2d.elf | tee build/readelf-user-phdrs.txt
readelf -rW build/aegis-user-m2d.elf | tee build/readelf-user-relocs.txt
readelf -sW build/aegis-user-m2d.elf | tee build/readelf-user-symbols.txt

python3 - <<'PY'
import re
from pathlib import Path

elf_path = Path("build/aegis-user-m2d.elf")
elf = elf_path.read_bytes()
headers = Path("build/readelf-user-headers.txt").read_text(encoding="utf-8")
phdr_text = Path("build/readelf-user-phdrs.txt").read_text(encoding="utf-8")
relocs = Path("build/readelf-user-relocs.txt").read_text(encoding="utf-8").lower()
symbols = Path("build/readelf-user-symbols.txt").read_text(encoding="utf-8")

elf_type = re.search(r"^\s*Type:\s+(\S+)", headers, re.MULTILINE)
machine = re.search(r"^\s*Machine:\s+(.+)$", headers, re.MULTILINE)
entry = re.search(r"Entry point address:\s*(0x[0-9a-fA-F]+)", headers)
assert elf_type and elf_type.group(1) == "EXEC", f"Expected ET_EXEC, got {elf_type.group(1) if elf_type else 'missing'}"
assert machine and "x86-64" in machine.group(1).lower(), f"Expected EM_X86_64, got {machine.group(1) if machine else 'missing'}"
assert entry, "readelf did not report an ELF entry point"
entry_addr = int(entry.group(1), 16)
assert entry_addr == 0x00400000, f"Entry {entry_addr:#x}, expected USER_MIN_ADDR 0x400000"

segments = []
stacks = []
for line in phdr_text.splitlines():
    parts = line.split()
    if not parts or parts[0] not in ("LOAD", "GNU_STACK"):
        continue
    assert len(parts) >= 8, f"Could not parse program header: {line}"
    item = {
        "type": parts[0],
        "offset": int(parts[1], 16),
        "vaddr": int(parts[2], 16),
        "paddr": int(parts[3], 16),
        "filesz": int(parts[4], 16),
        "memsz": int(parts[5], 16),
        "flags": "".join(parts[6:-1]),
        "align": int(parts[-1], 16),
    }
    if item["type"] == "LOAD":
        segments.append(item)
    else:
        stacks.append(item)

assert len(segments) == 3, f"Expected exactly 3 PT_LOAD segments (RX, R, RW), got {len(segments)}"
assert len(stacks) == 1, f"Expected exactly one PT_GNU_STACK, got {len(stacks)}"
assert stacks[0]["flags"] == "RW", f"User stack metadata must be RW and non-executable, got {stacks[0]['flags']}"

segments.sort(key=lambda s: s["vaddr"])
expected = [
    (0x00400000, "RE"),
    (0x00401000, "R"),
    (0x00402000, "RW"),
]
actual = [(s["vaddr"], s["flags"]) for s in segments]
assert actual == expected, f"Expected page-separated RX/RO/RW PT_LOADs {expected}, got {actual}"

for s in segments:
    assert s["filesz"] > 0, f"PT_LOAD at {s['vaddr']:#x} has no file-backed bytes"
    assert s["memsz"] >= s["filesz"] and s["memsz"] > 0, f"Invalid PT_LOAD sizes: {s}"
    assert s["align"] == 0x1000, f"PT_LOAD alignment is not 4 KiB: {s}"
    assert s["offset"] % s["align"] == s["vaddr"] % s["align"], f"PT_LOAD offset/VMA incongruence: {s}"
    assert not ("W" in s["flags"] and "E" in s["flags"]), f"W^X violation: {s}"
    assert s["vaddr"] >= 0x00400000 and s["vaddr"] + s["memsz"] <= 0x400000000000, f"PT_LOAD outside user ELF window: {s}"

for i, a in enumerate(segments):
    for b in segments[i + 1:]:
        assert a["vaddr"] + a["memsz"] <= b["vaddr"], f"Overlapping user PT_LOAD byte ranges: {a} / {b}"

data = segments[2]
assert data["memsz"] > data["filesz"], "RW segment must contain a zero-fill BSS tail"

assert "no relocations" in relocs, f"User ELF contains relocations:\n{relocs}"

symbol_values = {}
for line in symbols.splitlines():
    parts = line.split()
    if len(parts) >= 8 and parts[-1] in ("_start", "_m2d_ud2_site"):
        symbol_values[parts[-1]] = int(parts[1], 16)

assert symbol_values.get("_start") == 0x00400000, f"_start symbol mismatch: {symbol_values}"
assert symbol_values.get("_m2d_ud2_site") == 0x0040000C, f"UD2 symbol must be USER_MIN_ADDR + 12: {symbol_values}"
assert symbol_values["_start"] == entry_addr, "ELF entry must name _start"

expected_probe = bytes.fromhex("48 b8 2d 00 00 00 00 50 61 ae 50 5b 0f 0b")
ud2_addr = symbol_values["_m2d_ud2_site"]
text_segment = next(s for s in segments if s["vaddr"] <= ud2_addr < s["vaddr"] + s["filesz"])
file_offset = text_segment["offset"] + (entry_addr - text_segment["vaddr"])
actual_probe = elf[file_offset:file_offset + len(expected_probe)]
assert actual_probe == expected_probe, f"Probe bytes mismatch: {actual_probe.hex(' ')}"
assert actual_probe[12:14] == bytes((0x0F, 0x0B)), "Expected UD2 opcode 0F 0B at USER_MIN_ADDR + 12"

print("==> [PASS] M2D-02 user ELF: ET_EXEC x86-64; RX/RO/RW page-separated PT_LOADs; 4 KiB alignment; non-executable GNU_STACK; W^X; BSS; zero relocations.")
print("==> [PASS] _start=0x00400000; movabs/push/pop byte sequence exact; _m2d_ud2_site=0x0040000C contains 0F 0B.")
PY

echo "==> [3/5] Compiling bare-metal Rust no_std microkernel (x86_64-unknown-none, code-model=kernel)..."
RUSTFLAGS="-C code-model=kernel" cargo build -p aegis-kernel --release --target x86_64-unknown-none

echo "==> [4/5] Linking higher-half standalone aegis-kernel.elf (strict PHDRS, zero RWX)..."
ld -z max-page-size=0x1000 --fatal-warnings -T kernel/linker.ld \
    -o build/aegis-kernel.elf \
    build/boot.o \
    build/exceptions.o \
    build/usercopy.o \
    build/usermode.o \
    target/x86_64-unknown-none/release/libaegis_kernel.a

if command -v readelf >/dev/null 2>&1; then
    echo "==> Kernel ELF Program Headers (readelf -lW):"
    readelf -lW build/aegis-kernel.elf | tee build/readelf-phdrs.txt
    echo "==> Kernel ELF Section Headers (readelf -SW):"
    readelf -SW build/aegis-kernel.elf | tee build/readelf-sections.txt
    echo "==> Kernel ELF Relocations (readelf -rW):"
    readelf -rW build/aegis-kernel.elf | tee build/readelf-relocs.txt

    if awk '$1 == "LOAD" && ($7 ~ /W/ && $7 ~ /E/ || $7 ~ /RWE/) { exit 1 }' build/readelf-phdrs.txt; then
        echo "==> [PASS] Zero RWX/WX PT_LOAD segments in kernel ELF program headers"
    else
        echo "ERROR: Found RWX/WX PT_LOAD segment in build/aegis-kernel.elf!" >&2
        exit 1
    fi

    python3 - <<'PY'
import re

secs = {}
for line in open("build/readelf-sections.txt", encoding="utf-8"):
    m = re.match(r"^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S*)", line)
    if m:
        secs[m.group(1)] = (int(m.group(2), 16), m.group(3))

expected_flags = {
    ".boot.ro": "A",
    ".boot.text": "AX",
    ".boot.data": "WA",
    ".boot.bss": "WA",
    ".text": "AX",
    ".rodata": "A",
    ".data": "WA",
    ".bss": "WA",
}
for name, want in expected_flags.items():
    assert name in secs, f"Missing expected section {name}"
    vma, flags = secs[name]
    assert flags == want, f"Section {name} flags={flags!r}, expected {want!r}"
if ".rodata.relro" in secs:
    assert secs[".rodata.relro"][1] == "A", f".rodata.relro flags={secs['.rodata.relro'][1]!r}, expected 'A'"

assert secs[".boot.ro"][0] == 0x0010_0000
assert secs[".text"][0] >= 0xFFFF_FFFF_8010_0000
assert secs[".rodata"][0] >= 0xFFFF_FFFF_8010_0000
assert secs[".data"][0] >= 0xFFFF_FFFF_8010_0000

rel = open("build/readelf-relocs.txt", encoding="utf-8").read()
assert "no relocations" in rel.lower(), f"Unexpected relocations:\n{rel}"

loads = []
for line in open("build/readelf-phdrs.txt", encoding="utf-8"):
    s = line.strip()
    if s.startswith("LOAD"):
        parts = s.split()
        flg = "R E" if (parts[6] == "R" and len(parts) > 7 and parts[7] == "E") else parts[6]
        loads.append((int(parts[2], 16), int(parts[3], 16), flg))

expected_loads = ["R", "R E", "RW", "R E", "R", "RW"]
actual_flags = [l[2] for l in loads]
assert actual_flags == expected_loads, f"PT_LOAD flags={actual_flags}, expected {expected_loads}"
for vma, lma, flg in loads[3:]:
    assert vma >= 0xFFFF_FFFF_8010_0000
    assert lma == vma - 0xFFFF_FFFF_8000_0000
print(f"==> [PASS] Verified 6 strict PT_LOAD segments {actual_flags}, exact section flags, high-half VMA/LMA, and 0 relocations")
PY
fi

if command -v grub-file >/dev/null 2>&1; then
    grub-file --is-x86-multiboot2 build/aegis-kernel.elf
    echo "==> [PASS] Verified valid Multiboot2 kernel ELF header!"
fi

echo "==> [5/5] Building bootable ISO with both named Multiboot2 modules..."
cp build/aegis-kernel.elf build/isofiles/boot/aegis-kernel.elf
cp boot/aegis-m2a-probe.txt build/isofiles/boot/aegis-m2a-probe.txt
cp build/aegis-user-m2d.elf build/isofiles/boot/aegis-user-m2d.elf
cp boot/grub/grub.cfg build/isofiles/boot/grub/grub.cfg

python3 - <<'PY'
from pathlib import Path

lines = [line.strip() for line in Path("build/isofiles/boot/grub/grub.cfg").read_text(encoding="utf-8").splitlines()]
kernel = "multiboot2 /boot/aegis-kernel.elf"
m2a = "module2 /boot/aegis-m2a-probe.txt aegis-m2a-probe"
user = "module2 /boot/aegis-user-m2d.elf aegis-user-m2d"
boot = "boot"
assert lines.count(kernel) == 1, "GRUB config must load exactly one kernel ELF"
assert lines.count(m2a) == 1, "GRUB config must retain exactly one M2-A probe module"
assert lines.count(user) == 1, "GRUB config must load exactly one named M2D-02 user ELF module"
assert lines.index(kernel) < lines.index(m2a) < lines.index(user) < lines.index(boot), "GRUB module order is invalid"
print("==> [PASS] GRUB menu loads kernel, M2-A fixture, and named aegis-user-m2d module in order.")
PY

grub-mkrescue -o build/aegis-kernel.iso build/isofiles

echo "==> Extracting ISO contents and byte-comparing every boot module..."
xorriso -osirrox on -indev build/aegis-kernel.iso \
    -extract /boot/aegis-kernel.elf build/iso-verify/aegis-kernel.elf
xorriso -osirrox on -indev build/aegis-kernel.iso \
    -extract /boot/aegis-m2a-probe.txt build/iso-verify/aegis-m2a-probe.txt
xorriso -osirrox on -indev build/aegis-kernel.iso \
    -extract /boot/aegis-user-m2d.elf build/iso-verify/aegis-user-m2d.elf
cmp build/aegis-kernel.elf build/iso-verify/aegis-kernel.elf
cmp boot/aegis-m2a-probe.txt build/iso-verify/aegis-m2a-probe.txt
cmp build/aegis-user-m2d.elf build/iso-verify/aegis-user-m2d.elf
echo "==> [PASS] ISO contains byte-identical kernel ELF, M2-A fixture, and named M2D-02 user ELF module."

sha256sum build/aegis-kernel.elf build/aegis-user-m2d.elf build/aegis-kernel.iso > build/SHA256SUMS.txt
cat build/SHA256SUMS.txt
echo "==> Standalone Aegis Kernel M2-D ISO & user ELF ready: build/aegis-kernel.iso"

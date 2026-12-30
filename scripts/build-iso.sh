#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p build/isofiles/boot/grub

echo "==> [1/4] Assembling Multiboot2 higher-half x86_64 bootstrap (kernel/src/boot.S)..."
nasm -f elf64 kernel/src/boot.S -o build/boot.o

echo "==> [2/4] Compiling bare-metal Rust no_std microkernel (x86_64-unknown-none, code-model=kernel)..."
RUSTFLAGS="-C code-model=kernel" cargo build -p aegis-kernel --release --target x86_64-unknown-none

echo "==> [3/4] Linking higher-half standalone aegis-kernel.elf (strict PHDRS, zero RWX)..."
ld -z max-page-size=0x1000 --fatal-warnings -T kernel/linker.ld \
    -o build/aegis-kernel.elf \
    build/boot.o \
    target/x86_64-unknown-none/release/libaegis_kernel.a

if command -v readelf >/dev/null 2>&1; then
    echo "==> ELF Program Headers (readelf -lW):"
    readelf -lW build/aegis-kernel.elf | tee build/readelf-phdrs.txt
    echo "==> ELF Section Headers (readelf -SW):"
    readelf -SW build/aegis-kernel.elf | tee build/readelf-sections.txt
    echo "==> ELF Relocations (readelf -rW):"
    readelf -rW build/aegis-kernel.elf | tee build/readelf-relocs.txt

    # Acceptance check 1: Zero RWX or WE PT_LOAD segments
    if awk '$1 == "LOAD" && ($7 ~ /W/ && $7 ~ /E/ || $7 ~ /RWE/) { exit 1 }' build/readelf-phdrs.txt; then
        echo "==> [PASS] Zero RWX/WX PT_LOAD segments in ELF program headers"
    else
        echo "ERROR: Found RWX/WX PT_LOAD segment in build/aegis-kernel.elf!" >&2
        exit 1
    fi

    # Acceptance check 2: Verify exact section flags (.boot.ro=A, .boot.text=AX, .text=AX, .rodata=A)
    python3 - <<'PY'
import re, sys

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

# Verify low physical bootstrap VMAs vs higher-half kernel VMAs
assert secs[".boot.ro"][0] == 0x0010_0000, f".boot.ro VMA={secs['.boot.ro'][0]:#x}"
assert secs[".text"][0] >= 0xFFFF_FFFF_8010_0000, f".text VMA={secs['.text'][0]:#x}"
assert secs[".rodata"][0] >= 0xFFFF_FFFF_8010_0000, f".rodata VMA={secs['.rodata'][0]:#x}"
assert secs[".data"][0] >= 0xFFFF_FFFF_8010_0000, f".data VMA={secs['.data'][0]:#x}"

# Verify zero dynamic relocations
rel = open("build/readelf-relocs.txt", encoding="utf-8").read()
assert "no relocations" in rel.lower(), f"Unexpected relocations in static kernel ELF:\n{rel}"

# Verify all 6 PT_LOAD segments & flags
loads = []
for line in open("build/readelf-phdrs.txt", encoding="utf-8"):
    s = line.strip()
    if s.startswith("LOAD"):
        parts = s.split()
        # Format: LOAD Offset VirtAddr PhysAddr FileSiz MemSiz Flg [E] Align
        # Flags can be 'R', 'RW', or 'R E' (two tokens!)
        if parts[6] == "R" and len(parts) > 7 and parts[7] == "E":
            flg = "R E"
        else:
            flg = parts[6]
        loads.append((int(parts[2], 16), int(parts[3], 16), flg))

expected_loads = ["R", "R E", "RW", "R E", "R", "RW"]
actual_flags = [l[2] for l in loads]
assert actual_flags == expected_loads, f"PT_LOAD flags={actual_flags}, expected {expected_loads}"
# High-half segments must have VirtAddr >= 0xFFFFFFFF80100000 and PhysAddr == VirtAddr - 0xFFFFFFFF80000000
for vma, lma, flg in loads[3:]:
    assert vma >= 0xFFFF_FFFF_8010_0000, f"High-half PT_LOAD VMA={vma:#x}"
    assert lma == vma - 0xFFFF_FFFF_8000_0000, f"High-half PT_LOAD LMA={lma:#x} != VMA-offset"
print(f"==> [PASS] Verified 6 strict PT_LOAD segments {actual_flags}, exact section flags, high-half VMA/LMA, and 0 relocations")
PY
fi

if command -v grub-file >/dev/null 2>&1; then
    grub-file --is-x86-multiboot2 build/aegis-kernel.elf
    echo "==> [PASS] Verified valid Multiboot2 ELF header!"
fi

echo "==> [4/4] Building standalone bootable aegis-kernel.iso..."
cp build/aegis-kernel.elf build/isofiles/boot/aegis-kernel.elf
cp boot/aegis-m2a-probe.txt build/isofiles/boot/aegis-m2a-probe.txt
cp boot/grub/grub.cfg build/isofiles/boot/grub/grub.cfg
grub-mkrescue -o build/aegis-kernel.iso build/isofiles

sha256sum build/aegis-kernel.elf build/aegis-kernel.iso > build/SHA256SUMS.txt
cat build/SHA256SUMS.txt
echo "==> Standalone Aegis Kernel M2-A ISO ready: build/aegis-kernel.iso"

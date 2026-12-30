#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p build/isofiles/boot/grub

echo "==> [1/4] Assembling Multiboot2 higher-half x86_64 bootstrap (kernel/src/boot.S)..."
nasm -f elf64 kernel/src/boot.S -o build/boot.o

echo "==> [2/4] Compiling bare-metal Rust no_std microkernel (x86_64-unknown-none, code-model=kernel)..."
RUSTFLAGS="-C code-model=kernel" cargo build -p aegis-kernel --release --target x86_64-unknown-none

echo "==> [3/4] Linking higher-half standalone aegis-kernel.elf..."
ld -n -T kernel/linker.ld \
    -o build/aegis-kernel.elf \
    build/boot.o \
    target/x86_64-unknown-none/release/libaegis_kernel.a

if command -v readelf >/dev/null 2>&1; then
    readelf -S build/aegis-kernel.elf
fi
if command -v grub-file >/dev/null 2>&1; then
    grub-file --is-x86-multiboot2 build/aegis-kernel.elf
    echo "==> Verified valid Multiboot2 ELF header!"
fi

echo "==> [4/4] Building standalone bootable aegis-kernel.iso..."
cp build/aegis-kernel.elf build/isofiles/boot/aegis-kernel.elf
cp boot/aegis-m2a-probe.txt build/isofiles/boot/aegis-m2a-probe.txt
cp boot/grub/grub.cfg build/isofiles/boot/grub/grub.cfg
grub-mkrescue -o build/aegis-kernel.iso build/isofiles

sha256sum build/aegis-kernel.elf build/aegis-kernel.iso > build/SHA256SUMS.txt
cat build/SHA256SUMS.txt
echo "==> Standalone Aegis Kernel M2-A ISO ready: build/aegis-kernel.iso"

#!/usr/bin/env bash
set -euo pipefail

ISO_PATH="${1:-build/aegis-kernel.iso}"
LOG_PATH="${2:-build/qemu-serial.log}"

mkdir -p "$(dirname "$LOG_PATH")"

set +e
timeout 30 qemu-system-x86_64 \
    -cpu qemu64,+smep,+smap \
    -m 128M \
    -cdrom "$ISO_PATH" \
    -display none \
    -serial stdio \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    | tee "$LOG_PATH"
RC=${PIPESTATUS[0]}
set -e

echo "==> QEMU exit code: ${RC}"
if [[ "$RC" -ne 33 ]]; then
    echo "ERROR: Expected QEMU ISA debug-exit success code 33, got ${RC}" >&2
    exit 1
fi
grep -q "SMEP=on SMAP=on FSGSBASE=off" "$LOG_PATH"
grep -q "=== AEGIS_KERNEL_M2A_PASS ===" "$LOG_PATH"
grep -q "=== AEGIS_KERNEL_M2B_PASS ===" "$LOG_PATH"
grep -q "=== AEGIS_KERNEL_M2C_PASS ===" "$LOG_PATH"
grep -q "\[PASS\] M2D-03:" "$LOG_PATH"
grep -q "\[PASS\] M2D-04:" "$LOG_PATH"
grep -q "\[PASS\] M2D-05:" "$LOG_PATH"
grep -q "\[PASS\] M2D-06:" "$LOG_PATH"
grep -q "=== AEGIS_KERNEL_M2D_PASS ===" "$LOG_PATH"
grep -q "=== AEGIS_KERNEL_QEMU_BOOT_PASS ===" "$LOG_PATH"
echo "==> Verified live Aegis Kernel M2-A + M2-B + M2-C + M2-D (genuine CPL=3) QEMU gates!"

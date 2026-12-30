//! Deterministic QEMU ISA Debug-Exit helper (iobase=0xf4).

use core::arch::asm;

const QEMU_EXIT_PORT: u16 = 0xF4;

fn write_exit(code: u32) -> ! {
    unsafe {
        asm!("out dx, eax", in("dx") QEMU_EXIT_PORT, in("eax") code, options(nomem, nostack, preserves_flags));
    }
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// Exits QEMU with status code `(0x10 << 1) | 1 = 33` (CI success).
pub fn exit_success() -> ! {
    write_exit(0x10)
}

/// Exits QEMU with status code `(0x11 << 1) | 1 = 35` (CI failure).
pub fn exit_failure() -> ! {
    write_exit(0x11)
}

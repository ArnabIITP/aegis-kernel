#![no_std]
#![no_main]

use core::arch::global_asm;

// The assembly owns the ELF entry point and the exact probe instruction layout.
global_asm!(include_str!("entry.S"));

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

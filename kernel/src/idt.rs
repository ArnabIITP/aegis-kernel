//! Bare-metal x86_64 Interrupt Descriptor Table (IDT) with live breakpoint (#BP) and syscall (int 0x80) handlers.

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicU64, Ordering};

pub static BREAKPOINT_HITS: AtomicU64 = AtomicU64::new(0);
pub static SYSCALL_HITS: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn set_handler(&mut self, handler_addr: u64, type_attr: u8) {
        self.offset_low = (handler_addr & 0xFFFF) as u16;
        self.selector = 0x08; // 64-bit Kernel Code Segment from boot.S GDT
        self.ist = 0;
        self.type_attr = type_attr;
        self.offset_mid = ((handler_addr >> 16) & 0xFFFF) as u16;
        self.offset_high = ((handler_addr >> 32) & 0xFFFF_FFFF) as u32;
        self.zero = 0;
    }
}

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::missing(); 256];

#[no_mangle]
extern "C" fn rust_breakpoint_handler() {
    BREAKPOINT_HITS.fetch_add(1, Ordering::SeqCst);
}

#[no_mangle]
extern "C" fn rust_syscall_handler() {
    SYSCALL_HITS.fetch_add(1, Ordering::SeqCst);
}

#[no_mangle]
extern "C" fn rust_fatal_exception() -> ! {
    crate::kprintln!("[AEGIS-KERNEL] FATAL CPU EXCEPTION");
    crate::qemu::exit_failure();
}

#[unsafe(naked)]
extern "C" fn isr_breakpoint() {
    naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "call rust_breakpoint_handler",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
    );
}

#[unsafe(naked)]
extern "C" fn isr_syscall() {
    naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "call rust_syscall_handler",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
    );
}

#[unsafe(naked)]
extern "C" fn isr_fatal() {
    naked_asm!("call rust_fatal_exception");
}

pub fn init() {
    unsafe {
        // 0x8E = Present | DPL=0 | 64-bit Interrupt Gate
        // 0xEE = Present | DPL=3 | 64-bit Interrupt Gate (callable from Ring 3 syscall trap)
        for i in 0..32 {
            IDT[i].set_handler(isr_fatal as *const () as u64, 0x8E);
        }
        IDT[3].set_handler(isr_breakpoint as *const () as u64, 0x8E);
        IDT[0x80].set_handler(isr_syscall as *const () as u64, 0xEE);

        let desc = IdtDescriptor {
            limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };
        asm!("lidt [{}]", in(reg) &desc, options(readonly, nostack, preserves_flags));
    }
}

pub fn trigger_breakpoint() {
    unsafe {
        asm!("int3", options(nomem, nostack));
    }
}

pub fn trigger_syscall() {
    unsafe {
        asm!("int 0x80", options(nomem, nostack));
    }
}

#![cfg_attr(not(test), no_std)]

pub mod arch_desc;
pub mod capability;
pub mod elf64;
pub mod ipc;
pub mod loader;
pub mod memory;
pub mod multiboot2;
pub mod paging;
pub mod scheduler;

//! Strict `no_std`, zero-allocation x86_64 static ELF64 validator and load planner (M2-D).
//!
//! Pure bounds-checked validation per the approved M2-D contract:
//! - Fixed-capacity load plan (`MAX_ELF_PHDRS = 32`); allocates zero physical frames.
//! - Rejects non-ELF64, big-endian, non-`ET_EXEC`, non-`EM_X86_64`, malformed tables,
//!   arithmetic overflows, non-allow-listed PHDRs, executable stacks, runtime relocation
//!   sections, `PF_W | PF_X` (`W^X`), full-modulus `p_align` mismatches, rounded 4 KiB
//!   page overlaps, out-of-range user addresses, and non-executable / out-of-bytes `e_entry`.

use aegis_abi::layout::{align_down_4k, align_up_4k, PAGE_SIZE, USER_ELF_MAX_ADDR, USER_MIN_ADDR};
use crate::paging::{PTE_NX, PTE_USER, PTE_WRITABLE};

pub const ELF64_EHDR_SIZE: usize = 64;
pub const ELF64_PHDR_SIZE: usize = 56;
pub const ELF64_SHDR_SIZE: usize = 64;
pub const MAX_ELF_PHDRS: usize = 32;

pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT_U8: u8 = 1;
pub const EV_CURRENT: u32 = 1;

pub const ET_EXEC: u16 = 2;
pub const EM_X86_64: u16 = 62;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_SHLIB: u32 = 5;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_E550;
pub const PT_GNU_STACK: u32 = 0x6474_E551;
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

pub const PF_X: u32 = 0x1;
pub const PF_W: u32 = 0x2;
pub const PF_R: u32 = 0x4;
pub const PF_KNOWN_MASK: u32 = PF_R | PF_W | PF_X;

pub const SHT_RELA: u32 = 4;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_REL: u32 = 9;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_RELR: u32 = 19;

const USER_ELF_LIMIT_EXCL: u64 = USER_ELF_MAX_ADDR + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentPerms {
    ReadOnly,
    ReadWrite,
    ReadExecute,
}

impl SegmentPerms {
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    pub const fn is_executable(self) -> bool {
        matches!(self, Self::ReadExecute)
    }

    /// Translate validated ELF segment permissions to x86_64 Ring 3 leaf PTE flags (`W^X` safe).
    pub const fn to_user_pte_flags(self) -> u64 {
        match self {
            Self::ReadOnly => PTE_USER | PTE_NX,
            Self::ReadWrite => PTE_USER | PTE_WRITABLE | PTE_NX,
            Self::ReadExecute => PTE_USER,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegmentPlan {
    pub file_offset: u64,
    pub filesz: u64,
    pub vaddr: u64,
    pub memsz: u64,
    pub page_start: u64,
    pub page_end: u64, // exclusive, 4 KiB aligned
    pub align: u64,
    pub perms: SegmentPerms,
}

impl LoadSegmentPlan {
    const fn empty() -> Self {
        Self {
            file_offset: 0,
            filesz: 0,
            vaddr: 0,
            memsz: 0,
            page_start: 0,
            page_end: 0,
            align: 0,
            perms: SegmentPerms::ReadOnly,
        }
    }

    pub const fn page_count(&self) -> u64 {
        (self.page_end - self.page_start) / PAGE_SIZE
    }

    pub const fn contains_initialized_byte(&self, addr: u64) -> bool {
        match self.vaddr.checked_add(self.filesz) {
            Some(init_end) => addr >= self.vaddr && addr < init_end,
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfLoadPlan {
    pub entry: u64,
    pub entry_segment_index: usize,
    pub total_pages: u64,
    pub phdr_count: usize,
    pub load_count: usize,
    pub loads: [LoadSegmentPlan; MAX_ELF_PHDRS],
}

impl ElfLoadPlan {
    pub fn segments(&self) -> &[LoadSegmentPlan] {
        &self.loads[..self.load_count]
    }

    pub fn entry_segment(&self) -> &LoadSegmentPlan {
        &self.loads[self.entry_segment_index]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    BufferTooSmall,
    BadMagic,
    UnsupportedClass(u8),
    UnsupportedEndianness(u8),
    UnsupportedIdentVersion(u8),
    UnsupportedType(u16),
    UnsupportedMachine(u16),
    UnsupportedVersion(u32),
    InvalidEhdrSize(u16),
    InvalidPhdrEntrySize(u16),
    InvalidPhdrCount(u16),
    PhdrTableOverflow,
    PhdrTableOutOfBounds,
    UnsupportedPhdrType(u32),
    ExecutableStackForbidden,
    UnknownSegmentFlags(u32),
    WritableAndExecutableSegment,
    UnsupportedSegmentPerms(u32),
    EmptySegment,
    FileSizeExceedsMemSize,
    SegmentFileRangeOverflow,
    SegmentFileOutOfBounds,
    SegmentVaddrOverflow,
    SegmentOutOfUserElfRange,
    InvalidAlignment(u64),
    AlignmentMismatch { offset: u64, vaddr: u64, align: u64 },
    OverlappingSegments { first_index: usize, second_index: usize },
    NoLoadSegments,
    InvalidEntryPoint,
    InvalidShdrTable,
    UnsupportedRelocationSection(u32),
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, ElfError> {
    let end = off.checked_add(2).ok_or(ElfError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(ElfError::BufferTooSmall);
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, ElfError> {
    let end = off.checked_add(4).ok_or(ElfError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(ElfError::BufferTooSmall);
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, ElfError> {
    let end = off.checked_add(8).ok_or(ElfError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(ElfError::BufferTooSmall);
    }
    Ok(u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

fn validate_section_headers(
    bytes: &[u8],
    e_shoff: u64,
    e_shentsize: u16,
    e_shnum: u16,
) -> Result<(), ElfError> {
    if e_shnum == 0 {
        if e_shoff != 0 {
            return Err(ElfError::InvalidShdrTable);
        }
        return Ok(());
    }
    if e_shentsize != ELF64_SHDR_SIZE as u16 {
        return Err(ElfError::InvalidShdrTable);
    }
    let table_bytes = (e_shnum as u64)
        .checked_mul(e_shentsize as u64)
        .ok_or(ElfError::InvalidShdrTable)?;
    let table_end = e_shoff
        .checked_add(table_bytes)
        .ok_or(ElfError::InvalidShdrTable)?;
    if e_shoff < ELF64_EHDR_SIZE as u64 || table_end > bytes.len() as u64 {
        return Err(ElfError::InvalidShdrTable);
    }
    for i in 0..(e_shnum as usize) {
        let off = (e_shoff as usize) + i * ELF64_SHDR_SIZE;
        let sh_type = read_u32_le(bytes, off + 4).map_err(|_| ElfError::InvalidShdrTable)?;
        if matches!(
            sh_type,
            SHT_RELA | SHT_DYNAMIC | SHT_REL | SHT_DYNSYM | SHT_RELR
        ) {
            return Err(ElfError::UnsupportedRelocationSection(sh_type));
        }
    }
    Ok(())
}

/// Strictly validate a static x86_64 ELF64 binary and build a fixed-capacity load plan.
/// Performs zero allocation and touches no page tables or hardware state.
pub fn validate_elf64(bytes: &[u8]) -> Result<ElfLoadPlan, ElfError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(ElfError::BufferTooSmall);
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(ElfError::BadMagic);
    }
    if bytes[4] != ELFCLASS64 {
        return Err(ElfError::UnsupportedClass(bytes[4]));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(ElfError::UnsupportedEndianness(bytes[5]));
    }
    if bytes[6] != EV_CURRENT_U8 {
        return Err(ElfError::UnsupportedIdentVersion(bytes[6]));
    }

    let e_type = read_u16_le(bytes, 16)?;
    let e_machine = read_u16_le(bytes, 18)?;
    let e_version = read_u32_le(bytes, 20)?;
    let e_entry = read_u64_le(bytes, 24)?;
    let e_phoff = read_u64_le(bytes, 32)?;
    let e_shoff = read_u64_le(bytes, 40)?;
    let e_ehsize = read_u16_le(bytes, 52)?;
    let e_phentsize = read_u16_le(bytes, 54)?;
    let e_phnum = read_u16_le(bytes, 56)?;
    let e_shentsize = read_u16_le(bytes, 58)?;
    let e_shnum = read_u16_le(bytes, 60)?;

    if e_type != ET_EXEC {
        return Err(ElfError::UnsupportedType(e_type));
    }
    if e_machine != EM_X86_64 {
        return Err(ElfError::UnsupportedMachine(e_machine));
    }
    if e_version != EV_CURRENT {
        return Err(ElfError::UnsupportedVersion(e_version));
    }
    if e_ehsize != ELF64_EHDR_SIZE as u16 {
        return Err(ElfError::InvalidEhdrSize(e_ehsize));
    }
    if e_phentsize != ELF64_PHDR_SIZE as u16 {
        return Err(ElfError::InvalidPhdrEntrySize(e_phentsize));
    }
    if !(1..=MAX_ELF_PHDRS as u16).contains(&e_phnum) {
        return Err(ElfError::InvalidPhdrCount(e_phnum));
    }

    let ph_table_bytes = (e_phnum as u64)
        .checked_mul(e_phentsize as u64)
        .ok_or(ElfError::PhdrTableOverflow)?;
    let ph_table_end = e_phoff
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::PhdrTableOverflow)?;
    let file_len = bytes.len() as u64;
    if e_phoff < ELF64_EHDR_SIZE as u64 || ph_table_end > file_len {
        return Err(ElfError::PhdrTableOutOfBounds);
    }

    validate_section_headers(bytes, e_shoff, e_shentsize, e_shnum)?;

    let mut loads = [LoadSegmentPlan::empty(); MAX_ELF_PHDRS];
    let mut load_count: usize = 0;
    let mut total_pages: u64 = 0;

    for idx in 0..(e_phnum as usize) {
        let off = (e_phoff as usize) + idx * ELF64_PHDR_SIZE;
        let p_type = read_u32_le(bytes, off)?;
        let p_flags = read_u32_le(bytes, off + 4)?;
        let p_offset = read_u64_le(bytes, off + 8)?;
        let p_vaddr = read_u64_le(bytes, off + 16)?;
        let p_filesz = read_u64_le(bytes, off + 32)?;
        let p_memsz = read_u64_le(bytes, off + 40)?;
        let p_align = read_u64_le(bytes, off + 48)?;

        match p_type {
            PT_NOTE => {
                let note_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentFileRangeOverflow)?;
                if note_end > file_len {
                    return Err(ElfError::SegmentFileOutOfBounds);
                }
            }
            PT_GNU_STACK => {
                if (p_flags & !PF_KNOWN_MASK) != 0 {
                    return Err(ElfError::UnknownSegmentFlags(p_flags));
                }
                if (p_flags & PF_X) != 0 {
                    return Err(ElfError::ExecutableStackForbidden);
                }
            }
            PT_LOAD => {
                if p_memsz == 0 {
                    return Err(ElfError::EmptySegment);
                }
                if p_filesz > p_memsz {
                    return Err(ElfError::FileSizeExceedsMemSize);
                }
                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentFileRangeOverflow)?;
                if file_end > file_len {
                    return Err(ElfError::SegmentFileOutOfBounds);
                }

                if p_align > 1 {
                    if !p_align.is_power_of_two() {
                        return Err(ElfError::InvalidAlignment(p_align));
                    }
                    if (p_offset % p_align) != (p_vaddr % p_align) {
                        return Err(ElfError::AlignmentMismatch {
                            offset: p_offset,
                            vaddr: p_vaddr,
                            align: p_align,
                        });
                    }
                }

                if (p_flags & !PF_KNOWN_MASK) != 0 {
                    return Err(ElfError::UnknownSegmentFlags(p_flags));
                }
                if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                    return Err(ElfError::WritableAndExecutableSegment);
                }
                let perms = match p_flags {
                    PF_R => SegmentPerms::ReadOnly,
                    x if x == (PF_R | PF_W) => SegmentPerms::ReadWrite,
                    x if x == (PF_R | PF_X) => SegmentPerms::ReadExecute,
                    _ => return Err(ElfError::UnsupportedSegmentPerms(p_flags)),
                };

                let vaddr_end = p_vaddr
                    .checked_add(p_memsz)
                    .ok_or(ElfError::SegmentVaddrOverflow)?;
                let page_start = align_down_4k(p_vaddr);
                let page_end = align_up_4k(vaddr_end).ok_or(ElfError::SegmentVaddrOverflow)?;

                if p_vaddr < USER_MIN_ADDR
                    || vaddr_end > USER_ELF_LIMIT_EXCL
                    || page_start < USER_MIN_ADDR
                    || page_end > USER_ELF_LIMIT_EXCL
                {
                    return Err(ElfError::SegmentOutOfUserElfRange);
                }

                let seg = LoadSegmentPlan {
                    file_offset: p_offset,
                    filesz: p_filesz,
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    page_start,
                    page_end,
                    align: p_align,
                    perms,
                };
                total_pages = total_pages
                    .checked_add(seg.page_count())
                    .ok_or(ElfError::SegmentVaddrOverflow)?;
                loads[load_count] = seg;
                load_count += 1;
            }
            _ => return Err(ElfError::UnsupportedPhdrType(p_type)),
        }
    }

    if load_count == 0 {
        return Err(ElfError::NoLoadSegments);
    }

    // Reject any pair of PT_LOAD segments whose rounded 4 KiB page ranges overlap.
    // Exact page-boundary adjacency (a.page_end == b.page_start) is permitted.
    for i in 0..load_count {
        for j in (i + 1)..load_count {
            let a = &loads[i];
            let b = &loads[j];
            if a.page_start < b.page_end && b.page_start < a.page_end {
                return Err(ElfError::OverlappingSegments {
                    first_index: i,
                    second_index: j,
                });
            }
        }
    }

    // e_entry must lie strictly inside the initialized byte range of exactly one PF_X segment.
    let mut entry_segment_index: Option<usize> = None;
    for (i, seg) in loads.iter().enumerate().take(load_count) {
        if seg.perms.is_executable() && seg.contains_initialized_byte(e_entry) {
            if entry_segment_index.is_some() {
                return Err(ElfError::InvalidEntryPoint);
            }
            entry_segment_index = Some(i);
        }
    }
    let entry_segment_index = entry_segment_index.ok_or(ElfError::InvalidEntryPoint)?;

    Ok(ElfLoadPlan {
        entry: e_entry,
        entry_segment_index,
        total_pages,
        phdr_count: e_phnum as usize,
        load_count,
        loads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_abi::layout::{KERNEL_VIRT_OFFSET, USER_RESERVED_GAP_START};
    use std::vec;
    use std::vec::Vec;

    #[derive(Clone, Copy)]
    struct RawPhdr {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_paddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    }

    impl RawPhdr {
        fn load(
            p_flags: u32,
            p_offset: u64,
            p_vaddr: u64,
            p_filesz: u64,
            p_memsz: u64,
            p_align: u64,
        ) -> Self {
            Self {
                p_type: PT_LOAD,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr: p_vaddr,
                p_filesz,
                p_memsz,
                p_align,
            }
        }

        fn write_into(&self, dst: &mut [u8]) {
            dst[0..4].copy_from_slice(&self.p_type.to_le_bytes());
            dst[4..8].copy_from_slice(&self.p_flags.to_le_bytes());
            dst[8..16].copy_from_slice(&self.p_offset.to_le_bytes());
            dst[16..24].copy_from_slice(&self.p_vaddr.to_le_bytes());
            dst[24..32].copy_from_slice(&self.p_paddr.to_le_bytes());
            dst[32..40].copy_from_slice(&self.p_filesz.to_le_bytes());
            dst[40..48].copy_from_slice(&self.p_memsz.to_le_bytes());
            dst[48..56].copy_from_slice(&self.p_align.to_le_bytes());
        }
    }

    fn build_elf(entry: u64, phdrs: &[RawPhdr], file_len: usize) -> Vec<u8> {
        let min_len = ELF64_EHDR_SIZE + phdrs.len() * ELF64_PHDR_SIZE;
        let mut buf = vec![0u8; file_len.max(min_len)];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = EV_CURRENT_U8;
        buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[20..24].copy_from_slice(&EV_CURRENT.to_le_bytes());
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        buf[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
        buf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (i, p) in phdrs.iter().enumerate() {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            p.write_into(&mut buf[off..off + ELF64_PHDR_SIZE]);
        }
        buf
    }

    fn minimal_valid_elf() -> Vec<u8> {
        let rx = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x40, 0x40, 0x1000);
        let ro = RawPhdr::load(PF_R, 0x2000, 0x0040_1000, 0x20, 0x20, 0x1000);
        let rw = RawPhdr::load(PF_R | PF_W, 0x3000, 0x0040_2000, 0x10, 0x1200, 0x1000);
        let note = RawPhdr {
            p_type: PT_NOTE,
            p_flags: PF_R,
            p_offset: 0x1040,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 16,
            p_align: 4,
        };
        let gnu_stack = RawPhdr {
            p_type: PT_GNU_STACK,
            p_flags: PF_R | PF_W,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 16,
        };
        build_elf(0x0040_0000, &[rx, ro, rw, note, gnu_stack], 0x4000)
    }

    #[test]
    fn m2d01_accepts_valid_elf_and_computes_exact_load_plan() {
        let elf = minimal_valid_elf();
        let plan = validate_elf64(&elf).expect("valid static ELF64 must be accepted");
        assert_eq!(plan.entry, 0x0040_0000);
        assert_eq!(plan.entry_segment_index, 0);
        assert_eq!(plan.phdr_count, 5);
        assert_eq!(plan.load_count, 3);
        assert_eq!(plan.total_pages, 4); // 1 (RX) + 1 (RO) + 2 (RW 0x1200 -> 2 pages)

        let segs = plan.segments();
        assert_eq!(segs[0].perms, SegmentPerms::ReadExecute);
        assert_eq!(segs[0].perms.to_user_pte_flags(), PTE_USER);
        assert_eq!(segs[1].perms, SegmentPerms::ReadOnly);
        assert_eq!(segs[1].perms.to_user_pte_flags(), PTE_USER | PTE_NX);
        assert_eq!(segs[2].perms, SegmentPerms::ReadWrite);
        assert_eq!(
            segs[2].perms.to_user_pte_flags(),
            PTE_USER | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(segs[2].page_start, 0x0040_2000);
        assert_eq!(segs[2].page_end, 0x0040_4000);
    }

    #[test]
    fn m2d01_rejects_bad_elf_headers() {
        assert_eq!(validate_elf64(&[0u8; 63]), Err(ElfError::BufferTooSmall));

        let mut e = minimal_valid_elf();
        e[0] = 0x00;
        assert_eq!(validate_elf64(&e), Err(ElfError::BadMagic));

        let mut e = minimal_valid_elf();
        e[4] = 1; // ELF32
        assert_eq!(validate_elf64(&e), Err(ElfError::UnsupportedClass(1)));

        let mut e = minimal_valid_elf();
        e[5] = 2; // big-endian
        assert_eq!(validate_elf64(&e), Err(ElfError::UnsupportedEndianness(2)));

        let mut e = minimal_valid_elf();
        e[6] = 2; // bad ident version
        assert_eq!(
            validate_elf64(&e),
            Err(ElfError::UnsupportedIdentVersion(2))
        );

        let mut e = minimal_valid_elf();
        e[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        assert_eq!(validate_elf64(&e), Err(ElfError::UnsupportedType(3)));

        let mut e = minimal_valid_elf();
        e[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        assert_eq!(validate_elf64(&e), Err(ElfError::UnsupportedMachine(183)));

        let mut e = minimal_valid_elf();
        e[20..24].copy_from_slice(&2u32.to_le_bytes()); // e_version != 1
        assert_eq!(validate_elf64(&e), Err(ElfError::UnsupportedVersion(2)));

        let mut e = minimal_valid_elf();
        e[52..54].copy_from_slice(&60u16.to_le_bytes()); // e_ehsize != 64
        assert_eq!(validate_elf64(&e), Err(ElfError::InvalidEhdrSize(60)));
    }

    #[test]
    fn m2d01_validates_phdr_table_counts_sizes_and_bounds() {
        // Exact upper bound: 32 valid PHDR entries must pass
        let mut phdrs_32 = Vec::new();
        for i in 0..MAX_ELF_PHDRS {
            let flags = if i == 0 { PF_R | PF_X } else { PF_R };
            let off = 0x1000 + (i as u64) * 0x1000;
            let va = 0x0040_0000 + (i as u64) * 0x1000;
            phdrs_32.push(RawPhdr::load(flags, off, va, 0x20, 0x20, 0x1000));
        }
        let elf_32 = build_elf(0x0040_0000, &phdrs_32, 0x25000);
        let plan_32 = validate_elf64(&elf_32).expect("32 PHDRs must be accepted");
        assert_eq!(plan_32.load_count, 32);

        // 0 PHDRs rejected
        let mut e = minimal_valid_elf();
        e[56..58].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(validate_elf64(&e), Err(ElfError::InvalidPhdrCount(0)));

        // 33 PHDRs rejected
        let mut e = minimal_valid_elf();
        e[56..58].copy_from_slice(&33u16.to_le_bytes());
        assert_eq!(validate_elf64(&e), Err(ElfError::InvalidPhdrCount(33)));

        // Wrong e_phentsize
        let mut e = minimal_valid_elf();
        e[54..56].copy_from_slice(&52u16.to_le_bytes());
        assert_eq!(validate_elf64(&e), Err(ElfError::InvalidPhdrEntrySize(52)));

        // Arithmetic overflow in e_phoff + e_phnum * e_phentsize
        let mut e = minimal_valid_elf();
        e[32..40].copy_from_slice(&(u64::MAX - 16).to_le_bytes());
        assert_eq!(validate_elf64(&e), Err(ElfError::PhdrTableOverflow));

        // e_phoff inside ELF header
        let mut e = minimal_valid_elf();
        e[32..40].copy_from_slice(&32u64.to_le_bytes());
        assert_eq!(validate_elf64(&e), Err(ElfError::PhdrTableOutOfBounds));

        // PHDR table extends beyond EOF
        let mut e = minimal_valid_elf();
        e.truncate(ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE);
        assert_eq!(validate_elf64(&e), Err(ElfError::PhdrTableOutOfBounds));
    }

    #[test]
    fn m2d01_validates_segment_file_bounds_and_sizes() {
        // Pure BSS RW segment (filesz == 0, memsz > 0) alongside RX segment is valid
        let rx = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x20, 0x20, 0x1000);
        let bss = RawPhdr::load(PF_R | PF_W, 0x2000, 0x0040_1000, 0, 0x2000, 0x1000);
        let elf = build_elf(0x0040_0000, &[rx, bss], 0x2000);
        assert!(validate_elf64(&elf).is_ok());

        // Zero memsz rejected
        let bad_zero = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0, 0, 0x1000);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[bad_zero], 0x2000)),
            Err(ElfError::EmptySegment)
        );

        // filesz > memsz rejected
        let bad_sz = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x100, 0x80, 0x1000);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[bad_sz], 0x2000)),
            Err(ElfError::FileSizeExceedsMemSize)
        );

        // p_offset + p_filesz overflow
        let bad_ovf = RawPhdr::load(PF_R | PF_X, u64::MAX - 8, 0x0040_0000, 0x20, 0x20, 1);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[bad_ovf], 0x2000)),
            Err(ElfError::SegmentFileRangeOverflow)
        );

        // Segment end beyond EOF
        let bad_eof = RawPhdr::load(PF_R | PF_X, 0x1F00, 0x0040_0000, 0x200, 0x200, 1);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[bad_eof], 0x2000)),
            Err(ElfError::SegmentFileOutOfBounds)
        );
    }

    #[test]
    fn m2d01_enforces_alignment_and_full_modulus_congruence() {
        // p_align == 0 and p_align == 1 accepted even when offset/vaddr differ mod 4096
        let a0 = RawPhdr::load(PF_R | PF_X, 0x123, 0x0040_0000, 0x20, 0x20, 0);
        assert!(validate_elf64(&build_elf(0x0040_0000, &[a0], 0x2000)).is_ok());

        let a1 = RawPhdr::load(PF_R | PF_X, 0x123, 0x0040_0000, 0x20, 0x20, 1);
        assert!(validate_elf64(&build_elf(0x0040_0000, &[a1], 0x2000)).is_ok());

        // Congruent 2 MiB power-of-two alignment accepted:
        // 0x1040 % 0x20_0000 == 0x1040 and 0x0040_1040 % 0x20_0000 == 0x1040
        let a2m_ok = RawPhdr::load(
            PF_R | PF_X,
            0x1040,
            0x0040_1040,
            0x20,
            0x20,
            0x0020_0000,
        );
        assert!(validate_elf64(&build_elf(0x0040_1040, &[a2m_ok], 0x2000)).is_ok());

        // Non-power-of-two alignment rejected
        for bad_align in [3u64, 4095, 6144] {
            let seg = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x20, 0x20, bad_align);
            assert_eq!(
                validate_elf64(&build_elf(0x0040_0000, &[seg], 0x2000)),
                Err(ElfError::InvalidAlignment(bad_align))
            );
        }

        // CRITICAL M2D-01 TEST:
        // p_offset (0x1000) and p_vaddr (0x0040_2000) have MATCHING low 12 bits (both 0x000),
        // but DIFFER modulo p_align = 0x20_0000 (0x1000 != 0x2000). Must be rejected!
        let subtle_mismatch = RawPhdr::load(
            PF_R | PF_X,
            0x1000,
            0x0040_2000,
            0x20,
            0x20,
            0x0020_0000,
        );
        assert_eq!(
            validate_elf64(&build_elf(0x0040_2000, &[subtle_mismatch], 0x2000)),
            Err(ElfError::AlignmentMismatch {
                offset: 0x1000,
                vaddr: 0x0040_2000,
                align: 0x0020_0000,
            })
        );
    }

    #[test]
    fn m2d01_enforces_wx_and_strict_permission_bits() {
        // RWX rejected
        let rwx = RawPhdr::load(
            PF_R | PF_W | PF_X,
            0x1000,
            0x0040_0000,
            0x20,
            0x20,
            0x1000,
        );
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[rwx], 0x2000)),
            Err(ElfError::WritableAndExecutableSegment)
        );

        // WX rejected
        let wx = RawPhdr::load(PF_W | PF_X, 0x1000, 0x0040_0000, 0x20, 0x20, 0x1000);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[wx], 0x2000)),
            Err(ElfError::WritableAndExecutableSegment)
        );

        // Unknown permission bit rejected
        let unk = RawPhdr::load(
            PF_R | PF_X | 0x8,
            0x1000,
            0x0040_0000,
            0x20,
            0x20,
            0x1000,
        );
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[unk], 0x2000)),
            Err(ElfError::UnknownSegmentFlags(PF_R | PF_X | 0x8))
        );

        // Empty / write-only / execute-only rejected
        for flags in [0u32, PF_W, PF_X] {
            let seg = RawPhdr::load(flags, 0x1000, 0x0040_0000, 0x20, 0x20, 0x1000);
            assert_eq!(
                validate_elf64(&build_elf(0x0040_0000, &[seg], 0x2000)),
                Err(ElfError::UnsupportedSegmentPerms(flags))
            );
        }
    }

    #[test]
    fn m2d01_rejects_rounded_page_overlaps_but_allows_exact_adjacency() {
        // Exact 4 KiB page-boundary adjacency (even out of virtual-address order) must pass
        let seg_hi = RawPhdr::load(PF_R | PF_W, 0x2000, 0x0040_1000, 0x100, 0x100, 0x1000);
        let seg_lo = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x1000, 0x1000, 0x1000);
        assert!(validate_elf64(&build_elf(0x0040_0000, &[seg_hi, seg_lo], 0x3000)).is_ok());

        // CRITICAL M2D-01 TEST:
        // Byte-disjoint segments [0x40_0000..0x40_0100) and [0x40_0200..0x40_0300)
        // share the same rounded 4 KiB page [0x40_0000..0x40_1000). Must fail!
        let a = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x100, 0x100, 0x1000);
        let b = RawPhdr::load(PF_R | PF_W, 0x1200, 0x0040_0200, 0x100, 0x100, 0x1000);
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[a, b], 0x2000)),
            Err(ElfError::OverlappingSegments {
                first_index: 0,
                second_index: 1,
            })
        );
    }

    #[test]
    fn m2d01_enforces_user_elf_address_bounds() {
        // Exact upper valid boundary: ends at USER_ELF_MAX_ADDR + 1 (0x4000_0000_0000)
        let top_va = USER_RESERVED_GAP_START - PAGE_SIZE;
        let top_ok = RawPhdr::load(PF_R | PF_X, 0x1000, top_va, 0x40, PAGE_SIZE, 0x1000);
        assert!(validate_elf64(&build_elf(top_va, &[top_ok], 0x2000)).is_ok());

        // Below USER_MIN_ADDR (inside null guard)
        let low = RawPhdr::load(
            PF_R | PF_X,
            0x1000,
            USER_MIN_ADDR - PAGE_SIZE,
            0x40,
            0x40,
            0x1000,
        );
        assert_eq!(
            validate_elf64(&build_elf(USER_MIN_ADDR - PAGE_SIZE, &[low], 0x2000)),
            Err(ElfError::SegmentOutOfUserElfRange)
        );

        // Crossing into USER_RESERVED_GAP_START
        let cross_gap = RawPhdr::load(PF_R | PF_X, 0x1000, top_va, 0x40, PAGE_SIZE + 1, 0x1000);
        assert_eq!(
            validate_elf64(&build_elf(top_va, &[cross_gap], 0x2000)),
            Err(ElfError::SegmentOutOfUserElfRange)
        );

        // Kernel higher-half address
        let kern = RawPhdr::load(
            PF_R | PF_X,
            0x1000,
            KERNEL_VIRT_OFFSET + 0x10_0000,
            0x40,
            0x40,
            0x1000,
        );
        assert_eq!(
            validate_elf64(&build_elf(KERNEL_VIRT_OFFSET + 0x10_0000, &[kern], 0x2000)),
            Err(ElfError::SegmentOutOfUserElfRange)
        );

        // p_vaddr + p_memsz arithmetic overflow
        let ovf = RawPhdr::load(PF_R | PF_X, 0x1000, u64::MAX - 0x10, 0x20, 0x40, 1);
        assert_eq!(
            validate_elf64(&build_elf(u64::MAX - 0x10, &[ovf], 0x2000)),
            Err(ElfError::SegmentVaddrOverflow)
        );
    }

    #[test]
    fn m2d01_enforces_entry_point_strictly_inside_rx_bytes() {
        let rx = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x40, 0x80, 0x1000);
        let ro = RawPhdr::load(PF_R, 0x2000, 0x0040_1000, 0x40, 0x40, 0x1000);
        let rw = RawPhdr::load(PF_R | PF_W, 0x3000, 0x0040_2000, 0x40, 0x40, 0x1000);

        // Strictly inside RX initialized bytes succeeds
        assert!(validate_elf64(&build_elf(0x0040_000C, &[rx, ro, rw], 0x4000)).is_ok());

        // Inside RO segment rejected
        assert_eq!(
            validate_elf64(&build_elf(0x0040_1000, &[rx, ro, rw], 0x4000)),
            Err(ElfError::InvalidEntryPoint)
        );
        // Inside RW segment rejected
        assert_eq!(
            validate_elf64(&build_elf(0x0040_2000, &[rx, ro, rw], 0x4000)),
            Err(ElfError::InvalidEntryPoint)
        );
        // At exact initialized end / BSS tail of RX segment rejected
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0040, &[rx, ro, rw], 0x4000)),
            Err(ElfError::InvalidEntryPoint)
        );
        // At exact memsz end rejected
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0080, &[rx, ro, rw], 0x4000)),
            Err(ElfError::InvalidEntryPoint)
        );
        // Only inside rounded 4 KiB page padding rejected
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0F00, &[rx, ro, rw], 0x4000)),
            Err(ElfError::InvalidEntryPoint)
        );
    }

    #[test]
    fn m2d01_rejects_unsupported_phdrs_exec_stack_and_relocation_sections() {
        let rx = RawPhdr::load(PF_R | PF_X, 0x1000, 0x0040_0000, 0x40, 0x40, 0x1000);

        for bad_type in [
            PT_NULL,
            PT_DYNAMIC,
            PT_INTERP,
            PT_SHLIB,
            PT_PHDR,
            PT_TLS,
            PT_GNU_RELRO,
            PT_GNU_EH_FRAME,
            0x1234_5678,
        ] {
            let bad = RawPhdr {
                p_type: bad_type,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 8,
            };
            assert_eq!(
                validate_elf64(&build_elf(0x0040_0000, &[rx, bad], 0x2000)),
                Err(ElfError::UnsupportedPhdrType(bad_type))
            );
        }

        // Executable PT_GNU_STACK rejected
        let exec_stack = RawPhdr {
            p_type: PT_GNU_STACK,
            p_flags: PF_R | PF_W | PF_X,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 16,
        };
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[rx, exec_stack], 0x2000)),
            Err(ElfError::ExecutableStackForbidden)
        );

        // No PT_LOAD segments rejected
        let only_note = RawPhdr {
            p_type: PT_NOTE,
            p_flags: PF_R,
            p_offset: 0x100,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 16,
            p_align: 4,
        };
        assert_eq!(
            validate_elf64(&build_elf(0x0040_0000, &[only_note], 0x2000)),
            Err(ElfError::NoLoadSegments)
        );

        // Runtime relocation / dynamic section headers rejected when present
        for bad_sht in [SHT_RELA, SHT_REL, SHT_RELR, SHT_DYNAMIC, SHT_DYNSYM] {
            let mut elf = build_elf(0x0040_0000, &[rx], 0x2200);
            let shoff = 0x2000u64;
            elf[40..48].copy_from_slice(&shoff.to_le_bytes());
            elf[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
            elf[60..62].copy_from_slice(&1u16.to_le_bytes());
            elf[0x2004..0x2008].copy_from_slice(&bad_sht.to_le_bytes());
            assert_eq!(
                validate_elf64(&elf),
                Err(ElfError::UnsupportedRelocationSection(bad_sht))
            );
        }
    }
}

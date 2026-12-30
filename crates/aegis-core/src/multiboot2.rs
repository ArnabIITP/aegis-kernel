//! Strict Multiboot2 Boot Information Parser (M2-A, M2_SPEC v0.2.2 Section 2.1).
//! Validates total_size, alignment, tag bounds, variable entry_size >= 24, entry_version == 0,
//! module boundaries, and u64 arithmetic overflow.

pub const MULTIBOOT2_MAGIC: u64 = 0x36D7_6289;
pub const MAX_MB2_TOTAL_SIZE: usize = 16 * 1024 * 1024; // 16 MiB upper safety bound
pub const MAX_MMAP_ENTRIES: usize = 128;
pub const MAX_MODULES: usize = 16;

pub const MMAP_TYPE_AVAILABLE: u32 = 1;

const TAG_END: u32 = 0;
const TAG_MODULE: u32 = 3;
const TAG_MMAP: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mb2Error {
    BufferTooSmall,
    InvalidTotalSize,
    NonZeroReserved,
    TruncatedTag,
    MissingEndTag,
    InvalidEndTag,
    InvalidMmapTag,
    InvalidMmapEntrySize,
    UnsupportedMmapVersion,
    AddressOverflow,
    TooManyMmapEntries,
    InvalidModuleTag,
    ModuleOutsideRam,
    TooManyModules,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryMapEntry {
    pub base: u64,
    pub end: u64, // exclusive, verified not to overflow u64
    pub entry_type: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootModule {
    pub start: u64,
    pub end: u64, // exclusive, start <= end
    pub cmdline_len: usize,
    pub cmdline: [u8; 64],
}

impl BootModule {
    const fn empty() -> Self {
        Self {
            start: 0,
            end: 0,
            cmdline_len: 0,
            cmdline: [0u8; 64],
        }
    }

    pub fn cmdline_bytes(&self) -> &[u8] {
        &self.cmdline[..self.cmdline_len]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInfo {
    pub total_size: usize,
    pub mmap_count: usize,
    pub mmap: [MemoryMapEntry; MAX_MMAP_ENTRIES],
    pub module_count: usize,
    pub modules: [BootModule; MAX_MODULES],
}

impl BootInfo {
    pub fn mmap_entries(&self) -> &[MemoryMapEntry] {
        &self.mmap[..self.mmap_count]
    }

    pub fn modules(&self) -> &[BootModule] {
        &self.modules[..self.module_count]
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Mb2Error> {
    let end = off.checked_add(4).ok_or(Mb2Error::TruncatedTag)?;
    if end > buf.len() {
        return Err(Mb2Error::TruncatedTag);
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, Mb2Error> {
    let end = off.checked_add(8).ok_or(Mb2Error::TruncatedTag)?;
    if end > buf.len() {
        return Err(Mb2Error::TruncatedTag);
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

/// Validate the 8-byte Multiboot2 header and return `total_size`.
pub fn validate_header(header_bytes: &[u8]) -> Result<usize, Mb2Error> {
    if header_bytes.len() < 8 {
        return Err(Mb2Error::BufferTooSmall);
    }
    let total_size = read_u32_le(header_bytes, 0)? as usize;
    let reserved = read_u32_le(header_bytes, 4)?;
    if reserved != 0 {
        return Err(Mb2Error::NonZeroReserved);
    }
    if total_size < 8 || !total_size.is_multiple_of(8) || total_size > MAX_MB2_TOTAL_SIZE {
        return Err(Mb2Error::InvalidTotalSize);
    }
    Ok(total_size)
}

/// Parse a complete Multiboot2 information buffer with full bounds and overflow validation.
pub fn parse_multiboot2(buf: &[u8]) -> Result<BootInfo, Mb2Error> {
    let total_size = validate_header(buf)?;
    if total_size > buf.len() {
        return Err(Mb2Error::BufferTooSmall);
    }

    let mut info = BootInfo {
        total_size,
        mmap_count: 0,
        mmap: [MemoryMapEntry {
            base: 0,
            end: 0,
            entry_type: 0,
        }; MAX_MMAP_ENTRIES],
        module_count: 0,
        modules: [BootModule::empty(); MAX_MODULES],
    };

    let mut offset: usize = 8;
    let mut saw_end = false;

    while offset < total_size {
        if offset.checked_add(8).is_none_or(|e| e > total_size) {
            return Err(Mb2Error::TruncatedTag);
        }
        let tag_type = read_u32_le(buf, offset)?;
        let tag_size = read_u32_le(buf, offset + 4)? as usize;
        if tag_size < 8 {
            return Err(Mb2Error::TruncatedTag);
        }
        let tag_end = offset.checked_add(tag_size).ok_or(Mb2Error::TruncatedTag)?;
        if tag_end > total_size {
            return Err(Mb2Error::TruncatedTag);
        }

        if tag_type == TAG_END {
            if tag_size != 8 {
                return Err(Mb2Error::InvalidEndTag);
            }
            saw_end = true;
            break;
        }

        if tag_type == TAG_MMAP {
            if tag_size < 16 {
                return Err(Mb2Error::InvalidMmapTag);
            }
            let entry_size = read_u32_le(buf, offset + 8)? as usize;
            let entry_version = read_u32_le(buf, offset + 12)?;
            if entry_size < 24 {
                return Err(Mb2Error::InvalidMmapEntrySize);
            }
            if entry_version != 0 {
                return Err(Mb2Error::UnsupportedMmapVersion);
            }
            let mut e_off = offset + 16;
            while e_off < tag_end {
                let next_e = e_off.checked_add(entry_size).ok_or(Mb2Error::InvalidMmapTag)?;
                if next_e > tag_end {
                    return Err(Mb2Error::InvalidMmapTag);
                }
                let base = read_u64_le(buf, e_off)?;
                let len = read_u64_le(buf, e_off + 8)?;
                let etype = read_u32_le(buf, e_off + 16)?;
                let end = base.checked_add(len).ok_or(Mb2Error::AddressOverflow)?;
                if len > 0 {
                    if info.mmap_count >= MAX_MMAP_ENTRIES {
                        return Err(Mb2Error::TooManyMmapEntries);
                    }
                    info.mmap[info.mmap_count] = MemoryMapEntry {
                        base,
                        end,
                        entry_type: etype,
                    };
                    info.mmap_count += 1;
                }
                e_off = next_e;
            }
        } else if tag_type == TAG_MODULE {
            if tag_size < 16 {
                return Err(Mb2Error::InvalidModuleTag);
            }
            let mod_start = read_u32_le(buf, offset + 8)? as u64;
            let mod_end = read_u32_le(buf, offset + 12)? as u64;
            if mod_start > mod_end {
                return Err(Mb2Error::InvalidModuleTag);
            }
            if info.module_count >= MAX_MODULES {
                return Err(Mb2Error::TooManyModules);
            }
            let mut m = BootModule {
                start: mod_start,
                end: mod_end,
                cmdline_len: 0,
                cmdline: [0u8; 64],
            };
            let raw_cmd = &buf[offset + 16..tag_end];
            let mut clen = 0usize;
            for &b in raw_cmd {
                if b == 0 || clen >= m.cmdline.len() {
                    break;
                }
                m.cmdline[clen] = b;
                clen += 1;
            }
            m.cmdline_len = clen;
            info.modules[info.module_count] = m;
            info.module_count += 1;
        }

        let aligned = tag_size
            .checked_add(7)
            .ok_or(Mb2Error::TruncatedTag)?
            & !7;
        offset = offset.checked_add(aligned).ok_or(Mb2Error::TruncatedTag)?;
    }

    if !saw_end {
        return Err(Mb2Error::MissingEndTag);
    }

    // Validate every module resides inside discovered available physical RAM (when an mmap is present).
    if info.mmap_count > 0 {
        for m in info.modules() {
            if m.start == m.end {
                continue;
            }
            let covered = info
                .mmap_entries()
                .iter()
                .any(|e| e.entry_type == MMAP_TYPE_AVAILABLE && m.start >= e.base && m.end <= e.end);
            if !covered {
                return Err(Mb2Error::ModuleOutsideRam);
            }
        }
    }

    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    fn push_u64(v: &mut Vec<u8>, x: u64) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    fn pad8(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(8) {
            v.push(0);
        }
    }

    fn finalize_mb2(body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        let total = (8 + body.len()) as u32;
        push_u32(&mut out, total);
        push_u32(&mut out, 0);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parses_variable_entry_size_mmap_and_module() {
        let mut body = Vec::new();
        // Mmap tag with non-default entry_size = 32 (24 standard + 8 extra padding)
        let entry_size = 32u32;
        let mmap_size = 16 + 2 * entry_size;
        push_u32(&mut body, TAG_MMAP);
        push_u32(&mut body, mmap_size);
        push_u32(&mut body, entry_size);
        push_u32(&mut body, 0); // version
        // Entry 0: 1 MiB .. 128 MiB available
        push_u64(&mut body, 0x0010_0000);
        push_u64(&mut body, 0x07F0_0000);
        push_u32(&mut body, MMAP_TYPE_AVAILABLE);
        push_u32(&mut body, 0);
        push_u64(&mut body, 0xDEAD_BEEF); // extra 8 bytes in stride
        // Entry 1: reserved firmware hole
        push_u64(&mut body, 0x0800_0000);
        push_u64(&mut body, 0x0010_0000);
        push_u32(&mut body, 2);
        push_u32(&mut body, 0);
        push_u64(&mut body, 0);
        pad8(&mut body);

        // Module tag inside available RAM
        let cmd = b"aegis-probe\0";
        let mod_size = (16 + cmd.len()) as u32;
        push_u32(&mut body, TAG_MODULE);
        push_u32(&mut body, mod_size);
        push_u32(&mut body, 0x0040_0000);
        push_u32(&mut body, 0x0040_1000);
        body.extend_from_slice(cmd);
        pad8(&mut body);

        // End tag
        push_u32(&mut body, TAG_END);
        push_u32(&mut body, 8);

        let buf = finalize_mb2(body);
        let parsed = parse_multiboot2(&buf).unwrap();
        assert_eq!(parsed.mmap_count, 2);
        assert_eq!(parsed.mmap_entries()[0].base, 0x0010_0000);
        assert_eq!(parsed.mmap_entries()[0].end, 0x0800_0000);
        assert_eq!(parsed.module_count, 1);
        assert_eq!(parsed.modules()[0].start, 0x0040_0000);
        assert_eq!(parsed.modules()[0].cmdline_bytes(), b"aegis-probe");
    }

    #[test]
    fn rejects_malformed_headers_overflows_and_bad_modules() {
        // Non-zero reserved
        assert_eq!(parse_multiboot2(&[8, 0, 0, 0, 1, 0, 0, 0]), Err(Mb2Error::NonZeroReserved));
        // Unaligned total_size
        assert_eq!(parse_multiboot2(&[12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Err(Mb2Error::InvalidTotalSize));
        // Missing end tag
        assert_eq!(parse_multiboot2(&[8, 0, 0, 0, 0, 0, 0, 0]), Err(Mb2Error::MissingEndTag));

        // Entry size < 24
        let mut b1 = Vec::new();
        push_u32(&mut b1, TAG_MMAP);
        push_u32(&mut b1, 32);
        push_u32(&mut b1, 16); // invalid entry_size
        push_u32(&mut b1, 0);
        b1.extend_from_slice(&[0u8; 16]);
        push_u32(&mut b1, TAG_END);
        push_u32(&mut b1, 8);
        assert_eq!(parse_multiboot2(&finalize_mb2(b1)), Err(Mb2Error::InvalidMmapEntrySize));

        // Unsupported version
        let mut b2 = Vec::new();
        push_u32(&mut b2, TAG_MMAP);
        push_u32(&mut b2, 40);
        push_u32(&mut b2, 24);
        push_u32(&mut b2, 1); // version != 0
        b2.extend_from_slice(&[0u8; 24]);
        push_u32(&mut b2, TAG_END);
        push_u32(&mut b2, 8);
        assert_eq!(parse_multiboot2(&finalize_mb2(b2)), Err(Mb2Error::UnsupportedMmapVersion));

        // Base + length u64 overflow
        let mut b3 = Vec::new();
        push_u32(&mut b3, TAG_MMAP);
        push_u32(&mut b3, 40);
        push_u32(&mut b3, 24);
        push_u32(&mut b3, 0);
        push_u64(&mut b3, u64::MAX - 0x100);
        push_u64(&mut b3, 0x2000);
        push_u32(&mut b3, 1);
        push_u32(&mut b3, 0);
        push_u32(&mut b3, TAG_END);
        push_u32(&mut b3, 8);
        assert_eq!(parse_multiboot2(&finalize_mb2(b3)), Err(Mb2Error::AddressOverflow));

        // Module with mod_start > mod_end
        let mut b4 = Vec::new();
        push_u32(&mut b4, TAG_MODULE);
        push_u32(&mut b4, 16);
        push_u32(&mut b4, 0x5000);
        push_u32(&mut b4, 0x4000);
        push_u32(&mut b4, TAG_END);
        push_u32(&mut b4, 8);
        assert_eq!(parse_multiboot2(&finalize_mb2(b4)), Err(Mb2Error::InvalidModuleTag));

        // Module outside available RAM
        let mut b5 = Vec::new();
        push_u32(&mut b5, TAG_MMAP);
        push_u32(&mut b5, 40);
        push_u32(&mut b5, 24);
        push_u32(&mut b5, 0);
        push_u64(&mut b5, 0x0010_0000);
        push_u64(&mut b5, 0x0010_0000);
        push_u32(&mut b5, 1);
        push_u32(&mut b5, 0);
        push_u32(&mut b5, TAG_MODULE);
        push_u32(&mut b5, 16);
        push_u32(&mut b5, 0x0050_0000);
        push_u32(&mut b5, 0x0050_2000);
        push_u32(&mut b5, TAG_END);
        push_u32(&mut b5, 8);
        assert_eq!(parse_multiboot2(&finalize_mb2(b5)), Err(Mb2Error::ModuleOutsideRam));
    }
}

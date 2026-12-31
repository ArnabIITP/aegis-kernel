//! Complete M2_SPEC v0.2.2 Section 6 errno vocabulary shared by kernel helpers and Ring 3 ABI.

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    EPERM = 1,
    ENOENT = 2,
    EAGAIN = 11,
    ENOMEM = 12,
    EACCES = 13,
    EFAULT = 14,
    EINVAL = 22,
    EMSGSIZE = 90,
}

impl Errno {
    /// Linux-compatible negative return value used by the documented Aegis ABI (`rax < 0`).
    pub const fn negative(self) -> i64 {
        -(self as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::Errno;

    #[test]
    fn m2e01_errno_values_match_m2_spec_section_6() {
        assert_eq!(Errno::EPERM.negative(), -1);
        assert_eq!(Errno::ENOENT.negative(), -2);
        assert_eq!(Errno::EAGAIN.negative(), -11);
        assert_eq!(Errno::ENOMEM.negative(), -12);
        assert_eq!(Errno::EACCES.negative(), -13);
        assert_eq!(Errno::EFAULT.negative(), -14);
        assert_eq!(Errno::EINVAL.negative(), -22);
        assert_eq!(Errno::EMSGSIZE.negative(), -90);
    }
}

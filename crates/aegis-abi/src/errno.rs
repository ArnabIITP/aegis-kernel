//! Minimal errno vocabulary shared by kernel helpers and the user ABI.
//! M2-C uses EFAULT/EINVAL for fault-safe user-memory operations; syscall dispatch remains M2-E.

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    EFAULT = 14,
    EINVAL = 22,
}

impl Errno {
    /// Linux-compatible negative return value used by the documented Aegis ABI.
    pub const fn negative(self) -> i64 {
        -(self as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::Errno;

    #[test]
    fn user_copy_errno_values_match_m2_spec() {
        assert_eq!(Errno::EFAULT.negative(), -14);
        assert_eq!(Errno::EINVAL.negative(), -22);
    }
}

//! Platform-specific sandboxing after initialization.
//! - FreeBSD: Capsicum capability mode
//! - Linux: `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, Landlock ABI v1+
//!   execution/write confinement (when supported by the kernel), and a
//!   `seccomp-bpf` filter blocking high-risk syscalls on x86_64/aarch64
//! - macOS and others: no sandbox mechanism implemented

use std::path::PathBuf;

/// Enter the platform sandbox with no extra writable filesystem paths.
/// Call this after all ports are bound and files are opened.
#[cfg_attr(not(test), allow(dead_code))]
pub fn enter_sandbox() -> anyhow::Result<()> {
    enter_sandbox_with_writable_paths(&[])
}

/// Enter the platform sandbox, allowing filesystem writes only under
/// `writable_paths` on platforms that enforce path-based confinement (Linux
/// Landlock). Call this after all ports are bound and privileges are dropped.
pub fn enter_sandbox_with_writable_paths(writable_paths: &[PathBuf]) -> anyhow::Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        let _ = writable_paths;
        enter_capsicum()?;
    }

    #[cfg(target_os = "linux")]
    {
        apply_linux_hardening(writable_paths)?;
    }

    #[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
    {
        let _ = writable_paths;
        tracing::warn!("No sandbox available for this platform");
    }

    Ok(())
}

/// FreeBSD Capsicum capability mode.
/// Once entered, the process cannot open new files, create new sockets,
/// or access the filesystem. Only pre-opened file descriptors can be used.
#[cfg(target_os = "freebsd")]
fn enter_capsicum() -> anyhow::Result<()> {
    // cap_enter() puts the process into capability mode
    let ret = unsafe { libc::cap_enter() };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("Failed to enter Capsicum capability mode: {}", err);
    }
    tracing::info!("Entered Capsicum capability mode");
    Ok(())
}

/// Linux security hardening.
/// Applies `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, and (on kernels >= 5.13)
/// a Landlock ABI v1+ ruleset that denies `execve` and all filesystem
/// writes/deletes/node-creation outside `writable_paths`. Reads remain
/// permitted so `SIGHUP` certificate/zone/RPZ reloads and CA bundle reads keep
/// working without restarting the server.
#[cfg(target_os = "linux")]
fn apply_linux_hardening(writable_paths: &[PathBuf]) -> anyhow::Result<()> {
    use nix::sys::prctl;

    // PR_SET_NO_NEW_PRIVS prevents the process (and children) from gaining
    // new privileges. It is also a mandatory kernel prerequisite for
    // unprivileged Landlock and seccomp filters.
    prctl::set_no_new_privs()
        .map_err(|e| anyhow::anyhow!("Failed to set PR_SET_NO_NEW_PRIVS: {}", e))?;

    // PR_SET_DUMPABLE=0 prevents ptrace attachment and core dumps,
    // which could leak sensitive data (TLS keys, cached records).
    if let Err(e) = prctl::set_dumpable(false) {
        tracing::warn!("Failed to set PR_SET_DUMPABLE=0: {}", e);
    }

    match apply_linux_landlock(writable_paths) {
        Ok(Some(abi)) => {
            tracing::info!(
                landlock_abi = abi,
                writable_path_count = writable_paths.len(),
                "Linux security: NO_NEW_PRIVS + non-dumpable + Landlock write/exec confinement enabled"
            );
        }
        Ok(None) => {
            tracing::info!(
                "Linux security: NO_NEW_PRIVS + non-dumpable enabled (Landlock unavailable on this kernel)"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "Linux Landlock confinement could not be applied; keeping NO_NEW_PRIVS + non-dumpable");
        }
    }

    match apply_linux_seccomp() {
        Ok(true) => {
            tracing::info!("Linux security: seccomp-bpf syscall filter enabled");
        }
        Ok(false) => {
            tracing::info!("Linux security: seccomp-bpf filter skipped on this architecture");
        }
        Err(e) => {
            tracing::warn!(error = %e, "Linux seccomp-bpf filter could not be applied; keeping NO_NEW_PRIVS + non-dumpable + Landlock");
        }
    }
    Ok(())
}

/// Kernel ABI constants for Linux Landlock v1 (Linux >= 5.13).
#[cfg(target_os = "linux")]
mod landlock {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub const CREATE_RULESET_VERSION: u32 = 1 << 0;
    pub const RULE_PATH_BENEATH: u32 = 1;

    pub const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    pub const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    pub const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    pub const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    pub const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    pub const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    pub const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    pub const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    pub const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    pub const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    pub const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    pub const HANDLED_WRITE_AND_EXEC: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;

    #[repr(C)]
    pub struct RulesetAttr {
        pub handled_access_fs: u64,
    }

    #[repr(C, packed)]
    pub struct PathBeneathAttr {
        pub allowed_access: u64,
        pub parent_fd: i32,
    }

    pub fn abi_version() -> Option<i64> {
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                CREATE_RULESET_VERSION,
            )
        };
        if abi < 1 { None } else { Some(abi) }
    }

    pub fn allow_write_beneath(ruleset_fd: i32, path: &Path) -> anyhow::Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("Landlock path contains NUL byte: {}", path.display()))?;
        let parent_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if parent_fd < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("open({}) for Landlock failed: {err}", path.display());
        }
        let attr = PathBeneathAttr {
            allowed_access: HANDLED_WRITE_AND_EXEC & !ACCESS_FS_EXECUTE,
            parent_fd,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(parent_fd) };
        if ret < 0 {
            anyhow::bail!("landlock_add_rule({}) failed: {err}", path.display());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_landlock(writable_paths: &[PathBuf]) -> anyhow::Result<Option<i64>> {
    let Some(abi) = landlock::abi_version() else {
        return Ok(None);
    };

    let attr = landlock::RulesetAttr {
        handled_access_fs: landlock::HANDLED_WRITE_AND_EXEC,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const landlock::RulesetAttr,
            std::mem::size_of::<landlock::RulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        anyhow::bail!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let ruleset_fd = ruleset_fd as i32;

    let result = (|| -> anyhow::Result<()> {
        for path in writable_paths {
            landlock::allow_write_beneath(ruleset_fd, path)?;
        }
        let ret = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
        if ret < 0 {
            anyhow::bail!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    })();

    unsafe { libc::close(ruleset_fd) };
    result?;
    Ok(Some(abi))
}

/// Apply a zero-dependency `seccomp-bpf` denylist blocking high-risk syscalls
/// (`execve`, `ptrace`, module loading, mounts, `bpf`, namespace escape, etc.)
/// after initialization and privilege drop. Returns `Ok(true)` when installed,
/// `Ok(false)` on unsupported architectures.
#[cfg(target_os = "linux")]
fn apply_linux_seccomp() -> anyhow::Result<bool> {
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Ok(false);
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const EPERM: u32 = libc::EPERM as u32;

        // BPF opcodes (linux/bpf_common.h)
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;

        // Offsets into struct seccomp_data
        const OFFSET_NR: u32 = 0;
        const OFFSET_ARCH: u32 = 4;

        #[repr(C)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }

        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        let stmt = |code: u16, k: u32| SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |code: u16, k: u32, jt: u8, jf: u8| SockFilter { code, jt, jf, k };

        let denied_syscalls: &[libc::c_long] = &[
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_personality,
        ];

        // Program layout:
        //   0: ld [arch]
        //   1: jeq AUDIT_ARCH, +1, +0
        //   2: ret ALLOW (foreign arch should not crash via ABI mismatch)
        //   3: ld [nr]
        //   4..4+N: jeq syscall_nr, +(N - i), +0
        //   4+N: ret ALLOW
        //   5+N: ret ERRNO(EPERM)
        let n = denied_syscalls.len();
        let mut filter = Vec::with_capacity(6 + n);
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
        for (i, &nr) in denied_syscalls.iter().enumerate() {
            let jump_to_deny = (n - i) as u8;
            filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, jump_to_deny, 0));
        }
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));

        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let ret = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
                0,
                0,
            )
        };
        if ret != 0 {
            anyhow::bail!(
                "prctl(PR_SET_SECCOMP) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_does_not_panic() {
        // Just verify the function doesn't panic on the test platform
        let _ = enter_sandbox();
    }
}

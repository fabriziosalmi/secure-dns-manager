//! Platform-specific sandboxing after initialization.
//! - FreeBSD: Capsicum capability mode
//! - Linux: `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, and Landlock ABI v1+
//!   execution/write confinement (when supported by the kernel)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_does_not_panic() {
        // Just verify the function doesn't panic on the test platform
        let _ = enter_sandbox();
    }
}

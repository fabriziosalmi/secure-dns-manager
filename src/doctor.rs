//! `rdns doctor` — one-shot self-diagnostic command (modeled after `proxxx`).
//!
//! Validates config, TLS file readability & permissions, zone directory,
//! DNSSEC key-encryption posture, sandbox/metrics security posture,
//! encrypted upstream configuration, and optional IXFR journal directory.
//! Never prints secrets or token values.

use crate::config::{AuthSource, Config, ServerMode};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: &'static str,
    pub status: CheckStatus,
    pub message: String,
}

pub fn run(config_path: &Path, json: bool) -> anyhow::Result<i32> {
    let mut checks = Vec::new();

    let cfg = match Config::load(config_path) {
        Ok(cfg) => {
            checks.push(CheckResult {
                name: "config",
                status: CheckStatus::Ok,
                message: format!("{} parsed and validated", config_path.display()),
            });
            cfg
        }
        Err(e) => {
            checks.push(CheckResult {
                name: "config",
                status: CheckStatus::Fail,
                message: format!("{}: {e}", config_path.display()),
            });
            return emit(&checks, json);
        }
    };

    evaluate_checks(&cfg, &mut checks);
    emit(&checks, json)
}

fn evaluate_checks(cfg: &Config, checks: &mut Vec<CheckResult>) {
    // 1. Authoritative zone directory (zone-files source).
    if matches!(
        cfg.server.mode,
        ServerMode::Authoritative | ServerMode::Both
    ) && cfg.authoritative.source == AuthSource::ZoneFiles
    {
        let dir = &cfg.authoritative.directory;
        if dir.is_dir() {
            checks.push(CheckResult {
                name: "zone_directory",
                status: CheckStatus::Ok,
                message: format!("{} exists", dir.display()),
            });
        } else {
            checks.push(CheckResult {
                name: "zone_directory",
                status: CheckStatus::Fail,
                message: format!("{} does not exist or is not a directory", dir.display()),
            });
        }
    }

    // 2. TLS certificate & key files across DoT / DoH / DoQ listeners.
    let mut check_tls_pair = |label: &'static str, cert: &Path, key: &Path| {
        if !cert.is_file() {
            checks.push(CheckResult {
                name: label,
                status: CheckStatus::Fail,
                message: format!("certificate file missing: {}", cert.display()),
            });
            return;
        }
        if !key.is_file() {
            checks.push(CheckResult {
                name: label,
                status: CheckStatus::Fail,
                message: format!("private key file missing: {}", key.display()),
            });
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(key)
                && (meta.permissions().mode() & 0o007) != 0
            {
                checks.push(CheckResult {
                    name: label,
                    status: CheckStatus::Warn,
                    message: format!(
                        "private key {} is world-accessible (mode {:o})",
                        key.display(),
                        meta.permissions().mode() & 0o777
                    ),
                });
                return;
            }
        }
        checks.push(CheckResult {
            name: label,
            status: CheckStatus::Ok,
            message: format!("cert & key present ({})", cert.display()),
        });
    };

    if let Some(ref tls) = cfg.listeners.tls {
        check_tls_pair("listener_tls", &tls.cert, &tls.key);
    }
    if let Some(ref doh) = cfg.listeners.doh {
        check_tls_pair("listener_doh", &doh.cert, &doh.key);
    }
    if let Some(ref doq) = cfg.listeners.doq {
        check_tls_pair("listener_doq", &doq.cert, &doq.key);
    }

    // 3. Resolver encrypted upstream posture.
    if matches!(cfg.server.mode, ServerMode::Resolver | ServerMode::Both) {
        let doq = cfg.resolver.doq_forwarders.len();
        let doh = cfg.resolver.doh_forwarders.len();
        let dot = cfg.resolver.dot_forwarders.len();
        let plain = cfg.resolver.forwarders.len();
        if doq + doh + dot > 0 {
            checks.push(CheckResult {
                name: "upstreams",
                status: CheckStatus::Ok,
                message: format!(
                    "encrypted global forwarders configured (doq={doq}, doh={doh}, dot={dot})"
                ),
            });
        } else if plain > 0 {
            checks.push(CheckResult {
                name: "upstreams",
                status: CheckStatus::Warn,
                message: format!("using {plain} plain UDP/TCP forwarder(s) without DoQ/DoH/DoT"),
            });
        } else {
            checks.push(CheckResult {
                name: "upstreams",
                status: CheckStatus::Ok,
                message: "iterative resolution via root hints".to_string(),
            });
        }
    }

    // 4. DNSSEC key-encryption-at-rest posture.
    if cfg.authoritative.dnssec.enabled {
        let has_kek =
            std::env::var_os("RDNS_DNSSEC_KEY_ENCRYPTION_KEY").is_some_and(|v| !v.is_empty());
        checks.push(CheckResult {
            name: "dnssec_key_encryption",
            status: if has_kek {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            message: if has_kek {
                "RDNS_DNSSEC_KEY_ENCRYPTION_KEY is set".to_string()
            } else {
                "online DNSSEC signing enabled without RDNS_DNSSEC_KEY_ENCRYPTION_KEY (keys stored unencrypted)".to_string()
            },
        });
    }

    // 5. Security posture (sandbox & metrics).
    checks.push(CheckResult {
        name: "sandbox",
        status: if cfg.security.sandbox {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        message: if cfg.security.sandbox {
            "platform sandbox enabled".to_string()
        } else {
            "security.sandbox is disabled".to_string()
        },
    });
    if cfg.metrics.enabled && cfg.metrics.allow_unauthenticated_network {
        checks.push(CheckResult {
            name: "metrics_exposure",
            status: CheckStatus::Warn,
            message: format!(
                "metrics.allow_unauthenticated_network = true on {}",
                cfg.metrics.address
            ),
        });
    }

    // 6. Optional persistent IXFR journal path.
    if let Some(ref journal_path) = cfg.authoritative.transfer.ixfr_journal_file {
        let parent_ok = journal_path
            .parent()
            .is_none_or(|p| p.as_os_str().is_empty() || p.is_dir());
        checks.push(CheckResult {
            name: "ixfr_journal",
            status: if parent_ok {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            message: if parent_ok {
                format!("journal path ready: {}", journal_path.display())
            } else {
                format!(
                    "journal parent directory does not yet exist: {}",
                    journal_path.display()
                )
            },
        });
    }

    // 7. RFC 7871 ECS status.
    checks.push(CheckResult {
        name: "edns_client_subnet",
        status: CheckStatus::Ok,
        message: if cfg.edns.ecs_enabled {
            format!(
                "enabled (v4=/{}, v6=/{})",
                cfg.edns.ecs_ipv4_prefix_len, cfg.edns.ecs_ipv6_prefix_len
            )
        } else {
            "disabled (privacy-first default)".to_string()
        },
    });
}

fn emit(checks: &[CheckResult], json: bool) -> anyhow::Result<i32> {
    let has_fail = checks.iter().any(|c| c.status == CheckStatus::Fail);
    let has_warn = checks.iter().any(|c| c.status == CheckStatus::Warn);
    if json {
        let out = serde_json::json!({
            "ok": !has_fail,
            "warnings": has_warn,
            "checks": checks,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        for c in checks {
            let tag = match c.status {
                CheckStatus::Ok => "OK  ",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            println!("[{tag}] {:22} {}", c.name, c.message);
        }
    }
    Ok(if has_fail { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_reports_missing_config_as_fail() {
        let code = run(Path::new("/nonexistent/rdns-doctor-missing.toml"), false).unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn doctor_evaluates_valid_resolver_config_ok() {
        let cfg: Config = toml::from_str(
            r#"
[server]
mode = "resolver"
[resolver]
dnssec = true
[[resolver.doq_forwarders]]
address = "9.9.9.9:853"
server_name = "dns.quad9.net"
"#,
        )
        .unwrap();
        let mut checks = Vec::new();
        evaluate_checks(&cfg, &mut checks);
        assert!(checks.iter().all(|c| c.status != CheckStatus::Fail));
        assert!(
            checks
                .iter()
                .any(|c| c.name == "upstreams" && c.status == CheckStatus::Ok)
        );
        assert!(
            checks
                .iter()
                .any(|c| c.name == "sandbox" && c.status == CheckStatus::Ok)
        );
    }
}

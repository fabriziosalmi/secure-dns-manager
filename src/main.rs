#[cfg(feature = "postgres")]
mod api;
mod auth;
mod cache;
mod config;
mod control;
mod dnssec;
mod doctor;
mod fasthash;
mod init;
mod listener;
mod metrics;
mod protocol;
mod resolver;
mod rpz;
mod runtime;
mod security;
mod server;
#[cfg(unix)]
mod single_instance;
mod telemetry;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::info;

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a starter, validated rdns.toml configuration
    Init {
        /// Starter profile to generate
        #[arg(long, value_enum, default_value_t = init::InitProfile::Homelab)]
        profile: init::InitProfile,
        /// Output path for the generated configuration file
        #[arg(short, long, default_value = "rdns.toml")]
        out: PathBuf,
        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
        /// Run the interactive setup wizard
        #[arg(long)]
        interactive: bool,
    },
    /// Run one-shot self-diagnostics against a configuration file
    Doctor {
        /// Path to configuration file
        #[arg(short, long, default_value = "/etc/rdns/rdns.toml")]
        config: PathBuf,
        /// Output diagnostics as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Parser, Debug)]
#[command(name = "rdns", version, about = "High-performance DNS server")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/rdns/rdns.toml")]
    config: PathBuf,

    /// Validate config and exit
    #[arg(long)]
    check_config: bool,

    /// Print effective resolved configuration as JSON (with secrets redacted) and exit
    #[arg(long)]
    print_config: bool,

    /// Run pending database migrations and exit
    #[arg(long)]
    migrate_only: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.command {
        Some(Command::Init {
            profile,
            out,
            force,
            interactive,
        }) => return init::run(profile, &out, force, interactive),
        Some(Command::Doctor { config, json }) => {
            let code = doctor::run(&config, json)?;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        None => {}
    }

    if args.migrate_only {
        #[cfg(feature = "postgres")]
        {
            let url = std::env::var("RDNS_MIGRATE_DATABASE_URL").map_err(|_| {
                anyhow::anyhow!(
                    "RDNS_MIGRATE_DATABASE_URL is not set; specify connection URL for migrations"
                )
            })?;
            crate::auth::database::run_migrations(&url).await?;
            println!("Database migrations applied successfully");
            return Ok(());
        }
        #[cfg(not(feature = "postgres"))]
        {
            anyhow::bail!("rdns was compiled without postgres support");
        }
    }

    let cfg = config::Config::load(&args.config)?;

    if args.check_config {
        println!("Configuration OK");
        return Ok(());
    }

    if args.print_config {
        println!("{}", cfg.effective_config_json());
        return Ok(());
    }

    // Refuse to start when another instance actually holds the lock; warn
    // and continue when the lockfile path isn't writable, so existing
    // appliances that haven't yet upgraded their rc.d don't get bricked.
    #[cfg(unix)]
    let _instance_lock =
        match single_instance::acquire_with_fallback("rdns", cfg.server.pidfile.parent()) {
            Ok(lock) => Some(lock),
            Err(single_instance::InstanceLockError::AlreadyRunning(pid)) => {
                eprintln!("rdns: another instance is already running (pid {pid})");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("rdns: warning: singleton lock unavailable: {e} (continuing)");
                None
            }
        };

    // Hold guard for process lifetime — drops only on shutdown, which
    // flushes the async log drain thread. Never discard or shadow.
    let _log_guard = config::init_logging(&cfg.logging);
    listener::set_query_log_enabled(cfg.logging.query_log);
    listener::set_query_log_redact(cfg.logging.query_log_redact);
    if cfg.logging.query_log
        && let Some(ref path) = cfg.logging.query_log_file
    {
        let file = config::open_access_controlled_query_log(path).map_err(|e| {
            anyhow::anyhow!(
                "Failed to open access-controlled query log {}: {e}",
                path.display()
            )
        })?;
        listener::set_query_log_file(file);
    }
    listener::set_query_timeout_ms(cfg.resolver.query_timeout_ms);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        git_sha = option_env!("RDNS_GIT_SHA").unwrap_or("unknown"),
        mode = ?cfg.server.mode,
        "rDNS starting"
    );

    server::run(cfg).await
}

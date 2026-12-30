use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::{EnvFilter, prelude::*};

use joons_gateway::admin::{AdminCommand, run_admin};
use joons_gateway::error::GatewayError;
use joons_gateway::http::serve_http;
use joons_gateway::server::{GatewayRuntime, serve_stdio};
use joons_gateway::{MODULE, REVISION};

#[derive(Parser)]
#[command(name = "joons-gateway", version = REVISION, about = MODULE)]
struct Cli {
    /// Path to gateway TOML configuration file.
    #[arg(long, global = true, default_value = "config/gateway.example.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP gateway over stdio (JOONS 3.0 standard transport).
    Serve,
    /// Run the Streamable HTTP MCP gateway and async approval endpoints.
    ServeHttp {
        /// Local socket address to bind (reverse-proxied by Caddy in production).
        #[arg(long, default_value = "127.0.0.1:8780")]
        listen: SocketAddr,
    },
    /// Server-local recovery CLI (operates directly on SQLite even if OAuth/HTTP is down).
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // rmcp logs full request/response bodies, including errors at WARN.
    // A verbose environment setting must not re-enable those events.
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target().split("::").next() != Some("rmcp")
                && !meta
                    .module_path()
                    .is_some_and(|path| path.starts_with("rmcp::"))
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(false),
        )
        .try_init();
}

async fn run(cli: Cli) -> Result<(), GatewayError> {
    match cli.command {
        Command::Serve => {
            // Contract probes must never discover a live configuration or its upstreams.
            let sandbox;
            let config = if std::env::var("JOONS_CONTRACT_PROBE").as_deref() == Ok("1") {
                sandbox = tempfile::tempdir()?;
                let path = sandbox.path().join("probe.toml");
                std::fs::write(
                    &path,
                    r#"[gateway]
state_db="probe.db"
public_base_url="http://127.0.0.1:8780"
owner_id="owner-test"
"#,
                )?;
                path
            } else {
                cli.config
            };
            let runtime = GatewayRuntime::initialize(config).await?;
            serve_stdio(runtime)
                .await
                .map_err(|e| GatewayError::InvalidRequest(format!("stdio server error: {e}")))?;
        }
        Command::ServeHttp { listen } => {
            let runtime = GatewayRuntime::initialize(cli.config).await?;
            serve_http(runtime, listen).await?;
        }
        Command::Admin { action } => {
            run_admin(&cli.config, action)?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

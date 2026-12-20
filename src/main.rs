use agent_trap::config::Config;
use agent_trap::state::spawn_cleanup_task;
use agent_trap::{build_router, AppState};
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

enum CliAction {
    Run { config_path: PathBuf },
    Check { config_path: PathBuf },
    Version,
    Help,
}

fn parse_cli(args: &[String]) -> Result<CliAction> {
    let mut config_path: Option<PathBuf> = None;
    let mut check = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => return Ok(CliAction::Version),
            "--help" | "-h" => return Ok(CliAction::Help),
            "--check" => check = true,
            "--config" | "-c" => {
                i += 1;
                if i >= args.len() {
                    bail!("--config requires a file path");
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            other => bail!("unknown argument: {other} (try --help)"),
        }
        i += 1;
    }

    let path = config_path.unwrap_or_else(|| PathBuf::from("config.toml"));
    if check {
        Ok(CliAction::Check { config_path: path })
    } else {
        Ok(CliAction::Run { config_path: path })
    }
}

fn print_help() {
    println!(
        "agent-trap {}\n\nUSAGE:\n  agent-trap --config <FILE> [--check]\n  agent-trap --version\n",
        env!("CARGO_PKG_VERSION")
    );
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining active connections");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let action = parse_cli(&args)?;

    match action {
        CliAction::Version => {
            println!("agent-trap {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        CliAction::Help => {
            print_help();
            return Ok(());
        }
        CliAction::Check { config_path } => {
            let cfg = Config::from_file(&config_path)?;
            println!(
                "config OK: listen={} upstream={} mode={:?}",
                cfg.listen, cfg.upstream, cfg.mode
            );
            return Ok(());
        }
        CliAction::Run { config_path } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();

            let cfg = Config::from_file(&config_path)?;
            let listen_addr = cfg.listen_addr()?;
            let window = Duration::from_secs(cfg.scoring.window_secs);

            let state = Arc::new(AppState::new(cfg.clone())?);
            spawn_cleanup_task(Arc::clone(&state.store), window);

            let app = build_router(state);
            let listener = TcpListener::bind(listen_addr)
                .await
                .with_context(|| format!("failed to bind {listen_addr}"))?;

            info!(
                listen = %listen_addr,
                upstream = %cfg.upstream,
                mode = ?cfg.mode,
                "agent-trap started"
            );

            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal());

            if let Err(e) = server.await {
                warn!(error = %e, "server exited with error");
            }
            info!("agent-trap stopped");
            Ok(())
        }
    }
}

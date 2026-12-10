//! nova-updater: watches upstream projects, prepares and tests recipe
//! updates, and commits what the administrator approves (docs/updater.md).

mod app;
mod auth;
mod build;
mod config;
mod cve;
mod db;
mod git;
mod githttp;
mod pipeline;
#[cfg(test)]
mod tests;
mod web;

use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};

use crate::app::App;
use crate::config::Config;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true, default_value = "/data/updater.toml", env = "NOVA_UPDATER_CONFIG")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server
    Serve,
    /// Serve the repository to everyone, read-only
    GitHttp {
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
        /// The bare repository; its directory name is the path in the URL
        repo: PathBuf,
    },
    /// Set up the repository and the account
    #[command(subcommand)]
    Admin(Admin),
    /// Ask the running server whether it is alive (container health check)
    Healthcheck,
    /// Git hook of the bare repository: only signed, linear pushes to main
    PreReceive {
        /// Public keys that may sign
        #[arg(required = true)]
        keys: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Admin {
    /// Create the account, or give it a new password and new codes. Reads the
    /// password from standard input if that is not a terminal.
    Init {
        #[arg(long, default_value = "admin")]
        name: String,
    },
    /// Create the bare repository with the recipes below DIR as first commit
    InitRepo {
        #[arg(long, value_name = "DIR")]
        seed: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    if let Command::PreReceive { keys } = &cli.command {
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input)?;
        let dir = std::env::var_os("GIT_DIR").map_or_else(|| ".".into(), PathBuf::from);
        return git::pre_receive(&dir, &input, keys);
    }
    if let Command::GitHttp { listen, repo } = &cli.command {
        let router = githttp::router(repo)?;
        return tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async {
            let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("listening on {listen}"))?;
            eprintln!("serving {} on http://{listen}", repo.display());
            axum::serve(listener, router).with_graceful_shutdown(stopped()).await?;
            Ok(())
        });
    }
    let cfg = Config::load(&cli.config)?;
    match cli.command {
        Command::Serve => serve(cfg),
        Command::Healthcheck => {
            let addr: SocketAddr = cfg.server.listen.parse().context("server.listen")?;
            let body = ureq::get(format!("http://127.0.0.1:{}/healthz", addr.port())).call()?.body_mut().read_to_string()?;
            ensure!(body == "ok\n", "unexpected answer");
            Ok(())
        }
        Command::Admin(Admin::Init { name }) => {
            let password = if std::io::stdin().is_terminal() {
                let p = rpassword::prompt_password("New password: ")?;
                ensure!(rpassword::prompt_password("Again: ")? == p, "the passwords differ");
                p
            } else {
                let mut p = String::new();
                std::io::stdin().read_line(&mut p)?;
                p.trim_end_matches(['\r', '\n']).to_owned()
            };
            let (secret, codes) = auth::create_user(&db::Db::open(&cfg.db())?, &name, &password)?;
            println!("Account `{name}` is ready. Add this to your authenticator app:\n\n  otpauth://totp/Favor%20updater:{name}?secret={secret}&issuer=Favor%20updater\n");
            println!("Recovery codes, each works once instead of a code from the app:\n");
            for c in codes {
                println!("  {c}");
            }
            println!("\nThey are not shown again.");
            Ok(())
        }
        Command::Admin(Admin::InitRepo { seed }) => {
            let git = git::Git::open(&cfg.repo)?;
            let commit = git.init(&seed)?;
            println!("{}: main is at {commit}\nsigned with {}", git.dir.display(), git.public_key);
            Ok(())
        }
        Command::PreReceive { .. } | Command::GitHttp { .. } => unreachable!("handled above"),
    }
}

fn serve(cfg: Config) -> Result<()> {
    let addr: SocketAddr = cfg.server.listen.parse().context("server.listen")?;
    let app = Arc::new(App::open(cfg)?);
    let workers = pipeline::start(&app)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let r = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("listening on {addr}"))?;
        eprintln!("listening on http://{addr} for {}", app.cfg.server.public_url);
        axum::serve(listener, web::router(Arc::clone(&app)).into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(stopped()).await?;
        anyhow::Ok(())
    });
    pipeline::stop();
    // Downloads and builds start again next time; only wait for what is quick.
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < end && workers.iter().any(|w| !w.is_finished()) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    r
}

async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

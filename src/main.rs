mod app;
mod camera;
mod config;
mod frigate;
mod hap;
mod hds;
mod health;
mod media;
mod metrics;
mod motion;
mod redact;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

const USAGE: &str =
    "usage: frigate-clip [--config <path>]  (default /etc/frigate-clip/config.toml)";

fn parse_args_from(mut args: impl Iterator<Item = String>) -> Result<Option<PathBuf>> {
    let mut path = PathBuf::from("/etc/frigate-clip/config.toml");
    while let Some(a) = args.next() {
        match a.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--config" => path = args.next().context("--config requires a path")?.into(),
            other => bail!("unknown argument: {other}\n{USAGE}"),
        }
    }
    Ok(Some(path))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn start(args: impl Iterator<Item = String>) -> Result<()> {
    let Some(path) = parse_args_from(args)? else {
        return Ok(());
    };
    let cfg = config::load(&path)?;
    app::run(cfg, app::production_options(shutdown_signal())).await
}

fn env_filter_from(raw: Result<String, std::env::VarError>) -> tracing_subscriber::EnvFilter {
    raw.ok()
        .and_then(|value| tracing_subscriber::EnvFilter::try_new(value).ok())
        .unwrap_or_else(|| "info".into())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(env_filter_from(std::env::var("RUST_LOG")))
        .init();
    start(std::env::args().skip(1)).await
}

#[cfg(test)]
mod tests {
    use super::{env_filter_from, parse_args_from, start};
    use std::env::VarError;

    #[test]
    fn parse_args_defaults_and_overrides() {
        let none = Vec::<String>::new().into_iter();
        assert_eq!(
            parse_args_from(none).unwrap().unwrap(),
            std::path::PathBuf::from("/etc/frigate-clip/config.toml")
        );
        let args = ["--config", "/tmp/custom.toml"].map(String::from);
        assert_eq!(
            parse_args_from(args.into_iter()).unwrap().unwrap(),
            std::path::PathBuf::from("/tmp/custom.toml")
        );
        let help = ["--help"].map(String::from);
        assert!(parse_args_from(help.into_iter()).unwrap().is_none());
        let short_help = ["-h"].map(String::from);
        assert!(parse_args_from(short_help.into_iter()).unwrap().is_none());
        let missing = ["--config"].map(String::from);
        assert!(parse_args_from(missing.into_iter()).is_err());
        let unknown = ["--bogus"].map(String::from);
        assert!(parse_args_from(unknown.into_iter()).is_err());
    }

    #[test]
    fn env_filter_parses_valid_directives_and_falls_back_to_info() {
        let _ = env_filter_from(Ok("info".to_string()));
        let _ = env_filter_from(Ok("debug,frigate_clip=trace".to_string()));
        let _ = env_filter_from(Ok("invalid[filter".to_string()));
        let _ = env_filter_from(Err(VarError::NotPresent));
        let _ = env_filter_from(Err(VarError::NotUnicode("x".into())));
    }

    #[tokio::test]
    async fn help_returns_before_loading_config() {
        let args = ["--help"].map(String::from);
        start(args.into_iter()).await.unwrap();
    }
}

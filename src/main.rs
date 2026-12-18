use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use alpine_vault::cli::{execute, Cli};
use alpine_vault::platform::TargetOs;
use alpine_vault::runner::RealRunner;

fn init_tracing(verbose: bool) {
    let default_level = if verbose { "debug" } else { "info" };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    let os = TargetOs::detect();
    let runner = RealRunner;

    match execute(cli, &runner, os) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.already_printed() {
                eprintln!("Error: {err:#}");
            }
            ExitCode::from(err.exit_code())
        }
    }
}

//! `nocs` command-line entry point.

use std::process::ExitCode;

use clap::Parser;

use nocs::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match nocs::run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

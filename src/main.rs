//! `pflease`: list and filter pfSense DHCP leases in the terminal.

mod cli;

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use jiff::tz::TimeZone;
use pflease::LeaseSource;
use pflease::config::{self, ConfigError, Setting};
use pflease::promote::{self, PromoteError};
use pflease::source::IscSshSource;
use pflease::table::Scope;

/// Why a command could not run.
#[derive(Debug, thiserror::Error)]
enum RunError {
    /// The settings could not be loaded.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The source failed to produce its leases.
    #[error(transparent)]
    Source(#[from] pflease::SourceError),
    /// `promote` has no vars file to edit.
    #[error(
        "promote needs the Ansible vars file: set `{}` in the config file, the {} \
         environment variable, or {}",
        Setting::VarsFile.key(),
        Setting::VarsFile.env(),
        Setting::VarsFile.flag()
    )]
    NoVarsFile,
    /// `promote` failed.
    #[error(transparent)]
    Promote(#[from] PromoteError),
    /// The output could not be written.
    #[error("cannot write output: {0}")]
    Output(#[from] io::Error),
}

/// Where a command reads answers from and writes its output to.
struct Terminal<'a> {
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
}

fn main() -> ExitCode {
    let env = |name: &str| std::env::var_os(name);
    let mut terminal = Terminal {
        input: &mut io::stdin().lock(),
        out: &mut io::stdout().lock(),
    };
    match execute(&cli::Cli::parse(), &env, &TimeZone::system(), &mut terminal) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pflease: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Loads the settings (environment read with `env`), then runs `cli`
/// against the firewall's lease database, read over SSH.
fn execute(
    cli: &cli::Cli,
    env: &dyn Fn(&str) -> Option<OsString>,
    local: &TimeZone,
    terminal: &mut Terminal<'_>,
) -> Result<(), RunError> {
    let settings = config::load(&cli.config.options(), env)?;
    let source = IscSshSource::new(&settings);
    run(cli, &source, settings.vars_file.as_deref(), local, terminal)
}

/// Runs `cli` against `source`, writing to `terminal`; times are shown in
/// `local` unless `--utc` is given, and `promote` edits `vars_file`.
fn run(
    cli: &cli::Cli,
    source: &dyn LeaseSource,
    vars_file: Option<&Path>,
    local: &TimeZone,
    terminal: &mut Terminal<'_>,
) -> Result<(), RunError> {
    match &cli.command {
        cli::Command::List {
            utc,
            all,
            filter,
            sort,
        } => {
            let tz = if *utc { TimeZone::UTC } else { local.clone() };
            let scope = if *all { Scope::All } else { Scope::Leases };
            let table = pflease::table::list(source, scope, &filter.into(), sort.into(), &tz)?;
            terminal.out.write_all(table.as_bytes())?;
        }
        cli::Command::Promote(args) => {
            let path = vars_file.ok_or(RunError::NoVarsFile)?;
            promote::run(
                source,
                &args.request(),
                path,
                args.mode(),
                terminal.input,
                terminal.out,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "main_test.rs"]
mod tests;

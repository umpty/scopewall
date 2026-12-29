use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use jiff::Timestamp;

use crate::check::check;
use crate::error::Error;
use crate::scope::{Resolved, Scope};
use crate::{names, resolve};

const AFTER_HELP: &str = "\
Exit codes of run: the exit code of the program when it ended by itself and it was proven that it
stayed inside; 70 when the wall could not be put on and the program was not started; 71 when the
program ran but was stopped by the scope, or got out, or it could not be proven that it stayed
inside; 72 when the record could not be written completely; 127 when the program does not exist;
2 for wrong usage.
Exit codes of check: 0 inside, 1 outside, 4 inside but not certain, 3 when the file or the address
cannot be read, 2 for wrong usage.

Example:
  sudo scopewall run --scope acme.toml -- nmap -sS --privileged -iL hosts.txt
  scopewall check --scope acme.toml 10.20.0.7";

#[derive(Parser)]
#[command(name = "scopewall", version, about = "Runs a program so that it cannot reach any network address outside an agreed list, and proves that afterwards", after_help = AFTER_HELP, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a program inside the wall
    Run {
        /// The scope file
        #[arg(long, value_name = "FILE")]
        scope: PathBuf,
        /// Where the record goes (a new file, readable by its owner only)
        #[arg(long, value_name = "FILE")]
        record: Option<PathBuf>,
        /// A path that the program must not see: a socket or a file is covered by an empty one, a directory by an empty directory
        #[arg(long, value_name = "PATH")]
        hide: Vec<String>,
        /// Print only what went wrong
        #[arg(long, short)]
        quiet: bool,
        /// When started as root without sudo, keep the program root; without this it runs as nobody
        #[arg(long)]
        as_root: bool,
        /// The program and its arguments
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        program: Vec<OsString>,
    },
    /// Say whether an address or a name is inside the scope
    Check {
        /// The scope file
        #[arg(long, value_name = "FILE")]
        scope: PathBuf,
        /// Judge at this moment, for example 2027-01-10T23:00:00+01:00 (default: now)
        #[arg(long, value_name = "TIME")]
        at: Option<String>,
        /// Look the names of the scope up now, with the resolver of this machine
        #[arg(long)]
        resolve: bool,
        /// Write the answer as JSON
        #[arg(long)]
        json: bool,
        /// An IPv4 address, an IPv6 address or a name
        address: String,
    },
    /// Print a completion script for a shell
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the manual page
    Man,
}

pub fn execute(arguments: Vec<OsString>) -> ExitCode {
    #[cfg(target_os = "linux")]
    if let Some(code) = crate::linux::dispatch_internal(&arguments) {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 2 } else { 0 };
            let _ = error.print();
            return ExitCode::from(code);
        }
    };
    let result = match cli.command {
        Command::Run {
            scope,
            record,
            hide,
            quiet,
            as_root,
            program,
        } => run(scope, record, hide, quiet, as_root, program),
        Command::Check {
            scope,
            at,
            resolve,
            json,
            address,
        } => check_command(&scope, at.as_deref(), resolve, json, &address),
        Command::Completions { shell } => {
            let mut command = Cli::command();
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut command, "scopewall", &mut out);
            write_out(&out).map(|()| 0)
        }
        Command::Man => {
            let mut out = Vec::new();
            match clap_mangen::Man::new(Cli::command()).render(&mut out) {
                Ok(()) => write_out(&out).map(|()| 0),
                Err(error) => Err(Error::io("could not write the manual page", error)),
            }
        }
    };
    match result {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            let (text, code) = match &error {
                Error::Usage(_) => (error.to_string(), 2),
                Error::Scope(_) => (error.to_string(), 3),
                Error::Program(_) => (error.to_string(), 127),
                Error::NotRunnable(_) => (error.to_string(), 126),
                Error::Setup(_) | Error::Io { .. } => (error.to_string(), 70),
            };
            let _ = writeln!(io::stderr(), "scopewall: {text}");
            ExitCode::from(code)
        }
    }
}

fn write_out(bytes: &[u8]) -> Result<(), Error> {
    match io::stdout().lock().write_all(bytes) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            Err(Error::io("could not write", error))
        }
        _ => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn run(
    scope: PathBuf,
    record: Option<PathBuf>,
    hide: Vec<String>,
    quiet: bool,
    as_root: bool,
    program: Vec<OsString>,
) -> Result<i32, Error> {
    crate::linux::orchestrate::run(&crate::linux::orchestrate::RunOptions {
        scope,
        record,
        hide,
        quiet,
        as_root,
        program,
    })
}

#[cfg(not(target_os = "linux"))]
fn run(
    _: PathBuf,
    _: Option<PathBuf>,
    _: Vec<String>,
    _: bool,
    _: bool,
    _: Vec<OsString>,
) -> Result<i32, Error> {
    Err(Error::Setup("run works on Linux only".to_owned()))
}

fn check_command(
    path: &std::path::Path,
    at: Option<&str>,
    look_up: bool,
    json: bool,
    subject: &str,
) -> Result<i32, Error> {
    let scope = Scope::load(path)?;
    let now = match at {
        Some(text) => text.parse::<Timestamp>().map_err(|_| {
            Error::Usage(format!(
                "--at wants a moment such as 2027-01-10T23:00:00+01:00, not \"{}\"",
                crate::text::clean(text)
            ))
        })?,
        None => Timestamp::now(),
    };
    let mut resolved = Resolved::default();
    if look_up {
        let found = names::resolve(&scope, &resolve::lookup);
        for warning in found.warnings {
            let _ = writeln!(io::stderr(), "warning: {warning}");
        }
        if !found.refusals.is_empty() {
            return Err(Error::Scope(found.refusals.join("\n")));
        }
        resolved = found.resolved;
    }
    let answer = check(&scope, subject, now, &resolved).map_err(Error::Scope)?;
    let mut out = Vec::new();
    if json {
        let _ = serde_json::to_writer(&mut out, &answer);
        out.push(b'\n');
    } else {
        let word = match (answer.inside, answer.certain) {
            (true, true) => "yes",
            (true, false) => "not certain",
            (false, _) => "no",
        };
        let _ = writeln!(out, "{word}: {}: {}", answer.subject, answer.reason);
    }
    write_out(&out)?;
    Ok(if !answer.inside {
        1
    } else if answer.certain {
        0
    } else {
        4
    })
}

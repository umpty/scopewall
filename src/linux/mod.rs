pub mod capture;
pub mod control;
pub mod filter;
pub mod init;
pub mod jail;
pub mod nat;
pub mod orchestrate;
pub mod sys;
pub mod tools;
pub mod wall;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

use crate::error::Error;

/// The parts of the wall do not end on a Ctrl-C meant for the program. The parent ends them.
pub fn ignore_interrupts() -> Result<(), Error> {
    let flag = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
        signal_hook::flag::register(signal, Arc::clone(&flag))
            .map_err(|error| Error::io("could not handle signals", error))?;
    }
    Ok(())
}

/// The parts of the wall are this same program, started again with a name that is no command of a person.
#[must_use]
pub fn dispatch_internal(arguments: &[std::ffi::OsString]) -> Option<i32> {
    let role = arguments.get(1)?.to_str()?;
    let rest = arguments.get(2..).unwrap_or(&[]);
    let text = || -> Vec<String> {
        rest.iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    };
    match role {
        "__wall" => Some(wall::main(&text())),
        "__jail" => Some(jail::main(rest)),
        "__init" => Some(init::main(rest)),
        _ => None,
    }
}

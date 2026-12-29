#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    scopewall::app::execute(std::env::args_os().collect())
}

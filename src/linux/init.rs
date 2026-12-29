use std::ffi::{CString, OsString};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

use capctl::{Cap, CapSet, CapState};
use nix::mount::{MsFlags, mount};
use nix::unistd::{Gid, Uid, initgroups, setresgid, setresuid};
use rustix::process::{Pid, Signal, WaitOptions, kill_process, wait};
use signal_hook::consts::signal::{
    SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGUSR1, SIGUSR2,
};
use signal_hook::iterator::Signals;

use crate::error::Error;
use crate::protocol::UserSpec;

/// The first process of the namespace of the program. It lowers the rights of the program,
/// starts it, passes signals on and ends the namespace when the program is done.
pub fn main(arguments: &[OsString]) -> i32 {
    match run(arguments) {
        Ok(code) => code,
        Err(error) => {
            let mut stderr = std::io::stderr().lock();
            let _ = std::io::Write::write_fmt(&mut stderr, format_args!("scopewall: {error}\n"));
            126
        }
    }
}

fn run(arguments: &[OsString]) -> Result<i32, Error> {
    let json = arguments
        .first()
        .and_then(|text| text.to_str())
        .ok_or_else(|| Error::Setup("the namespace start is not readable".to_owned()))?;
    let user: Option<UserSpec> = serde_json::from_str(json)
        .map_err(|_| Error::Setup("the user of the program is not readable".to_owned()))?;
    let program = arguments
        .get(2..)
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| Error::Setup("no program to start".to_owned()))?;

    own_process_list()?;
    lower_rights(user.as_ref())?;
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|error| Error::io("could not tie the program to the wall", error.into()))?;

    let mut command = Command::new(&program[0]);
    command.args(&program[1..]);
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(user) = &user {
        command
            .env("HOME", &user.home)
            .env("USER", &user.name)
            .env("LOGNAME", &user.name);
    }
    let program_pid = Arc::new(AtomicI32::new(0));
    let mut signals = Signals::new([
        SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2, SIGTSTP, SIGCONT,
    ])
    .map_err(|error| Error::io("could not listen for signals", error))?;
    let child = command.spawn().map_err(|error| {
        let name = crate::text::clean(&program[0].to_string_lossy());
        Error::io(format!("could not start {name}"), error)
    });
    let child = match child {
        Ok(child) => child,
        Err(error) => {
            let mut stderr = std::io::stderr().lock();
            let _ = std::io::Write::write_fmt(&mut stderr, format_args!("scopewall: {error}\n"));
            return Ok(
                if matches!(&error, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
                {
                    127
                } else {
                    126
                },
            );
        }
    };
    program_pid.store(i32::try_from(child.id()).unwrap_or(0), Ordering::SeqCst);
    {
        let program_pid = Arc::clone(&program_pid);
        thread::spawn(move || {
            for number in signals.forever() {
                let pid = program_pid.load(Ordering::SeqCst);
                if let (Some(pid), Some(signal)) =
                    (Pid::from_raw(pid), Signal::from_named_raw(number))
                {
                    let _ = kill_process(pid, signal);
                }
            }
        });
    }
    let wanted = program_pid.load(Ordering::SeqCst);
    loop {
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid.as_raw_nonzero().get() == wanted => {
                let raw = status.as_raw();
                let exit = std::process::ExitStatus::from_raw(raw);
                return Ok(exit
                    .code()
                    .unwrap_or_else(|| 128 + exit.signal().unwrap_or(0)));
            }
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Ok(125),
        }
    }
}

/// A view of files of its own, where /proc shows only the processes of this namespace.
fn own_process_list() -> Result<(), Error> {
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS).map_err(|error| {
        Error::io(
            "could not make a view of files of its own for the program",
            error.into(),
        )
    })?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|error| Error::io("could not make the mounts private", error.into()))?;
    mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .map_err(|error| {
        Error::io(
            "could not give the program a process list of its own",
            error.into(),
        )
    })?;
    Ok(())
}

fn lower_rights(user: Option<&UserSpec>) -> Result<(), Error> {
    let setup = |what: &str, error: capctl::Error| {
        Error::io(
            format!("could not lower the rights of the program: {what}"),
            error.into(),
        )
    };
    for cap in capctl::bounding::probe().iter() {
        if cap != Cap::NET_RAW {
            capctl::bounding::drop(cap).map_err(|error| setup("bounding set", error))?;
        }
    }
    capctl::bounding::clear_unknown().map_err(|error| setup("unknown rights", error))?;
    if let Some(user) = user {
        capctl::prctl::set_keepcaps(true).map_err(|error| setup("keep rights", error))?;
        let name = CString::new(user.name.clone())
            .map_err(|_| Error::Setup("the name of the user holds a zero byte".to_owned()))?;
        initgroups(&name, Gid::from_raw(user.gid))
            .map_err(|error| Error::io("could not set the groups of the program", error.into()))?;
        setresgid(
            Gid::from_raw(user.gid),
            Gid::from_raw(user.gid),
            Gid::from_raw(user.gid),
        )
        .map_err(|error| Error::io("could not set the group of the program", error.into()))?;
        setresuid(
            Uid::from_raw(user.uid),
            Uid::from_raw(user.uid),
            Uid::from_raw(user.uid),
        )
        .map_err(|error| Error::io("could not set the user of the program", error.into()))?;
    }
    let mut only = CapSet::empty();
    only.add(Cap::NET_RAW);
    let state = CapState {
        effective: only,
        permitted: only,
        inheritable: only,
    };
    state
        .set_current()
        .map_err(|error| setup("capabilities", error))?;
    capctl::ambient::clear().map_err(|error| setup("ambient", error))?;
    capctl::ambient::raise(Cap::NET_RAW).map_err(|error| setup("ambient", error))?;
    capctl::prctl::set_no_new_privs().map_err(|error| setup("no new privileges", error))?;
    super::filter::apply()?;
    capctl::prctl::set_keepcaps(false).map_err(|error| setup("keep rights", error))?;
    Ok(())
}

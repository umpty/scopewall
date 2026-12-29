use std::ffi::{CString, OsString};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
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

const HELPER_VARIABLES: [&str; 8] = [
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "DOCKER_HOST",
    "XDG_RUNTIME_DIR",
    "GPG_AGENT_INFO",
    "CONTAINER_HOST",
    "PODMAN_HOST",
];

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
    let tie = arguments
        .get(1)
        .and_then(|text| text.to_str())
        .map(str::to_owned);
    let program = arguments
        .get(3..)
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| Error::Setup("no program to start".to_owned()))?;
    let tie = super::control::take_one(tie.as_ref())?;

    own_process_list()?;
    close_inherited(std::os::fd::AsRawFd::as_raw_fd(&tie))?;
    lower_rights(user.as_ref())?;
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|error| Error::io("could not tie the program to the wall", error.into()))?;
    let program_pid = Arc::new(AtomicI32::new(0));
    let jail_gone = Arc::new(AtomicBool::new(false));
    watch_jail(tie, &program_pid, &jail_gone);
    if jail_gone.load(Ordering::SeqCst) {
        return Ok(1);
    }

    let mut command = Command::new(&program[0]);
    command.args(&program[1..]);
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for name in HELPER_VARIABLES {
        command.env_remove(name);
    }
    if let Some(user) = &user {
        command
            .env("HOME", &user.home)
            .env("USER", &user.name)
            .env("LOGNAME", &user.name);
    }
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
    if jail_gone.load(Ordering::SeqCst) {
        kill_program(&program_pid);
        return Ok(1);
    }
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
                tell_about_children();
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

/// The program is the first of its processes to end, and the end of the run takes the others with it.
fn tell_about_children() {
    let own = std::process::id();
    let others = std::fs::read_dir("/proc").map_or(0, |entries| {
        entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|number| *number != own && *number != 0)
            .count()
    });
    if others > 0 {
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!(
                "scopewall: {} still running when the program ended, ended with it\n",
                if others == 1 {
                    "1 process that the program started was".to_owned()
                } else {
                    format!("{others} processes that the program started were")
                }
            ),
        );
    }
}

/// The jail holds the other end of this pipe. When it is gone, for whatever reason and at whatever moment,
/// the program is ended: a death signal alone is lost when the jail died before it was asked for.
fn watch_jail(mut tie: std::fs::File, program_pid: &Arc<AtomicI32>, gone: &Arc<AtomicBool>) {
    use std::io::Read;
    let mut probe = [0u8; 1];
    let ready = rustix::event::poll(
        &mut [rustix::event::PollFd::new(
            &tie,
            rustix::event::PollFlags::IN,
        )],
        Some(&rustix::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .unwrap_or(0);
    if ready > 0 && tie.read(&mut probe).unwrap_or(0) == 0 {
        gone.store(true, Ordering::SeqCst);
        return;
    }
    let (program_pid, gone) = (Arc::clone(program_pid), Arc::clone(gone));
    thread::spawn(move || {
        loop {
            match tie.read(&mut probe) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        gone.store(true, Ordering::SeqCst);
        kill_program(&program_pid);
        std::process::exit(1);
    });
}

fn kill_program(program_pid: &AtomicI32) {
    if let Some(pid) = Pid::from_raw(program_pid.load(Ordering::SeqCst)) {
        let _ = kill_process(pid, Signal::KILL);
    }
}

/// Every connection that was open when scopewall was started belongs to the other side of the wall.
fn close_inherited(keep: i32) -> Result<(), Error> {
    let open: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .map_err(|error| Error::io("could not list the open files", error))?
        .flatten()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse().ok())
        .filter(|number| *number > 2 && *number != keep)
        .collect();
    for number in open {
        let _ = nix::unistd::close(number);
    }
    Ok(())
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
    for path in ["/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus"] {
        if !std::path::Path::new(path).exists() {
            continue;
        }
        mount(
            Some(path),
            path,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .and_then(|()| {
            mount(
                None::<&str>,
                path,
                None::<&str>,
                MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV
                    | MsFlags::MS_NOEXEC,
                None::<&str>,
            )
        })
        .map_err(|error| {
            Error::io(
                format!("could not make {path} read only for the program"),
                error.into(),
            )
        })?;
    }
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

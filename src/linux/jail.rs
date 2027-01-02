use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use std::os::fd::{AsRawFd, OwnedFd};

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{Pid, Signal, getppid, kill_process, set_parent_process_death_signal};

use crate::addrplan::Plan;
use crate::error::Error;
use crate::linux::sys::sysctl_set;
use crate::linux::tools::Tools;
use crate::netscript;
use crate::paths;
use crate::protocol::{FromJail, JailConfig, ToJail};

const MAX_SOCKET_SCAN: usize = 300_000;
const MAX_SOCKET_DEPTH: usize = 8;
const SIGKILL_AFTER: Duration = Duration::from_secs(5);

pub fn main(arguments: &[OsString]) -> i32 {
    let text: Vec<String> = arguments
        .iter()
        .take(2)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let control = match super::control::take(&text) {
        Ok(control) => control,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "scopewall: {error}");
            return 1;
        }
    };
    let program = arguments.get(3..).unwrap_or(&[]);
    let mut failure = control.writer.try_clone().ok();
    match run(control, program) {
        Ok(code) => code,
        Err(error) => {
            if let Some(file) = failure.as_mut() {
                send(
                    file,
                    &FromJail::Failed {
                        reason: error.to_string(),
                    },
                );
            }
            1
        }
    }
}

fn send(writer: &mut File, message: &FromJail) {
    if let Ok(mut line) = serde_json::to_string(message) {
        line.push('\n');
        let _ = writer.write_all(line.as_bytes());
        let _ = writer.flush();
    }
}

struct Jail<'a> {
    writer: File,
    receiver: mpsc::Receiver<ToJail>,
    tools: Tools,
    config: JailConfig,
    program: &'a [OsString],
    child: Option<Child>,
    asked_to_stop: Option<Instant>,
    tie: Option<(OwnedFd, OwnedFd)>,
    caveats: Vec<String>,
    sockets: BTreeSet<PathBuf>,
}

fn run(control: super::control::Control, program: &[OsString]) -> Result<i32, Error> {
    let mut jail = Jail::start(control, program)?;
    jail.serve()
}

impl<'a> Jail<'a> {
    /// Ties itself to its parent, makes the network and the view of files of its own, and tells the parent that it is ready.
    fn start(control: super::control::Control, program: &'a [OsString]) -> Result<Jail<'a>, Error> {
        let mut writer = control.writer;
        let parent = getppid();
        set_parent_process_death_signal(Some(Signal::KILL))
            .map_err(|error| Error::io("could not tie the jail to its parent", error.into()))?;
        if getppid() != parent {
            return Err(Error::Setup(
                "the parent of the jail was already gone".to_owned(),
            ));
        }
        super::ignore_interrupts()?;
        let tools = Tools::find()?;
        let mut input = control.reader;
        let mut line = String::new();
        input
            .read_line(&mut line)
            .map_err(|error| Error::io("no configuration for the jail", error))?;
        let config: JailConfig = serde_json::from_str(&line).map_err(|_| {
            Error::Setup("the configuration of the jail is not readable".to_owned())
        })?;

        // The list belongs to the network of the machine, so it is read before the program gets its own.
        let sockets = paths::bound_sockets(
            &fs::read_to_string("/proc/net/unix")
                .map_err(|error| Error::io("could not list the sockets of the machine", error))?,
        );
        unshare(CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWIPC)
            .map_err(|error| {
                Error::io(
                    "could not make a network and a view of files of its own",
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
        send(&mut writer, &FromJail::Ready);

        let (sender, receiver) = mpsc::channel::<ToJail>();
        thread::spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match input.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => match serde_json::from_str::<ToJail>(&line) {
                        Ok(message) => {
                            if sender.send(message).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    },
                }
            }
        });
        Ok(Jail {
            writer,
            receiver,
            tools,
            config,
            program,
            child: None,
            asked_to_stop: None,
            tie: None,
            caveats: Vec::new(),
            sockets,
        })
    }

    fn serve(&mut self) -> Result<i32, Error> {
        loop {
            if let Some(code) = self.program_ended()? {
                send(&mut self.writer, &FromJail::Exited { code });
                while self.receiver.recv().is_ok() {}
                return Ok(0);
            }
            match self.receiver.recv_timeout(Duration::from_millis(20)) {
                Ok(message) => self.handle(message)?,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Some(running) = self.child.as_mut() {
                        let _ = running.kill();
                        let _ = running.wait();
                    }
                    return Ok(1);
                }
            }
        }
    }

    /// The exit code of the program when it is over. The network is taken down first, so that nothing is sent after the last count.
    fn program_ended(&mut self) -> Result<Option<i32>, Error> {
        let Some(running) = self.child.as_mut() else {
            return Ok(None);
        };
        if let Some(status) = running
            .try_wait()
            .map_err(|error| Error::io("could not wait for the program", error))?
        {
            let code = status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
            let _ = self.tools.ip(&["link", "set", "eth0", "down"]);
            return Ok(Some(code));
        }
        if self
            .asked_to_stop
            .is_some_and(|at| at.elapsed() > SIGKILL_AFTER)
        {
            let _ = running.kill();
        }
        Ok(None)
    }

    fn handle(&mut self, message: ToJail) -> Result<(), Error> {
        match message {
            ToJail::Net { plan } => {
                let found = configure(&self.tools, &plan, &self.config, &self.sockets)?;
                self.caveats = found.caveats;
                send(
                    &mut self.writer,
                    &FromJail::Configured {
                        caveats: self.caveats.clone(),
                        remarks: found.remarks,
                    },
                );
            }
            ToJail::SelftestSend { v4, v6 } => {
                probes(v4, v6);
                send(&mut self.writer, &FromJail::SelftestSent);
            }
            ToJail::Go => {
                unshare(CloneFlags::CLONE_NEWPID).map_err(|error| {
                    Error::io(
                        "could not make a list of processes of its own",
                        error.into(),
                    )
                })?;
                let (read, write) = pipe_with(PipeFlags::CLOEXEC).map_err(|error| {
                    Error::io("could not tie the program to the jail", error.into())
                })?;
                fcntl_setfd(&read, FdFlags::empty()).map_err(|error| {
                    Error::io("could not tie the program to the jail", error.into())
                })?;
                let started = start(&self.config, self.program, read.as_raw_fd())?;
                self.tie = Some((read, write));
                send(
                    &mut self.writer,
                    &FromJail::Started {
                        init_pid: i32::try_from(started.id()).unwrap_or(0),
                    },
                );
                self.child = Some(started);
            }
            ToJail::Stop { kill } => {
                if let Some(running) = self.child.as_mut() {
                    if kill {
                        let _ = running.kill();
                    } else {
                        self.asked_to_stop.get_or_insert_with(Instant::now);
                        signal(running, 15);
                    }
                }
            }
            ToJail::Signal { number } => {
                if let Some(running) = self.child.as_mut() {
                    signal(running, number);
                }
            }
        }
        Ok(())
    }
}

fn signal(child: &Child, number: i32) {
    if let (Some(pid), Some(signal)) = (
        Pid::from_raw(i32::try_from(child.id()).unwrap_or(0)),
        Signal::from_named_raw(number),
    ) {
        let _ = kill_process(pid, signal);
    }
}

fn probes(v4: Ipv4Addr, v6: Option<Ipv6Addr>) {
    let targets: Vec<IpAddr> = {
        let mut list = vec![
            IpAddr::V4(v4),
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) - 1)),
        ];
        if let Some(v6) = v6 {
            list.push(IpAddr::V6(v6));
            list.push(IpAddr::V6(Ipv6Addr::from(u128::from(v6) - 1)));
        }
        list
    };
    for target in targets {
        let bind = if target.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        if let Ok(socket) = UdpSocket::bind(bind) {
            let _ = socket.send_to(&[0], SocketAddr::new(target, 9));
        }
    }
}

fn configure(
    tools: &Tools,
    plan: &Plan,
    config: &JailConfig,
    sockets: &BTreeSet<PathBuf>,
) -> Result<View, Error> {
    if plan.v6.is_some() {
        for scope in ["all", "default"] {
            for key in [
                "accept_ra",
                "autoconf",
                "accept_dad",
                "router_solicitations",
            ] {
                sysctl_set(&format!("net/ipv6/conf/{scope}/{key}"), "0")?;
            }
        }
    } else if Path::new("/proc/sys/net/ipv6/conf/all").exists() {
        for scope in ["all", "default"] {
            sysctl_set(&format!("net/ipv6/conf/{scope}/disable_ipv6"), "1")?;
        }
    }
    let batch = netscript::program_network(plan);
    tools.ip_batch(&batch)?;
    check_interfaces(tools)?;
    make_view(config, sockets)
}

fn check_interfaces(tools: &Tools) -> Result<(), Error> {
    let text = tools.ip(&["-j", "addr", "show"])?;
    netscript::check_interfaces(&text).map_err(Error::Setup)
}

/// What could not be covered, and what was not searched to the end.
struct View {
    caveats: Vec<String>,
    remarks: Vec<String>,
}

fn make_view(config: &JailConfig, sockets: &BTreeSet<PathBuf>) -> Result<View, Error> {
    let here = std::env::current_dir()
        .map_err(|error| Error::io("could not find the current directory", error))?;
    let resolv_target = paths::real_target(Path::new("/etc/resolv.conf"));
    let tmpfs_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    mount(
        Some("tmpfs"),
        "/run",
        Some("tmpfs"),
        tmpfs_flags,
        Some("mode=0755,size=1m"),
    )
    .map_err(|error| Error::io("could not hide /run", error.into()))?;
    let var_run = Path::new("/var/run");
    if fs::symlink_metadata(var_run).is_ok_and(|metadata| metadata.is_dir()) {
        mount(
            Some("tmpfs"),
            var_run,
            Some("tmpfs"),
            tmpfs_flags,
            Some("mode=0755,size=1m"),
        )
        .map_err(|error| Error::io("could not hide /var/run", error.into()))?;
    }
    install_resolv_conf(&resolv_target, config)?;
    for path in &config.hide {
        hide_path(Path::new(path))?;
    }
    for root in ["/tmp", "/var/tmp"] {
        let path = Path::new(root);
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()) {
            mount(
                Some("tmpfs"),
                path,
                Some("tmpfs"),
                tmpfs_flags,
                Some("mode=1777,size=256m"),
            )
            .map_err(|error| {
                Error::io(
                    format!("could not give the program its own {root}"),
                    error.into(),
                )
            })?;
        }
    }
    let mut view = View {
        caveats: Vec::new(),
        remarks: Vec::new(),
    };
    cover_sockets(sockets, &mut view);
    let home = config
        .user
        .as_ref()
        .map_or_else(|| "/root".to_owned(), |user| user.home.clone());
    let home = Path::new(&home);
    let roots = [
        PathBuf::from("/dev/shm"),
        home.join(".ssh"),
        home.join(".docker"),
        home.to_owned(),
    ];
    for root in &roots {
        search(root, &mut view);
    }
    std::env::set_current_dir(&here).map_err(|_| {
        Error::Setup(format!(
            "the current directory {} lies in a place that is hidden from the program: start it from another directory",
            crate::text::clean(&here.display().to_string())
        ))
    })?;
    Ok(view)
}

/// Covers the sockets that the kernel knows by their path. One that is not there any more, or lies in a place
/// that has been replaced, needs nothing.
fn cover_sockets(sockets: &BTreeSet<PathBuf>, view: &mut View) {
    let failed = sockets
        .iter()
        .filter(|path| fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket()))
        .filter(|path| !cover(path))
        .count();
    if failed > 0 {
        view.caveats.push(format!(
            "{failed} helper socket{} of this machine could not be covered",
            if failed == 1 { "" } else { "s" }
        ));
    }
}

fn cover(path: &Path) -> bool {
    mount(
        Some("/dev/null"),
        path,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .is_ok()
}

/// The list of the kernel has no container sockets and does not say where a relative name lies, so the places
/// where such sockets usually are get searched as well, as far as that goes in a moment.
fn search(root: &Path, view: &mut View) {
    let mut scan = Scan::default();
    hide_sockets(root, 0, &mut scan);
    let shown = crate::text::clean(&root.display().to_string());
    if scan.failed > 0 {
        view.caveats.push(format!(
            "{} socket{} in {shown} could not be covered",
            scan.failed,
            if scan.failed == 1 { "" } else { "s" },
        ));
    }
    if scan.incomplete {
        view.remarks.push(format!(
            "{shown} is too large or too deep to be searched completely: a helper socket there that the kernel does not list by its path, such as one of a container, stays reachable"
        ));
    }
}

fn install_resolv_conf(target: &Path, config: &JailConfig) -> Result<(), Error> {
    let mut text = format!("nameserver {}\n", config.resolver_v4);
    if let Some(v6) = config.resolver_v6 {
        let _ = writeln!(text, "nameserver {v6}");
    }
    text.push_str("options timeout:1 attempts:2\n");
    let directory = Path::new("/run/scopewall");
    fs::create_dir_all(directory)
        .map_err(|error| Error::io("could not prepare the resolver file", error))?;
    let source = directory.join("resolv.conf");
    fs::write(&source, text.as_bytes())
        .map_err(|error| Error::io("could not write the resolver file", error))?;
    if target.starts_with("/run") || target.starts_with("/var/run") {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| Error::io("could not prepare the resolver path", error))?;
        }
        File::create(target)
            .map_err(|error| Error::io("could not prepare the resolver path", error))?;
    }
    mount(
        Some(&source),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|error| {
        Error::io(
            "could not give the program the resolver of the wall",
            error.into(),
        )
    })?;
    Ok(())
}

#[derive(Default)]
struct Scan {
    seen: usize,
    failed: usize,
    incomplete: bool,
}

fn hide_sockets(directory: &Path, depth: usize, scan: &mut Scan) {
    if depth > MAX_SOCKET_DEPTH {
        scan.incomplete = true;
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        scan.seen += 1;
        if scan.seen > MAX_SOCKET_SCAN {
            scan.incomplete = true;
            return;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_socket() {
            if !cover(&path) {
                scan.failed += 1;
            }
        } else if kind.is_dir() {
            hide_sockets(&path, depth + 1, scan);
        }
    }
}

fn hide_path(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::io(
            format!(
                "cannot hide {}",
                crate::text::clean(&path.display().to_string())
            ),
            error,
        )
    })?;
    let result = if metadata.is_dir() {
        mount(
            Some("tmpfs"),
            path,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("size=1m"),
        )
    } else {
        mount(
            Some("/dev/null"),
            path,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
    };
    result.map_err(|error| {
        Error::io(
            format!(
                "cannot hide {}",
                crate::text::clean(&path.display().to_string())
            ),
            error.into(),
        )
    })
}

fn start(config: &JailConfig, program: &[OsString], tie: i32) -> Result<Child, Error> {
    let user = serde_json::to_string(&config.user)
        .map_err(|_| Error::Setup("the user of the program cannot be written".to_owned()))?;
    let mut command = Command::new("/proc/self/exe");
    command
        .arg("__init")
        .arg(user)
        .arg(tie.to_string())
        .arg("--")
        .args(program);
    command
        .spawn()
        .map_err(|error| Error::io("could not start the program", error))
}

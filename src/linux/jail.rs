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

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use rustix::process::{Pid, Signal, getppid, kill_process, set_parent_process_death_signal};

use crate::addrplan::Plan;
use crate::error::Error;
use crate::linux::sys::sysctl_set;
use crate::linux::tools::Tools;
use crate::netscript;
use crate::protocol::{FromJail, JailConfig, ToJail};

const MAX_SOCKET_SCAN: usize = 20_000;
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
                configure(&self.tools, &plan, &self.config)?;
                send(&mut self.writer, &FromJail::Configured);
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
                let started = start(&self.config, self.program)?;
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

fn configure(tools: &Tools, plan: &Plan, config: &JailConfig) -> Result<(), Error> {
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
    } else {
        for scope in ["all", "default"] {
            sysctl_set(&format!("net/ipv6/conf/{scope}/disable_ipv6"), "1")?;
        }
    }
    let batch = netscript::program_network(plan);
    tools.ip_batch(&batch)?;
    check_interfaces(tools)?;
    make_view(config)
}

/// The program must see the loopback and one working interface. The idle tunnel devices that the kernel
/// makes in every namespace may be there, as long as they are down and without addresses.
fn check_interfaces(tools: &Tools) -> Result<(), Error> {
    let text = tools.ip(&["-j", "addr", "show"])?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| Error::Setup("the interfaces of the jail cannot be read".to_owned()))?;
    let mut up = Vec::new();
    for link in value.as_array().into_iter().flatten() {
        let name = link
            .get("ifname")
            .and_then(|name| name.as_str())
            .unwrap_or("?");
        let is_up = link
            .get("flags")
            .and_then(|flags| flags.as_array())
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP")));
        let addresses = link
            .get("addr_info")
            .and_then(|list| list.as_array())
            .map_or(0, Vec::len);
        if name != "lo" && name != "eth0" && (is_up || addresses > 0) {
            return Err(Error::Setup(format!(
                "the jail has an active interface that it should not have: {}",
                crate::text::clean(name)
            )));
        }
        if is_up && name != "lo" {
            up.push(name.to_owned());
        }
    }
    if up != ["eth0"] {
        return Err(Error::Setup("the jail has no working interface".to_owned()));
    }
    Ok(())
}

fn make_view(config: &JailConfig) -> Result<(), Error> {
    let resolv_target = resolv_conf_target();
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
    let mut hidden = 0usize;
    for root in ["/tmp", "/var/tmp"] {
        hide_sockets(Path::new(root), 0, &mut hidden, &mut 0usize);
    }
    for path in &config.hide {
        hide_path(Path::new(path))?;
    }
    Ok(())
}

fn resolv_conf_target() -> PathBuf {
    let mut path = PathBuf::from("/etc/resolv.conf");
    for _ in 0..8 {
        match fs::read_link(&path) {
            Ok(link) => {
                path = if link.is_absolute() {
                    link
                } else {
                    path.parent().unwrap_or(Path::new("/etc")).join(link)
                };
            }
            Err(_) => break,
        }
    }
    path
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

fn hide_sockets(directory: &Path, depth: usize, hidden: &mut usize, seen: &mut usize) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        *seen += 1;
        if *seen > MAX_SOCKET_SCAN {
            return;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_socket() {
            if mount(
                Some("/dev/null"),
                &path,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .is_ok()
            {
                *hidden += 1;
            }
        } else if kind.is_dir() {
            hide_sockets(&path, depth + 1, hidden, seen);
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

fn start(config: &JailConfig, program: &[OsString]) -> Result<Child, Error> {
    let user = serde_json::to_string(&config.user)
        .map_err(|_| Error::Setup("the user of the program cannot be written".to_owned()))?;
    let mut command = Command::new("/proc/self/exe");
    command.arg("__init").arg(user).arg("--").args(program);
    command
        .spawn()
        .map_err(|error| Error::io("could not start the program", error))
}

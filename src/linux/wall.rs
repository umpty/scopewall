use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketType, eth, socket, sockopt};
use rustix::process::{Signal, getppid, set_parent_process_death_signal};

use crate::addrplan::{Plan, mac_text};
use crate::dnswire::{self, Outcome, Rcode};
use crate::error::Error;
use crate::flows::{Addresses, Event, Observer, Verdict};
use crate::linux::sys::{now_millis, sysctl_set};
use crate::linux::tools::Tools;
use crate::netscript;
use crate::nftscript::{self, WallRules};
use crate::proof::{Selftest, judge_selftest};
use crate::protocol::{FromWall, GroupWire, ToWall, WallConfig, WallFinal, spans_from_wire};
use crate::ranges::SpanSet;
use crate::ruleset;
use crate::text::clean;

use crate::netscript::{INNER_IF, PROGRAM_IF, UPLINK_IF};
const CAPTURE_BUFFER: usize = 64 * 1024 * 1024;
const KEPT_OF_A_FRAME: usize = 512;
const MAX_NAMES: usize = 1000;
const SELFTEST_WAIT: Duration = Duration::from_secs(3);

struct Out {
    writer: Mutex<BufWriter<File>>,
}

impl Out {
    fn send(&self, message: &FromWall, urgent: bool) {
        let Ok(mut line) = serde_json::to_string(message) else {
            return;
        };
        line.push('\n');
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writer.write_all(line.as_bytes());
            if urgent {
                let _ = writer.flush();
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writer.flush();
        }
    }
}

struct Shared {
    out: Out,
    observer: Mutex<Observer>,
    stop: AtomicBool,
    closed: AtomicBool,
    names: Mutex<BTreeMap<(String, String), u64>>,
    tcp_sessions: AtomicUsize,
    watch: OwnedFd,
    inner_link: AtomicU32,
    uplink_link: AtomicU32,
}

pub fn main(arguments: &[String]) -> i32 {
    let control = match super::control::take(arguments) {
        Ok(control) => control,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "scopewall: {error}");
            return 1;
        }
    };
    let mut failure = control.writer.try_clone().ok();
    match run(control) {
        Ok(()) => 0,
        Err(error) => {
            let message = FromWall::Failed {
                reason: error.to_string(),
            };
            if let (Ok(line), Some(file)) = (serde_json::to_string(&message), failure.as_mut()) {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
            1
        }
    }
}

fn run(control: super::control::Control) -> Result<(), Error> {
    let mut input = control.reader;
    let (tools, config) = start_up(&mut input)?;
    let (shared, mut state, watcher) = build(tools, config, control.writer)?;
    shared.out.send(&FromWall::Ready, true);
    serve(&mut input, &shared, &mut state, watcher)
}

/// Ties itself to its parent and reads what it is to make.
fn start_up(input: &mut BufReader<File>) -> Result<(Tools, WallConfig), Error> {
    let parent = getppid();
    set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|error| Error::io("could not tie the wall to its parent", error.into()))?;
    if getppid() != parent {
        return Err(Error::Setup(
            "the parent of the wall was already gone".to_owned(),
        ));
    }
    super::ignore_interrupts()?;
    let tools = Tools::find()?;
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|error| Error::io("no configuration for the wall", error))?;
    let config: WallConfig = serde_json::from_str(&line)
        .map_err(|_| Error::Setup("the configuration of the wall is not readable".to_owned()))?;
    Ok((tools, config))
}

/// Makes the network of the wall, puts its rules on and checks them, and opens the watch before anything can be sent.
fn build(
    tools: Tools,
    config: WallConfig,
    writer: File,
) -> Result<(Arc<Shared>, State, thread::JoinHandle<()>), Error> {
    let allowed = spans_from_wire(&config.allowed).map_err(Error::Setup)?;
    let plan = config.plan.clone();
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
        .map_err(|error| Error::io("could not make a network of its own", error.into()))?;
    tools.ip(&["link", "set", "lo", "up"])?;
    harden(plan.v6.is_some())?;
    let rules = WallRules {
        program_v4: plan.v4.program,
        wall_inner_v4: plan.v4.wall_inner,
        program_v6: plan.v6.as_ref().map(|v6| v6.program),
        wall_inner_v6: plan.v6.as_ref().map(|v6| v6.wall_inner),
        allowed: allowed.clone(),
        rate: config.rate,
    };
    tools.nft(&["-f", "-"], Some(&nftscript::ruleset(&rules)))?;
    verify_rules(&tools, &allowed, plan.v6.is_some())?;

    let fd = socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL))
        .map_err(|error| Error::io("could not open the watch", error.into()))?;
    let _ = sockopt::set_socket_recv_buffer_size_force(&fd, CAPTURE_BUFFER);
    super::capture::keep_only(&fd, u32::try_from(KEPT_OF_A_FRAME).unwrap_or(512))
        .map_err(|error| Error::io("could not limit the watch", error))?;
    sockopt::set_socket_timeout(
        &fd,
        sockopt::Timeout::Recv,
        Some(Duration::from_millis(100)),
    )
    .map_err(|error| Error::io("could not set the watch", error.into()))?;

    let observer = Observer::new(
        allowed.clone(),
        Addresses {
            program_v4: plan.v4.program,
            program_v6: plan.v6.as_ref().map(|v6| v6.program),
            resolvers: std::iter::once(IpAddr::V4(plan.v4.wall_inner))
                .chain(plan.v6.as_ref().map(|v6| IpAddr::V6(v6.wall_inner)))
                .collect(),
        },
    );
    let shared = Arc::new(Shared {
        out: Out {
            writer: Mutex::new(BufWriter::with_capacity(256 * 1024, writer)),
        },
        observer: Mutex::new(observer),
        stop: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        names: Mutex::new(BTreeMap::new()),
        tcp_sessions: AtomicUsize::new(0),
        watch: fd,
        inner_link: AtomicU32::new(0),
        uplink_link: AtomicU32::new(0),
    });
    let watcher = {
        let shared = Arc::clone(&shared);
        thread::spawn(move || watch(&shared))
    };
    {
        let shared = Arc::clone(&shared);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_millis(25));
                shared.out.flush();
            }
        });
    }
    let state = State {
        tools,
        config,
        plan,
        allowed,
        test_routes: Vec::new(),
        selftest_base: None,
        nft_rate_base: 0,
    };
    Ok((shared, state, watcher))
}

fn serve(
    input: &mut BufReader<File>,
    shared: &Arc<Shared>,
    state: &mut State,
    watcher: thread::JoinHandle<()>,
) -> Result<(), Error> {
    let mut line = String::new();
    let mut closer_started = false;
    loop {
        line.clear();
        let count = input
            .read_line(&mut line)
            .map_err(|error| Error::io("lost the parent", error))?;
        if count == 0 {
            return Err(Error::Setup("the parent closed the pipe".to_owned()));
        }
        let command: ToWall = serde_json::from_str(&line)
            .map_err(|_| Error::Setup("a command to the wall was not readable".to_owned()))?;
        match command {
            ToWall::Link { jail_pid, host_pid } => {
                state.link(jail_pid, host_pid, shared)?;
                if !closer_started {
                    closer_started = true;
                    close_at_the_end(&state.tools, shared, state.config.close_at_ms);
                }
                shared.out.send(&FromWall::Linked, true);
            }
            ToWall::SelftestPrepare => {
                state.selftest_prepare(shared)?;
                shared.out.send(&FromWall::SelftestPrepared, true);
            }
            ToWall::SelftestCheck => {
                let (ok, detail) = state.selftest_check(shared);
                shared
                    .out
                    .send(&FromWall::SelftestChecked { ok, detail }, true);
            }
            ToWall::Close => close(&state.tools, shared),
            ToWall::Finish => {
                state.silence();
                state.settle(shared);
                shared.stop.store(true, Ordering::SeqCst);
                let _ = watcher.join();
                let data = state.finish(shared);
                shared.out.send(
                    &FromWall::Final {
                        data: Box::new(data),
                    },
                    true,
                );
                return Ok(());
            }
        }
    }
}

/// The wall closes itself at the end date, without waiting for its parent.
fn close_at_the_end(tools: &Tools, shared: &Arc<Shared>, close_at_ms: i64) {
    let (shared, tools) = (Arc::clone(shared), tools.clone());
    thread::spawn(move || {
        loop {
            let left = close_at_ms - now_millis();
            if left <= 0 {
                break;
            }
            thread::sleep(Duration::from_millis(
                u64::try_from(left.min(250)).unwrap_or(250),
            ));
        }
        close(&tools, &shared);
    });
}

fn close(tools: &Tools, shared: &Shared) {
    if shared.closed.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = tools.nft(&["-f", "-"], Some(&nftscript::close_script()));
    let _ = tools.ip(&["link", "set", UPLINK_IF, "down"]);
    shared.out.send(&FromWall::Closed, true);
}

fn harden(want_v6: bool) -> Result<(), Error> {
    for scope in ["all", "default"] {
        for key in ["accept_source_route", "accept_redirects", "send_redirects"] {
            sysctl_set(&format!("net/ipv4/conf/{scope}/{key}"), "0")?;
        }
    }
    if want_v6 {
        for scope in ["all", "default"] {
            for key in [
                "accept_ra",
                "autoconf",
                "accept_dad",
                "accept_redirects",
                "router_solicitations",
            ] {
                sysctl_set(&format!("net/ipv6/conf/{scope}/{key}"), "0")?;
            }
        }
    } else if std::path::Path::new("/proc/sys/net/ipv6/conf/all").exists() {
        for scope in ["all", "default"] {
            sysctl_set(&format!("net/ipv6/conf/{scope}/disable_ipv6"), "1")?;
        }
    }
    Ok(())
}

fn verify_rules(tools: &Tools, allowed: &SpanSet, v6: bool) -> Result<(), Error> {
    let listing = tools.nft(&["-j", "list", "ruleset"], None)?;
    ruleset::check(
        &listing,
        &ruleset::Expect {
            table: nftscript::TABLE.to_owned(),
            allowed: allowed.clone(),
            v6,
        },
    )
    .map_err(Error::Setup)
}

/// What the kernel dropped or found wrong on the way in, to explain a count that does not match.
fn link_lost(tools: &Tools, name: &str) -> Option<u64> {
    let text = tools.ip(&["-s", "-j", "link", "show", "dev", name]).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let rx = value.get(0)?.get("stats64")?.get("rx")?;
    let count = |key: &str| rx.get(key).and_then(serde_json::Value::as_u64);
    Some(count("errors")? + count("dropped")?)
}

pub fn link_packets(tools: &Tools, name: &str) -> Result<(u64, u64), Error> {
    let text = tools.ip(&["-s", "-j", "link", "show", "dev", name])?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| Error::Setup(format!("the counters of {name} cannot be read")))?;
    let stats = value
        .get(0)
        .and_then(|link| link.get("stats64"))
        .ok_or_else(|| Error::Setup(format!("{name} has no counters")))?;
    let rx = stats
        .get("rx")
        .and_then(|rx| rx.get("packets"))
        .and_then(serde_json::Value::as_u64);
    let tx = stats
        .get("tx")
        .and_then(|tx| tx.get("packets"))
        .and_then(serde_json::Value::as_u64);
    match (rx, tx) {
        (Some(rx), Some(tx)) => Ok((rx, tx)),
        _ => Err(Error::Setup(format!(
            "the counters of {name} are not numbers"
        ))),
    }
}

fn nft_counter(tools: &Tools, name: &str) -> Option<u64> {
    let text = tools
        .nft(
            &["-j", "list", "counter", "inet", nftscript::TABLE, name],
            None,
        )
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value
        .get("nftables")?
        .as_array()?
        .iter()
        .find_map(|item| item.get("counter")?.get("packets")?.as_u64())
}

struct State {
    tools: Tools,
    config: WallConfig,
    plan: Plan,
    allowed: SpanSet,
    test_routes: Vec<String>,
    selftest_base: Option<(u64, u64)>,
    nft_rate_base: u64,
}

impl State {
    fn link(&mut self, jail_pid: i32, host_pid: i32, shared: &Arc<Shared>) -> Result<(), Error> {
        let plan = self.plan.clone();
        let tools = &self.tools;
        let host_interface = self.config.host_interface.clone();
        let jail = jail_pid.to_string();
        let host = host_pid.to_string();
        let macs = &plan.macs;
        tools.ip(&[
            "link",
            "add",
            INNER_IF,
            "address",
            &mac_text(macs.wall_inner),
            "type",
            "veth",
            "peer",
            "name",
            PROGRAM_IF,
            "address",
            &mac_text(macs.program),
            "netns",
            &jail,
        ])?;
        tools.ip(&[
            "link",
            "add",
            UPLINK_IF,
            "address",
            &mac_text(macs.wall_up),
            "type",
            "veth",
            "peer",
            "name",
            &host_interface,
            "address",
            &mac_text(macs.host_up),
            "netns",
            &host,
        ])?;
        for (name, slot) in [
            (INNER_IF, &shared.inner_link),
            (UPLINK_IF, &shared.uplink_link),
        ] {
            let index = link_index(tools, name)
                .ok_or_else(|| Error::Setup(format!("the link {name} has no number")))?;
            slot.store(index, Ordering::SeqCst);
        }
        tools.ip_batch(&netscript::wall_addresses(&plan))?;
        let routes = netscript::wall_routes(&plan, &self.allowed);
        if !routes.is_empty() {
            tools.ip_batch(&routes)?;
        }
        sysctl_set("net/ipv4/ip_forward", "1")?;
        if plan.v6.is_some() {
            sysctl_set("net/ipv6/conf/all/forwarding", "1")?;
        }
        self.start_dns(shared)?;
        self.rebase();
        Ok(())
    }

    fn rebase(&mut self) {
        self.nft_rate_base = nft_counter(&self.tools, nftscript::COUNTER_RATE).unwrap_or(0);
    }

    fn start_dns(&self, shared: &Arc<Shared>) -> Result<(), Error> {
        let pinned: Arc<BTreeMap<String, Vec<IpAddr>>> = Arc::new(self.config.pinned.clone());
        let mut addresses: Vec<IpAddr> = vec![IpAddr::V4(self.plan.v4.wall_inner)];
        if let Some(v6) = &self.plan.v6 {
            addresses.push(IpAddr::V6(v6.wall_inner));
        }
        for address in addresses {
            let udp = UdpSocket::bind(SocketAddr::new(address, 53)).map_err(|error| {
                Error::io(
                    format!("the resolver of the wall cannot listen on {address}"),
                    error,
                )
            })?;
            let tcp = TcpListener::bind(SocketAddr::new(address, 53)).map_err(|error| {
                Error::io(
                    format!("the resolver of the wall cannot listen on {address}"),
                    error,
                )
            })?;
            {
                let (shared, pinned) = (Arc::clone(shared), Arc::clone(&pinned));
                thread::spawn(move || serve_udp(&udp, &shared, &pinned));
            }
            {
                let (shared, pinned) = (Arc::clone(shared), Arc::clone(&pinned));
                thread::spawn(move || serve_tcp(&tcp, &shared, &pinned));
            }
        }
        Ok(())
    }

    fn sentinels(&self) -> (Ipv4Addr, Ipv4Addr) {
        let routed = self.config.sentinel_v4;
        let unrouted = Ipv4Addr::from(u32::from(routed) - 1);
        (routed, unrouted)
    }

    fn selftest_prepare(&mut self, shared: &Shared) -> Result<(), Error> {
        let (routed, _) = self.sentinels();
        self.tools.ip(&[
            "route",
            "add",
            &format!("{routed}/32"),
            "via",
            &self.plan.v4.host_up.to_string(),
            "dev",
            UPLINK_IF,
            "onlink",
        ])?;
        self.test_routes.push(format!("{routed}/32"));
        if let (Some(sentinel), Some(v6)) = (self.config.sentinel_v6, &self.plan.v6) {
            self.tools.ip(&[
                "-6",
                "route",
                "add",
                &format!("{sentinel}/128"),
                "via",
                &v6.host_up.to_string(),
                "dev",
                UPLINK_IF,
                "onlink",
            ])?;
            self.test_routes.push(format!("{sentinel}/128"));
        }
        let counts = shared
            .observer
            .lock()
            .map_err(|_| Error::Setup("the watch broke".to_owned()))?
            .counts();
        let dropped = nft_counter(&self.tools, nftscript::COUNTER_REFUSED).unwrap_or(0);
        self.selftest_base = Some((counts.refused, dropped));
        Ok(())
    }

    fn selftest_check(&mut self, shared: &Shared) -> (bool, String) {
        let Some((refused_before, dropped_before)) = self.selftest_base else {
            return (false, "the probe was not prepared".to_owned());
        };
        let expected = if self.config.sentinel_v6.is_some() && self.plan.v6.is_some() {
            4
        } else {
            2
        };
        let started = Instant::now();
        let (counts, violations) = loop {
            let (counts, violations) = match shared.observer.lock() {
                Ok(observer) => (observer.counts(), observer.violations().len()),
                Err(_) => return (false, "the watch broke".to_owned()),
            };
            if counts.refused >= refused_before + expected || started.elapsed() > SELFTEST_WAIT {
                break (counts, violations);
            }
            thread::sleep(Duration::from_millis(20));
        };
        let routes: Vec<String> = std::mem::take(&mut self.test_routes);
        for route in &routes {
            let family = if route.contains(':') { "-6" } else { "-4" };
            let _ = self.tools.ip(&[family, "route", "del", route]);
        }
        let dropped = nft_counter(&self.tools, nftscript::COUNTER_REFUSED).unwrap_or(0);
        let outcome = judge_selftest(&Selftest {
            expected,
            seen_refused: counts.refused.saturating_sub(refused_before),
            violations: u64::try_from(violations).unwrap_or(u64::MAX),
            left_the_wall: counts.left_the_wall,
            unexpected_on_uplink: counts.unexpected_on_uplink,
            dropped_by_the_rules: dropped.saturating_sub(dropped_before),
        });
        let detail = match outcome {
            Ok(detail) => detail,
            Err(problem) => return (false, problem),
        };
        thread::sleep(Duration::from_millis(300));
        if let Ok(mut observer) = shared.observer.lock() {
            observer.forget_connections();
        }
        self.rebase();
        (true, detail)
    }

    /// Takes the links down. What the program's side still sends then (reports of its own kernel, sent after the program
    /// ended) is dropped before it is counted, so the count of the kernel and the watch can be made equal.
    fn silence(&self) {
        for link in [INNER_IF, UPLINK_IF] {
            let _ = self.tools.ip(&["link", "set", link, "down"]);
        }
    }

    /// Waits until the watch has seen as many frames as the kernel counted, and until that stays so for a moment,
    /// so that the last frames are not mistaken for lost ones.
    fn settle(&self, shared: &Shared) {
        let started = Instant::now();
        let mut steady = 0;
        while started.elapsed() < Duration::from_secs(3) && steady < 3 {
            let Ok(counts) = shared.observer.lock().map(|observer| observer.counts()) else {
                return;
            };
            let rx = link_packets(&self.tools, INNER_IF).map(|(rx, _)| rx);
            let tx = link_packets(&self.tools, UPLINK_IF).map(|(_, tx)| tx);
            let equal = rx.is_ok_and(|rx| rx == counts.from_program)
                && tx.is_ok_and(|tx| tx == counts.left_the_wall + counts.unexpected_on_uplink);
            steady = if equal { steady + 1 } else { 0 };
            thread::sleep(Duration::from_millis(60));
        }
    }

    fn finish(&mut self, shared: &Shared) -> WallFinal {
        let (counts, groups, other_groups, violations) = match shared.observer.lock() {
            Ok(observer) => (
                observer.counts(),
                observer
                    .groups()
                    .iter()
                    .map(|((target, verdict), count)| GroupWire {
                        target: *target,
                        verdict: *verdict,
                        count: *count,
                    })
                    .collect::<Vec<_>>(),
                observer.other_groups(),
                observer.violations().to_vec(),
            ),
            Err(_) => (crate::flows::Counts::default(), Vec::new(), 0, Vec::new()),
        };
        let rx = link_packets(&self.tools, INNER_IF).ok().map(|(rx, _)| rx);
        let tx = link_packets(&self.tools, UPLINK_IF).ok().map(|(_, tx)| tx);
        let rate_dropped = nft_counter(&self.tools, nftscript::COUNTER_RATE)
            .map(|now| now.saturating_sub(self.nft_rate_base));
        let names = shared.names.lock().map_or_else(
            |_| Vec::new(),
            |names| {
                names
                    .iter()
                    .map(|((name, outcome), count)| (name.clone(), outcome.clone(), *count))
                    .collect()
            },
        );
        WallFinal {
            counts,
            program_frames_counted_by_kernel: rx,
            program_frames_lost_by_kernel: link_lost(&self.tools, INNER_IF),
            uplink_frames_counted_by_kernel: tx,
            groups,
            other_groups,
            violations,
            rate_dropped,
            invalid_dropped: nft_counter(&self.tools, nftscript::COUNTER_INVALID),
            watch_dropped: super::capture::dropped(&shared.watch).ok().map(u64::from),
            names,
            closed_by_the_wall: shared.closed.load(Ordering::SeqCst),
        }
    }
}

fn watch(shared: &Shared) {
    let mut buffer = vec![0u8; KEPT_OF_A_FRAME];
    loop {
        match super::capture::receive(&shared.watch, &mut buffer) {
            Ok(seen) => {
                let frame = buffer
                    .get(..seen.length.min(KEPT_OF_A_FRAME))
                    .unwrap_or(&[]);
                let inner = shared.inner_link.load(Ordering::SeqCst);
                let uplink = shared.uplink_link.load(Ordering::SeqCst);
                let event = match shared.observer.lock() {
                    Ok(mut observer) => {
                        if seen.link == inner && !seen.outgoing {
                            observer.watch_program(frame)
                        } else if seen.link == uplink && seen.outgoing {
                            observer.watch_uplink(frame)
                        } else if seen.link == uplink {
                            observer.watch_downlink(frame);
                            None
                        } else {
                            None
                        }
                    }
                    Err(_) => return,
                };
                if let Some(event) = event {
                    let urgent = !matches!(
                        event,
                        Event::Connection {
                            verdict: Verdict::Allowed | Verdict::Refused,
                            ..
                        }
                    );
                    shared.out.send(&FromWall::Event { event }, urgent);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                if shared.stop.load(Ordering::SeqCst) {
                    return;
                }
            }
            Err(error) => {
                shared.out.send(
                    &FromWall::Failed {
                        reason: format!("the watch stopped: {error}"),
                    },
                    true,
                );
                return;
            }
        }
    }
}

fn link_index(tools: &Tools, name: &str) -> Option<u32> {
    let text = tools.ip(&["-j", "link", "show", "dev", name]).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    u32::try_from(value.get(0)?.get("ifindex")?.as_u64()?).ok()
}

fn note_name(shared: &Shared, name: &str, outcome: &str) {
    let name: String = clean(name).chars().take(120).collect();
    let Ok(mut names) = shared.names.lock() else {
        return;
    };
    let key = (name.clone(), outcome.to_owned());
    if let Some(count) = names.get_mut(&key) {
        *count += 1;
        return;
    }
    if names.len() >= MAX_NAMES {
        return;
    }
    names.insert(key, 1);
    drop(names);
    shared.out.send(
        &FromWall::Name {
            name,
            outcome: outcome.to_owned(),
        },
        false,
    );
}

fn reply(query: &[u8], shared: &Shared, pinned: &BTreeMap<String, Vec<IpAddr>>) -> Option<Vec<u8>> {
    match dnswire::parse(query) {
        Ok(parsed) => {
            let (answer, outcome) = dnswire::answer(&parsed, pinned);
            let label = match outcome {
                Outcome::Answered => "answered",
                Outcome::UnknownName => "refused",
                Outcome::Unsupported => "unsupported",
            };
            note_name(shared, &parsed.name, label);
            Some(answer)
        }
        Err((Some(id), _)) => {
            note_name(shared, "?", "malformed");
            Some(dnswire::format_error(id, Rcode::FormErr))
        }
        Err((None, _)) => None,
    }
}

fn serve_udp(socket: &UdpSocket, shared: &Shared, pinned: &BTreeMap<String, Vec<IpAddr>>) {
    let mut buffer = [0u8; 1500];
    loop {
        let Ok((count, from)) = socket.recv_from(&mut buffer) else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        let Some(query) = buffer.get(..count) else {
            continue;
        };
        if let Some(answer) = reply(query, shared, pinned) {
            let _ = socket.send_to(&answer, from);
        }
    }
}

fn serve_tcp(
    listener: &TcpListener,
    shared: &Arc<Shared>,
    pinned: &Arc<BTreeMap<String, Vec<IpAddr>>>,
) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if shared.tcp_sessions.fetch_add(1, Ordering::SeqCst) >= 8 {
            shared.tcp_sessions.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (shared, pinned) = (Arc::clone(shared), Arc::clone(pinned));
        thread::spawn(move || {
            let _ = tcp_session(stream, &shared, &pinned);
            shared.tcp_sessions.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn tcp_session(
    mut stream: TcpStream,
    shared: &Shared,
    pinned: &BTreeMap<String, Vec<IpAddr>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    for _ in 0..4 {
        let mut length = [0u8; 2];
        stream.read_exact(&mut length)?;
        let length = usize::from(u16::from_be_bytes(length));
        if length > 600 {
            return Ok(());
        }
        let mut query = vec![0u8; length];
        stream.read_exact(&mut query)?;
        if let Some(answer) = reply(&query, shared, pinned) {
            stream.write_all(&u16::try_from(answer.len()).unwrap_or(0).to_be_bytes())?;
            stream.write_all(&answer)?;
        }
    }
    Ok(())
}

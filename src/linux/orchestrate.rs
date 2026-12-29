use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use serde_json::json;

use crate::addrplan::{self, Plan};
use crate::error::Error;
use crate::flows::{Event, Verdict};
use crate::linux::nat::HostNat;
use crate::linux::sys::{now_millis, random_u64, sysctl_read, sysctl_set};
use crate::linux::tools::Tools;
use crate::names;
use crate::netscript;
use crate::proof::{Evidence, Proof, judge};
use crate::protocol::{
    FromJail, FromWall, JailConfig, ToJail, ToWall, UserSpec, WallConfig, WallFinal, spans_to_wire,
};
use crate::ranges::{Family, Span, SpanSet};
use crate::record::{Record, file_name};
use crate::report;
use crate::resolve;
use crate::scope::{Decision, Moment, Policy, Resolved, Scope};
use crate::text::clean;

const STEP: Duration = Duration::from_secs(30);
const GRACE: Duration = Duration::from_secs(8);
const NAME_WATCH: Duration = Duration::from_secs(15);
const MIN_RUN: i64 = 3_000;
const MAX_ROUTES: usize = 20_000;
const NOBODY: u32 = 65_534;

pub struct RunOptions {
    pub scope: PathBuf,
    pub record: Option<PathBuf>,
    pub hide: Vec<String>,
    pub quiet: bool,
    pub as_root: bool,
    pub program: Vec<OsString>,
}

enum Msg {
    Wall(FromWall),
    WallGone(String),
    Jail(FromJail),
    JailGone(String),
    NameMoved(String, Vec<IpAddr>),
    DenyMoved(String, Vec<IpAddr>),
}

struct Parts {
    wall: Option<Child>,
    jail: Option<Child>,
}

impl Drop for Parts {
    fn drop(&mut self) {
        for child in [self.jail.as_mut(), self.wall.as_mut()]
            .into_iter()
            .flatten()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn always(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

struct Say {
    quiet: bool,
}

impl Say {
    fn line(&self, text: &str) {
        if !self.quiet {
            let _ = writeln!(std::io::stderr(), "{text}");
        }
    }
}

struct Prepared<'a> {
    options: &'a RunOptions,
    scope: Scope,
    now: Timestamp,
    close_at: Timestamp,
    tools: Tools,
    resolved: Resolved,
    policy: Policy,
    pinned: BTreeMap<String, Vec<IpAddr>>,
    plan: Plan,
    sentinel_v4: Ipv4Addr,
    sentinel_v6: Option<Ipv6Addr>,
    user: Option<UserSpec>,
    signal_flag: Arc<AtomicBool>,
    signal_number: Arc<AtomicI32>,
}

/// The wall as it stands when the program may start: the parts, the pipes to them and the one table of the host.
struct Session {
    caveats: Vec<String>,
    _nat: HostNat,
    _parts: Parts,
    receiver: Receiver<Msg>,
    sender: Sender<Msg>,
    wall: File,
    jail: File,
}

pub fn run(options: &RunOptions) -> Result<i32, Error> {
    let say = Say {
        quiet: options.quiet,
    };
    let prepared = prepare(options)?;
    let mut record = open_record(
        options,
        &prepared.scope,
        prepared.now,
        prepared.user.as_ref(),
    )?;
    record.line(
        &report::start_event(
            &prepared.scope,
            &prepared.policy,
            &prepared.resolved,
            &report::StartFacts {
                program: options.program.first().map(OsString::as_os_str),
                arguments: options.program.len().saturating_sub(1),
                user: prepared.user.as_ref().map(|user| user.name.as_str()),
                now: prepared.now,
                close_at: prepared.close_at,
            },
        ),
        true,
    );
    for (name, addresses) in &prepared.pinned {
        record.line(&json!({"event": "name", "time": stamp(), "name": clean(name), "status": "pinned", "addresses": addresses}), false);
    }
    let attempt = launch(&prepared, &say, &mut record);
    if let Err(error) = &attempt {
        record.line(
            &json!({"event": "not_finished", "time": stamp(), "reason": clean(&error.to_string())}),
            true,
        );
    }
    attempt
}

fn check_moment(scope: &Scope, now: Timestamp) -> Result<(), Error> {
    match scope.moment(now) {
        Moment::Open => {}
        Moment::Ended => {
            return Err(Error::Setup(format!(
                "the scope ended {}: nothing is started",
                scope.until_text
            )));
        }
        Moment::OutsideHours => {
            let next = scope
                .hours
                .as_ref()
                .and_then(|hours| hours.next_start(now).map(|at| hours.local(at)))
                .unwrap_or_default();
            return Err(Error::Setup(format!(
                "outside the hours of the scope: nothing is started, the next window opens {next}"
            )));
        }
    }
    Ok(())
}

/// Everything that is looked at before anything is made. A refusal here leaves nothing behind.
fn prepare(options: &RunOptions) -> Result<Prepared<'_>, Error> {
    let signal_flag = Arc::new(AtomicBool::new(false));
    let signal_number = Arc::new(AtomicI32::new(0));
    watch_signals(&signal_flag, &signal_number)?;
    let scope = Scope::load(&options.scope)?;
    let now = Timestamp::now();
    check_moment(&scope, now)?;
    let Some(program_name) = options.program.first() else {
        return Err(Error::Usage("no program to run".to_owned()));
    };
    if !program_exists(program_name) {
        let shown = clean(&program_name.to_string_lossy());
        if std::path::Path::new(program_name).is_file() {
            return Err(Error::NotRunnable(format!(
                "{shown}: is a file but not a program that can be run"
            )));
        }
        return Err(Error::Program(format!("{shown}: not found")));
    }
    if !rustix::process::geteuid().is_root() {
        return Err(Error::Setup(
            "this needs root rights to make a network of its own: run it with sudo".to_owned(),
        ));
    }
    let tools = Tools::find()?;
    check_forwarding(scope.allow.iter().any(
        |entry| matches!(entry, crate::scope::Entry::Net { span, .. } if span.family == Family::V6),
    ))?;

    let found = names::resolve(&scope, &resolve::lookup);
    if !found.refusals.is_empty() {
        return Err(Error::Setup(found.refusals.join("\n")));
    }
    let (resolved, warnings) = (found.resolved, found.warnings);
    let policy = Policy::new(&scope, &resolved);
    if policy.allowed().is_empty() {
        return Err(Error::Setup(
            "nothing on the list can be reached: the ranges and names leave no address".to_owned(),
        ));
    }
    let routes =
        policy.allowed().prefix_count(Family::V4) + policy.allowed().prefix_count(Family::V6);
    if routes > MAX_ROUTES {
        return Err(Error::Setup(format!(
            "the scope needs {routes} separate routes once the denied addresses are cut out, and {MAX_ROUTES} is the most: write wider ranges or fewer holes"
        )));
    }
    let (pinned, pin_warnings) = names::pinned(&resolved, &policy);
    for warning in warnings.iter().chain(&pin_warnings) {
        always(&format!("warning: {warning}"));
    }
    let want_v6 = policy.allowed().has_family(Family::V6);
    check_forwarding(want_v6)?;
    for warning in host_rule_warnings(&tools) {
        always(&format!("warning: {warning}"));
    }

    let close_at = scope.closes_at(now);
    if close_at.as_millisecond() - now_millis() < MIN_RUN {
        return Err(Error::Setup(
            "the scope closes in a moment: nothing is started".to_owned(),
        ));
    }
    let user = invoking_user(options.as_root)?;
    let mut avoid = policy.mentioned();
    for span in host_taken(&tools)?.all_spans() {
        avoid.add(span);
    }
    let mut random = || random_u64().unwrap_or(0x5eed);
    let seed = random();
    let plan = addrplan::plan(seed, &avoid, want_v6, &mut random).map_err(Error::Setup)?;
    let (sentinel_v4, sentinel_v6) = sentinels(policy.allowed(), want_v6)?;
    Ok(Prepared {
        options,
        scope,
        now,
        close_at,
        tools,
        resolved,
        policy,
        pinned,
        plan,
        sentinel_v4,
        sentinel_v6,
        user,
        signal_flag,
        signal_number,
    })
}

fn launch(prepared: &Prepared<'_>, say: &Say, record: &mut Record) -> Result<i32, Error> {
    let mut session = make_wall(prepared)?;
    let detail = test_wall(prepared, &mut session)?;
    let scope = &prepared.scope;
    say.line(&report::header(scope));
    for line in report::understood(scope, &prepared.resolved, &prepared.policy) {
        say.line(&line);
    }
    say.line(&format!(
        "wall: on and tested ({detail}); {} pinned; the program runs {}",
        report::counted(prepared.pinned.len(), "name", "names"),
        prepared.user.as_ref().map_or(
            "as root, with only the right to send raw packets, because it was asked for".to_owned(),
            |user| if user.uid == NOBODY {
                format!(
                    "as {} (started as root without sudo: --as-root keeps root)",
                    clean(&user.name)
                )
            } else {
                format!("as {}", clean(&user.name))
            }
        )
    ));
    if let Some(rate) = scope.rate {
        say.line(&format!(
            "rate: at most {rate} new connections a second, and a tenth of that more at once"
        ));
    }
    record.line(
        &json!({"event": "ready", "time": stamp(), "selftest": detail}),
        true,
    );
    send_line(&mut session.jail, &ToJail::Go)?;
    let init_pid = match expect_jail(
        &session.receiver,
        &prepared.signal_flag,
        "program start",
        |message| matches!(message, FromJail::Started { .. } | FromJail::Exited { .. }),
    )? {
        FromJail::Started { init_pid } => init_pid,
        _ => 0,
    };

    let watcher_stop = Arc::new(AtomicBool::new(false));
    start_name_watch(
        &prepared.pinned,
        &prepared.resolved.deny,
        &session.sender,
        &watcher_stop,
    );
    let mut outcome = supervise(
        &session.receiver,
        &mut session.wall,
        &mut session.jail,
        record,
        &prepared.policy,
        &Supervision {
            close_at_ms: prepared.close_at.as_millisecond(),
            signal_flag: &prepared.signal_flag,
            signal_number: &prepared.signal_number,
            init_pid,
        },
    );
    watcher_stop.store(true, Ordering::SeqCst);
    outcome.caveats.extend(session.caveats.iter().cloned());

    send_line(&mut session.wall, &ToWall::Finish).ok();
    let final_data = wait_final(&session.receiver, record, &prepared.policy, &mut outcome);
    let record_path = record.path().display().to_string();
    Ok(conclude(
        say,
        record,
        &record_path,
        scope,
        &outcome,
        final_data.as_deref(),
    ))
}

fn jail_config(prepared: &Prepared<'_>) -> JailConfig {
    JailConfig {
        user: prepared.user.clone(),
        hide: prepared.options.hide.clone(),
        resolver_v4: prepared.plan.v4.wall_inner,
        resolver_v6: prepared.plan.v6.as_ref().map(|v6| v6.wall_inner),
    }
}

/// Takes the table of the host, starts the wall and the jail and gives each its configuration.
fn make_wall(prepared: &Prepared<'_>) -> Result<Session, Error> {
    let host_interface = format!("sw{}", std::process::id());
    let table = format!("scopewall{}", std::process::id());
    let nat = HostNat::create(&table, &host_interface, 1)?;
    let mut parts = Parts {
        wall: None,
        jail: None,
    };
    let (sender, receiver) = mpsc::channel::<Msg>();
    let flag = &prepared.signal_flag;

    let (mut wall, wall_out) = spawn_part(
        &mut parts.wall,
        "__wall",
        &[],
        Stdio::null(),
        Stdio::null(),
        Stdio::piped(),
    )?;
    spawn_reader(
        wall_out,
        &sender,
        |line| {
            serde_json::from_str::<FromWall>(line)
                .map(Msg::Wall)
                .map_err(|_| ())
        },
        Msg::WallGone,
    );
    let plan = &prepared.plan;
    send_line(
        &mut wall,
        &WallConfig {
            host_interface: host_interface.clone(),
            plan: plan.clone(),
            allowed: spans_to_wire(prepared.policy.allowed()),
            rate: prepared.scope.rate,
            close_at_ms: prepared.close_at.as_millisecond(),
            pinned: prepared.pinned.clone(),
            sentinel_v4: prepared.sentinel_v4,
            sentinel_v6: prepared.sentinel_v6,
        },
    )?;
    expect_wall(&receiver, flag, "start", |message| {
        matches!(message, FromWall::Ready)
    })?;

    let mut jail_arguments: Vec<OsString> = vec![OsString::from("--")];
    jail_arguments.extend(prepared.options.program.iter().cloned());
    let (mut jail, jail_out) = spawn_part(
        &mut parts.jail,
        "__jail",
        &jail_arguments,
        Stdio::inherit(),
        Stdio::inherit(),
        Stdio::inherit(),
    )?;
    spawn_reader(
        jail_out,
        &sender,
        |line| {
            serde_json::from_str::<FromJail>(line)
                .map(Msg::Jail)
                .map_err(|_| ())
        },
        Msg::JailGone,
    );
    send_line(&mut jail, &jail_config(prepared))?;
    expect_jail(&receiver, flag, "start", |message| {
        matches!(message, FromJail::Ready)
    })?;

    let jail_pid = pid_of(parts.jail.as_ref())?;
    send_line(
        &mut wall,
        &ToWall::Link {
            jail_pid,
            host_pid: i32::try_from(std::process::id()).unwrap_or(0),
        },
    )?;
    expect_wall(&receiver, flag, "link", |message| {
        matches!(message, FromWall::Linked)
    })?;
    configure_host(&prepared.tools, plan, &host_interface)?;
    send_line(&mut jail, &ToJail::Net { plan: plan.clone() })?;
    let configured = expect_jail(&receiver, flag, "network of the program", |message| {
        matches!(message, FromJail::Configured { .. })
    })?;
    let caveats = match configured {
        FromJail::Configured { caveats } => caveats,
        _ => Vec::new(),
    };
    Ok(Session {
        caveats,
        _nat: nat,
        _parts: parts,
        receiver,
        sender,
        wall,
        jail,
    })
}

/// The wall tests itself: probes from the program side to addresses that are not on the list must be refused and must not leave.
fn test_wall(prepared: &Prepared<'_>, session: &mut Session) -> Result<String, Error> {
    let flag = &prepared.signal_flag;
    send_line(&mut session.wall, &ToWall::SelftestPrepare)?;
    expect_wall(&session.receiver, flag, "test", |message| {
        matches!(message, FromWall::SelftestPrepared)
    })?;
    send_line(
        &mut session.jail,
        &ToJail::SelftestSend {
            v4: prepared.sentinel_v4,
            v6: prepared.sentinel_v6,
        },
    )?;
    expect_jail(&session.receiver, flag, "test", |message| {
        matches!(message, FromJail::SelftestSent)
    })?;
    send_line(&mut session.wall, &ToWall::SelftestCheck)?;
    match expect_wall(&session.receiver, flag, "test", |message| {
        matches!(message, FromWall::SelftestChecked { .. })
    })? {
        FromWall::SelftestChecked { ok: true, detail } => Ok(detail),
        FromWall::SelftestChecked { detail, .. } => Err(Error::Setup(format!(
            "the wall failed its own test: {detail}"
        ))),
        _ => Err(Error::Setup("the wall did not test itself".to_owned())),
    }
}

struct Supervision<'a> {
    close_at_ms: i64,
    signal_flag: &'a AtomicBool,
    signal_number: &'a AtomicI32,
    init_pid: i32,
}

#[derive(Default)]
struct Outcome {
    exit_code: Option<i32>,
    stopped_by_scope: bool,
    stopped_by_signal: bool,
    got_out: bool,
    wall_lost: Option<String>,
    jail_lost: Option<String>,
    caveats: Vec<String>,
}

/// What goes on while the program runs: the parts speak, the clock runs, signals come in.
struct Watch<'a> {
    wall: &'a mut File,
    jail: &'a mut File,
    record: &'a mut Record,
    policy: &'a Policy,
    outcome: Outcome,
    closing: Option<Instant>,
    killed: bool,
    signalled: bool,
    name_reports: BTreeMap<String, Vec<IpAddr>>,
}

impl Watch<'_> {
    fn stop_hard(&mut self) {
        if !self.killed {
            self.killed = true;
            send_line(self.jail, &ToJail::Stop { kill: true }).ok();
        }
    }

    fn clock(&mut self, context: &Supervision<'_>) {
        if context.signal_flag.load(Ordering::SeqCst) && !self.signalled {
            self.signalled = true;
            self.outcome.stopped_by_signal = true;
            let number = context.signal_number.load(Ordering::SeqCst);
            send_line(self.jail, &ToJail::Signal { number }).ok();
            self.closing.get_or_insert_with(Instant::now);
        }
        if self.closing.is_none() && now_millis() >= context.close_at_ms {
            self.outcome.stopped_by_scope = true;
            always("the scope has ended: the wall is closed and the program is stopped");
            self.record
                .line(&json!({"event": "scope_ended", "time": stamp()}), true);
            send_line(self.wall, &ToWall::Close).ok();
            send_line(self.jail, &ToJail::Stop { kill: false }).ok();
            self.closing = Some(Instant::now());
        }
        if self.closing.is_some_and(|since| since.elapsed() > GRACE) {
            self.stop_hard();
        }
    }

    fn on_wall(&mut self, message: FromWall) {
        match message {
            FromWall::Event { event } => {
                if handle_event(&event, self.record, self.policy) {
                    self.outcome.got_out = true;
                    if !self.killed {
                        send_line(self.wall, &ToWall::Close).ok();
                    }
                    self.stop_hard();
                }
            }
            FromWall::Name {
                name,
                outcome: what,
            } => {
                self.record.line(
                    &json!({"event": "asked", "time": stamp(), "name": name, "outcome": what}),
                    false,
                );
            }
            FromWall::Closed => {
                self.record
                    .line(&json!({"event": "wall_closed", "time": stamp()}), true);
            }
            FromWall::Failed { reason } => {
                self.outcome.wall_lost = Some(reason);
                self.stop_hard();
            }
            _ => {}
        }
    }

    fn on_deny_moved(&mut self, name: &str, addresses: &[IpAddr]) {
        let inside: Vec<String> = addresses
            .iter()
            .filter(|address| self.policy.permits(**address))
            .map(ToString::to_string)
            .collect();
        always(&format!(
            "the excluded name {} now answers differently: {}",
            clean(name),
            addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        self.record.line(&json!({"event": "name", "time": stamp(), "name": clean(name), "status": "excluded_name_changed", "now": addresses}), true);
        if !inside.is_empty() {
            self.outcome.caveats.push(format!(
                "the excluded name {} moved to {}, which is on the list",
                clean(name),
                inside.join(", ")
            ));
            if !self.killed {
                send_line(self.wall, &ToWall::Close).ok();
            }
            self.stop_hard();
        }
    }

    fn on_name_moved(&mut self, name: String, addresses: Vec<IpAddr>) {
        if self.name_reports.get(&name) == Some(&addresses) {
            return;
        }
        let verdicts: Vec<String> = addresses
            .iter()
            .map(|address| match self.policy.decide(*address) {
                Decision::Allowed { by } => format!("{address} is allowed by {}", clean(&by)),
                _ => format!("{address} is refused"),
            })
            .collect();
        always(&format!(
            "the name {} now answers differently: {}; the program still gets the answer of the start",
            clean(&name),
            verdicts.join(", ")
        ));
        self.record.line(&json!({"event": "name", "time": stamp(), "name": clean(&name), "status": "changed", "now": addresses, "verdicts": verdicts}), true);
        self.name_reports.insert(name, addresses);
    }
}

fn supervise(
    receiver: &Receiver<Msg>,
    wall: &mut File,
    jail: &mut File,
    record: &mut Record,
    policy: &Policy,
    context: &Supervision<'_>,
) -> Outcome {
    let mut watch = Watch {
        wall,
        jail,
        record,
        policy,
        outcome: Outcome::default(),
        closing: None,
        killed: false,
        signalled: false,
        name_reports: BTreeMap::new(),
    };
    let _ = context.init_pid;
    loop {
        watch.clock(context);
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(Msg::Wall(message)) => watch.on_wall(message),
            Ok(Msg::WallGone(reason)) => {
                watch.outcome.wall_lost.get_or_insert(reason);
                watch.stop_hard();
            }
            Ok(Msg::Jail(FromJail::Exited { code })) => {
                watch.outcome.exit_code = Some(code);
                return watch.outcome;
            }
            Ok(Msg::Jail(FromJail::Failed { reason }) | Msg::JailGone(reason)) => {
                watch.outcome.jail_lost = Some(reason);
                return watch.outcome;
            }
            Ok(Msg::NameMoved(name, addresses)) => watch.on_name_moved(name, addresses),
            Ok(Msg::DenyMoved(name, addresses)) => watch.on_deny_moved(&name, &addresses),
            Ok(Msg::Jail(_)) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return watch.outcome,
        }
    }
}

fn handle_event(event: &Event, record: &mut Record, policy: &Policy) -> bool {
    match event {
        Event::Connection { target, verdict } => {
            let why = match (verdict, target.destination) {
                (_, Some(address)) => Some(report::reason_text(&policy.decide(address))),
                (Verdict::Refused, None) => Some("not an internet packet".to_owned()),
                (Verdict::Allowed, None) => None,
            };
            record.line(
                &json!({"event": "connection", "time": stamp(), "verdict": verdict, "protocol": target.proto.name(), "destination": target.destination, "port": target.port, "why": why}),
                false,
            );
            false
        }
        Event::Violation { target } => {
            always(&format!(
                "GOT OUT: the program sent a packet to {} that is not on the list. The program is stopped.",
                clean(&target.describe())
            ));
            record.line(&json!({"event": "violation", "time": stamp(), "protocol": target.proto.name(), "destination": target.destination, "port": target.port}), true);
            true
        }
        Event::Unexpected { what } => {
            always(&format!("unexpected: {}", clean(what)));
            record.line(
                &json!({"event": "unexpected", "time": stamp(), "what": clean(what)}),
                true,
            );
            false
        }
    }
}

fn wait_final(
    receiver: &Receiver<Msg>,
    record: &mut Record,
    policy: &Policy,
    outcome: &mut Outcome,
) -> Option<Box<WallFinal>> {
    if outcome.wall_lost.is_some() {
        return None;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(Msg::Wall(FromWall::Final { data })) => return Some(data),
            Ok(Msg::Wall(FromWall::Event { event })) => {
                if handle_event(&event, record, policy) {
                    outcome.got_out = true;
                }
            }
            Ok(Msg::Wall(FromWall::Name {
                name,
                outcome: what,
            })) => {
                record.line(
                    &json!({"event": "asked", "time": stamp(), "name": name, "outcome": what}),
                    false,
                );
            }
            Ok(Msg::WallGone(reason)) => {
                outcome.wall_lost.get_or_insert(reason);
                return None;
            }
            Err(RecvTimeoutError::Disconnected) => return None,
            _ => {}
        }
    }
    None
}

fn conclude(
    say: &Say,
    record: &mut Record,
    record_path: &str,
    scope: &Scope,
    outcome: &Outcome,
    final_data: Option<&WallFinal>,
) -> i32 {
    let mut evidence = Evidence {
        watched_from_before_start: true,
        caveats: outcome.caveats.clone(),
        ..Evidence::default()
    };
    if let Some(data) = final_data {
        evidence.counts = data.counts;
        evidence.program_frames_counted_by_kernel = data.program_frames_counted_by_kernel;
        evidence.program_frames_lost_by_kernel = data.program_frames_lost_by_kernel;
        evidence.uplink_frames_counted_by_kernel = data.uplink_frames_counted_by_kernel;
        evidence.wall_reported_the_end = true;
        for group in &data.groups {
            record.line(
                &json!({"event": "group", "verdict": group.verdict, "protocol": group.target.proto.name(), "destination": group.target.destination, "port": group.target.port, "connections": group.count}),
                true,
            );
        }
        evidence.lost_by_the_watcher = data.watch_dropped.is_some_and(|dropped| dropped > 0);
        for note in report::notes(data) {
            always(&note);
        }
        if let Some(dropped) = data.rate_dropped
            && dropped > 0
        {
            always(&format!(
                "rate: {dropped} packets that opened a connection were dropped over the limit of {} a second",
                scope.rate.unwrap_or(0)
            ));
        }
    }
    let proof = judge(&evidence);
    let all_well = proof == Proof::Inside
        && !outcome.stopped_by_scope
        && outcome.wall_lost.is_none()
        && outcome.jail_lost.is_none();
    if all_well {
        say.line(&report::refused_line(final_data));
        say.line(&report::proof_text(&proof, &evidence.counts));
    } else {
        always(&report::refused_line(final_data));
        always(&report::proof_text(&proof, &evidence.counts));
    }
    if let Some(reason) = &outcome.wall_lost {
        always(&format!("the wall stopped: {}", clean(reason)));
    }
    if let Some(reason) = &outcome.jail_lost {
        always(&format!("the program side stopped: {}", clean(reason)));
    }
    if outcome.stopped_by_scope {
        always("the program was stopped because the scope ended");
    }
    let code = report::exit_code(
        &proof,
        outcome.stopped_by_scope,
        outcome.got_out,
        outcome.exit_code,
        record.failed(),
    );
    let end = report::EndFacts {
        program_exit: outcome.exit_code,
        stopped_by_scope: outcome.stopped_by_scope,
        stopped_by_signal: outcome.stopped_by_signal,
        proof: &proof,
        counts: &evidence.counts,
        rate_dropped: final_data.and_then(|data| data.rate_dropped),
        invalid_dropped: final_data.and_then(|data| data.invalid_dropped),
        truncated: record.truncated(),
        time: Timestamp::now(),
    };
    record.line(&report::end_event(&end), true);
    if record.failed() {
        always(&format!(
            "record: {} could not be written completely (is the disk full?), so it cannot be relied on",
            clean(record_path)
        ));
        return if code == crate::EXIT_NOT_PROVEN {
            code
        } else {
            crate::EXIT_RECORD_FAILED
        };
    }
    say.line(&format!("record: {}", clean(record_path)));
    code
}

fn stamp() -> String {
    Timestamp::now().to_string()
}

fn program_exists(name: &OsString) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let bytes = name.as_bytes();
    let executable = |path: &std::path::Path| {
        std::fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    };
    if bytes.contains(&b'/') {
        return executable(std::path::Path::new(name));
    }
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| executable(&directory.join(name)))
    })
}

fn check_forwarding(want_v6: bool) -> Result<(), Error> {
    if sysctl_read("net/ipv4/ip_forward")? != "1" {
        return Err(Error::Setup("forwarding of IPv4 is off on this machine, and the wall cannot reach the network without it. scopewall never changes this setting. Turn it on yourself with: sysctl -w net.ipv4.ip_forward=1".to_owned()));
    }
    if want_v6 && sysctl_read("net/ipv6/conf/all/forwarding")? != "1" {
        return Err(Error::Setup("forwarding of IPv6 is off on this machine, and the scope has IPv6 addresses. scopewall never changes this setting. Turn it on yourself with: sysctl -w net.ipv6.conf.all.forwarding=1. When this machine learns its IPv6 route from a router, switch router advertisements to being accepted with forwarding on first, or the route is lost: see the README".to_owned()));
    }
    Ok(())
}

/// What the rules of this machine do that the wall cannot see past: forwarded packets that are dropped, addresses that are rewritten.
fn host_rule_warnings(tools: &Tools) -> Vec<String> {
    let Ok(listing) = tools.nft(&["-j", "list", "ruleset"], None) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&listing) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut rewriting = false;
    for item in value
        .get("nftables")
        .and_then(|list| list.as_array())
        .into_iter()
        .flatten()
    {
        if let Some(chain) = item.get("chain")
            && chain.get("hook").and_then(|hook| hook.as_str()) == Some("forward")
            && chain.get("policy").and_then(|policy| policy.as_str()) == Some("drop")
        {
            let table = chain
                .get("table")
                .and_then(|name| name.as_str())
                .unwrap_or("?");
            let name = chain
                .get("name")
                .and_then(|name| name.as_str())
                .unwrap_or("?");
            found.push(format!(
                "this machine drops forwarded packets by default (nft table {}, chain {}): hosts on the list may not answer unless the traffic of the wall is let through there",
                clean(table),
                clean(name)
            ));
        }
        if let Some(rule) = item.get("rule") {
            rewriting |= rule
                .get("expr")
                .and_then(|list| list.as_array())
                .into_iter()
                .flatten()
                .any(|expression| {
                    expression.get("dnat").is_some() || expression.get("redirect").is_some()
                });
        }
    }
    if rewriting {
        found.push(
            "this machine rewrites destination addresses (dnat or redirect): a packet to an address on the list may be sent elsewhere, where scopewall cannot see it".to_owned(),
        );
    }
    found
}

fn invoking_user(as_root: bool) -> Result<Option<UserSpec>, Error> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|text| text.parse::<u32>().ok())
        .filter(|uid| *uid != 0);
    let Some(uid) = uid else {
        if as_root {
            return Ok(None);
        }
        return Ok(Some(UserSpec {
            uid: NOBODY,
            gid: NOBODY,
            name: "nobody".to_owned(),
            home: "/nonexistent".to_owned(),
        }));
    };
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .map_err(|error| Error::io("could not look up the user that started this", error.into()))?;
    let Some(user) = user else {
        return Err(Error::Setup(
            "the user that started this is not in the password file".to_owned(),
        ));
    };
    Ok(Some(UserSpec {
        uid,
        gid: user.gid.as_raw(),
        name: user.name,
        home: user.dir.to_string_lossy().into_owned(),
    }))
}

fn open_record(
    options: &RunOptions,
    scope: &Scope,
    now: Timestamp,
    user: Option<&UserSpec>,
) -> Result<Record, Error> {
    let record = if let Some(path) = &options.record {
        Record::create(path)?
    } else {
        let mut attempt = 0;
        loop {
            let path = PathBuf::from(file_name(&scope.name, now, attempt));
            match Record::create(&path) {
                Ok(record) => break record,
                Err(Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::AlreadyExists && attempt < 50 =>
                {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    };
    if let Some(user) = user {
        let owner = rustix::fs::Uid::from_raw(user.uid);
        let group = rustix::fs::Gid::from_raw(user.gid);
        rustix::fs::fchown(record.file(), Some(owner), Some(group))
            .map_err(|error| Error::io("could not give the record to the user", error.into()))?;
    }
    Ok(record)
}

fn host_taken(tools: &Tools) -> Result<SpanSet, Error> {
    let mut set = SpanSet::new();
    for family in ["-4", "-6"] {
        let text = tools.ip(&["-j", family, "route", "show", "table", "all"])?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| Error::Setup("the routes of this machine cannot be read".to_owned()))?;
        for route in value.as_array().into_iter().flatten() {
            let Some(destination) = route.get("dst").and_then(|dst| dst.as_str()) else {
                continue;
            };
            if destination == "default" {
                continue;
            }
            let (address, prefix) = destination.split_once('/').unwrap_or((destination, ""));
            let Ok(address) = address.parse::<IpAddr>() else {
                continue;
            };
            let bits = if address.is_ipv4() { 32 } else { 128 };
            let prefix: u8 = prefix.parse().unwrap_or(bits);
            if let Ok(span) = Span::from_prefix(address, prefix) {
                set.add(span);
            }
        }
    }
    Ok(set)
}

fn sentinels(allowed: &SpanSet, want_v6: bool) -> Result<(Ipv4Addr, Option<Ipv6Addr>), Error> {
    let v4_candidates = [
        [192, 0, 2, 254],
        [198, 51, 100, 254],
        [203, 0, 113, 254],
        [198, 18, 255, 254],
    ];
    let v4 = v4_candidates
        .iter()
        .map(|octets| Ipv4Addr::from(*octets))
        .find(|candidate| {
            !allowed.contains(IpAddr::V4(*candidate))
                && !allowed.contains(IpAddr::V4(Ipv4Addr::from(u32::from(*candidate) - 1)))
        })
        .ok_or_else(|| Error::Setup("no address is free for the test of the wall".to_owned()))?;
    let v6 = if want_v6 {
        let candidates: [Ipv6Addr; 2] = [
            "2001:db8:ffff::fe".parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
            "2001:db8:fffe::fe".parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
        ];
        Some(
            candidates
                .into_iter()
                .find(|candidate| {
                    !allowed.contains(IpAddr::V6(*candidate))
                        && !allowed.contains(IpAddr::V6(Ipv6Addr::from(u128::from(*candidate) - 1)))
                })
                .ok_or_else(|| {
                    Error::Setup("no IPv6 address is free for the test of the wall".to_owned())
                })?,
        )
    } else {
        None
    };
    Ok((v4, v6))
}

fn configure_host(tools: &Tools, plan: &Plan, interface: &str) -> Result<(), Error> {
    if plan.v6.is_some() {
        for key in ["accept_ra", "autoconf", "accept_dad"] {
            sysctl_set(&format!("net/ipv6/conf/{interface}/{key}"), "0")?;
        }
    } else if std::path::Path::new("/proc/sys/net/ipv6/conf/all").exists() {
        sysctl_set(&format!("net/ipv6/conf/{interface}/disable_ipv6"), "1")?;
    }
    let batch = netscript::host_network(plan, interface);
    tools.ip_batch(&batch)?;
    Ok(())
}

fn watch_signals(flag: &Arc<AtomicBool>, number: &Arc<AtomicI32>) -> Result<(), Error> {
    use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    use signal_hook::iterator::Signals;
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT])
        .map_err(|error| Error::io("could not listen for signals", error))?;
    let (flag, number) = (Arc::clone(flag), Arc::clone(number));
    thread::spawn(move || {
        for received in signals.forever() {
            if flag.swap(true, Ordering::SeqCst) {
                std::process::exit(128 + received);
            }
            number.store(received, Ordering::SeqCst);
        }
    });
    Ok(())
}

fn pid_of(child: Option<&Child>) -> Result<i32, Error> {
    child
        .and_then(|child| i32::try_from(child.id()).ok())
        .ok_or_else(|| Error::Setup("a part of the wall is missing".to_owned()))
}

fn spawn_part(
    slot: &mut Option<Child>,
    role: &str,
    extra: &[OsString],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<(File, File), Error> {
    let (child_read, parent_write) = pipe_with(PipeFlags::CLOEXEC)
        .map_err(|error| Error::io("could not make a pipe", error.into()))?;
    let (parent_read, child_write) = pipe_with(PipeFlags::CLOEXEC)
        .map_err(|error| Error::io("could not make a pipe", error.into()))?;
    for end in [&child_read, &child_write] {
        fcntl_setfd(end, FdFlags::empty())
            .map_err(|error| Error::io("could not share a pipe", error.into()))?;
    }
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(role)
        .arg(child_read.as_raw_fd().to_string())
        .arg(child_write.as_raw_fd().to_string())
        .args(extra)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    let child = command.spawn().map_err(|error| {
        Error::io(
            format!("could not start a part of the wall ({role})"),
            error,
        )
    })?;
    drop((child_read, child_write));
    *slot = Some(child);
    Ok((File::from(parent_write), File::from(parent_read)))
}

fn spawn_reader(
    source: File,
    sender: &Sender<Msg>,
    parse: fn(&str) -> Result<Msg, ()>,
    gone: fn(String) -> Msg,
) {
    let sender = sender.clone();
    thread::spawn(move || {
        let mut reader = BufReader::new(source);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = sender.send(gone("its pipe closed".to_owned()));
                    return;
                }
                Ok(_) => {
                    let Ok(message) = parse(line.trim_end()) else {
                        let _ = sender.send(gone("it sent something unreadable".to_owned()));
                        return;
                    };
                    if sender.send(message).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = sender.send(gone(error.to_string()));
                    return;
                }
            }
        }
    });
}

fn send_line<T: serde::Serialize>(writer: &mut File, value: &T) -> Result<(), Error> {
    let mut text = serde_json::to_string(value)
        .map_err(|_| Error::Setup("a message of the wall cannot be written".to_owned()))?;
    text.push('\n');
    writer
        .write_all(text.as_bytes())
        .map_err(|error| Error::io("a part of the wall is gone", error))?;
    writer
        .flush()
        .map_err(|error| Error::io("a part of the wall is gone", error))
}

fn expect_wall(
    receiver: &Receiver<Msg>,
    signal: &AtomicBool,
    step: &str,
    want: impl Fn(&FromWall) -> bool,
) -> Result<FromWall, Error> {
    let deadline = Instant::now() + STEP;
    loop {
        if signal.load(Ordering::SeqCst) {
            return Err(Error::Setup(
                "stopped by a signal before the program started".to_owned(),
            ));
        }
        if Instant::now() > deadline {
            return Err(Error::Setup(format!(
                "the wall did not answer in time at step: {step}"
            )));
        }
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(Msg::Wall(FromWall::Failed { reason })) => {
                return Err(Error::Setup(format!(
                    "the wall could not be put on ({step}): {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::Wall(message)) if want(&message) => return Ok(message),
            Ok(Msg::WallGone(reason)) => {
                return Err(Error::Setup(format!(
                    "the wall stopped at step {step}: {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::JailGone(reason)) => {
                return Err(Error::Setup(format!(
                    "the program side stopped at step {step}: {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::Jail(FromJail::Failed { reason })) => {
                return Err(Error::Setup(format!(
                    "the program side could not be set up ({step}): {}",
                    clean(&reason)
                )));
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Error::Setup("the wall is gone".to_owned()));
            }
        }
    }
}

fn expect_jail(
    receiver: &Receiver<Msg>,
    signal: &AtomicBool,
    step: &str,
    want: impl Fn(&FromJail) -> bool,
) -> Result<FromJail, Error> {
    let deadline = Instant::now() + STEP;
    loop {
        if signal.load(Ordering::SeqCst) {
            return Err(Error::Setup(
                "stopped by a signal before the program started".to_owned(),
            ));
        }
        if Instant::now() > deadline {
            return Err(Error::Setup(format!(
                "the program side did not answer in time at step: {step}"
            )));
        }
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(Msg::Jail(FromJail::Failed { reason })) => {
                return Err(Error::Setup(format!(
                    "the program side could not be set up ({step}): {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::Jail(message)) if want(&message) => return Ok(message),
            Ok(Msg::JailGone(reason)) => {
                return Err(Error::Setup(format!(
                    "the program side stopped at step {step}: {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::Wall(FromWall::Failed { reason })) => {
                return Err(Error::Setup(format!(
                    "the wall could not be put on ({step}): {}",
                    clean(&reason)
                )));
            }
            Ok(Msg::WallGone(reason)) => {
                return Err(Error::Setup(format!(
                    "the wall stopped at step {step}: {}",
                    clean(&reason)
                )));
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Error::Setup("the program side is gone".to_owned()));
            }
        }
    }
}

fn start_name_watch(
    pinned: &BTreeMap<String, Vec<IpAddr>>,
    excluded: &BTreeMap<String, Vec<IpAddr>>,
    sender: &Sender<Msg>,
    stop: &Arc<AtomicBool>,
) {
    let watched: Vec<(bool, String, Vec<IpAddr>)> = pinned
        .iter()
        .map(|(name, known)| (false, name.clone(), known.clone()))
        .chain(
            excluded
                .iter()
                .map(|(name, known)| (true, name.clone(), known.clone())),
        )
        .collect();
    if watched.is_empty() {
        return;
    }
    let (sender, stop) = (sender.clone(), Arc::clone(stop));
    thread::spawn(move || {
        let mut waited = Duration::ZERO;
        loop {
            thread::sleep(Duration::from_millis(250));
            if stop.load(Ordering::SeqCst) {
                return;
            }
            waited += Duration::from_millis(250);
            if waited < NAME_WATCH {
                continue;
            }
            waited = Duration::ZERO;
            for (is_excluded, name, known) in &watched {
                if let Ok(mut now) = resolve::lookup(name) {
                    now.sort();
                    if now.iter().any(|address| !known.contains(address)) {
                        let message = if *is_excluded {
                            Msg::DenyMoved(name.clone(), now)
                        } else {
                            Msg::NameMoved(name.clone(), now)
                        };
                        let _ = sender.send(message);
                    }
                }
            }
        }
    });
}

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::error::Error;

/// The kinds of socket that a program may make. Every other family (vsock, bluetooth and the rest) is not scoped to a network
/// and would lead out of it.
const FAMILIES: [i32; 5] = [
    libc::AF_UNIX,
    libc::AF_INET,
    libc::AF_INET6,
    libc::AF_NETLINK,
    libc::AF_PACKET,
];

/// Applies a filter to this process and everything it starts, which nobody can take off again.
pub fn apply() -> Result<(), Error> {
    let fail = |what: &str, detail: String| {
        Error::Setup(format!(
            "could not limit the kinds of sockets of the program: {what}: {detail}"
        ))
    };
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|error| fail("this kind of processor", error.to_string()))?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
        let mut conditions = Vec::new();
        for family in FAMILIES {
            let condition = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                u64::try_from(family).unwrap_or(0),
            )
            .map_err(|error| fail("a condition", error.to_string()))?;
            conditions.push(condition);
        }
        let rule =
            SeccompRule::new(conditions).map_err(|error| fail("a rule", error.to_string()))?;
        rules.insert(syscall, vec![rule]);
    }
    // io_uring can make sockets without a call that the filter sees
    rules.insert(libc::SYS_io_uring_setup, Vec::new());
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(u32::try_from(libc::EPERM).unwrap_or(1)),
        arch,
    )
    .map_err(|error| fail("the filter", error.to_string()))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|error: seccompiler::BackendError| {
            fail("the program of the filter", error.to_string())
        })?;
    seccompiler::apply_filter(&program).map_err(|error| fail("applying it", error.to_string()))
}

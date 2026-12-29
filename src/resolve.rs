use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::ranges::canonical;

const LOOKUP_TIME: Duration = Duration::from_secs(10);
const MAX_ANSWERS: usize = 16;

/// Asks the resolver of this machine, once, for the addresses of a name.
/// The caller decides what to do with them and never asks again for the same run.
pub fn lookup(name: &str) -> Result<Vec<IpAddr>, String> {
    let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    lookup_with(name, &hosts)
}

/// Names are asked as complete names, so that no search domain of the machine is added to them, except
/// for the names that the hosts file of the machine holds itself.
fn lookup_with(name: &str, hosts: &str) -> Result<Vec<IpAddr>, String> {
    let (sender, receiver) = mpsc::channel();
    let asked = absolute(name, hosts);
    thread::spawn(move || {
        let answer = (asked.as_str(), 0u16).to_socket_addrs().map(|found| {
            found
                .map(|socket| canonical(socket.ip()))
                .collect::<Vec<_>>()
        });
        let _ = sender.send(answer);
    });
    match receiver.recv_timeout(LOOKUP_TIME) {
        Ok(Ok(found)) => limited(found),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("no answer in time".to_owned()),
    }
}

fn limited(mut found: Vec<IpAddr>) -> Result<Vec<IpAddr>, String> {
    found.sort();
    found.dedup();
    if found.is_empty() {
        Err("no address".to_owned())
    } else if found.len() > MAX_ANSWERS {
        Err(format!(
            "{} addresses, and {MAX_ANSWERS} is the most that can be held",
            found.len()
        ))
    } else {
        Ok(found)
    }
}

fn absolute(name: &str, hosts: &str) -> String {
    let plain = name.trim_end_matches('.');
    let in_hosts = hosts.lines().any(|line| {
        line.split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .skip(1)
            .any(|word| word.eq_ignore_ascii_case(plain))
    });
    if in_hosts {
        plain.to_owned()
    } else {
        format!("{plain}.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_of_this_machine_has_addresses_and_they_are_cleaned_and_sorted() {
        let found = lookup("localhost").unwrap();
        assert!(
            found.contains(&"127.0.0.1".parse().unwrap())
                || found.contains(&"::1".parse().unwrap())
        );
        let mut sorted = found.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(found, sorted);
    }

    #[test]
    fn names_are_asked_complete_unless_the_hosts_file_holds_them() {
        let hosts = "127.0.0.1 localhost # c\n10.0.0.5 intranet box\n";
        assert_eq!(absolute("shop.acme.example", hosts), "shop.acme.example.");
        assert_eq!(absolute("shop.acme.example.", hosts), "shop.acme.example.");
        assert_eq!(absolute("box", hosts), "box");
        assert_eq!(absolute("c", hosts), "c.");
    }

    #[test]
    fn more_answers_than_fit_is_an_error_not_a_cut() {
        let many: Vec<IpAddr> = (1..=17).map(|n| IpAddr::from([10, 9, 0, n])).collect();
        assert!(limited(many.clone()).is_err());
        assert_eq!(limited(many[..16].to_vec()).unwrap().len(), 16);
    }

    #[test]
    fn a_name_that_does_not_exist_is_an_error_not_an_empty_answer() {
        assert!(lookup("no-such-name.invalid").is_err());
    }
}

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
    let (sender, receiver) = mpsc::channel();
    let asked = name.to_owned();
    thread::spawn(move || {
        let answer = (asked.as_str(), 0u16).to_socket_addrs().map(|found| {
            found
                .map(|socket| canonical(socket.ip()))
                .collect::<Vec<_>>()
        });
        let _ = sender.send(answer);
    });
    match receiver.recv_timeout(LOOKUP_TIME) {
        Ok(Ok(mut found)) => {
            found.sort();
            found.dedup();
            found.truncate(MAX_ANSWERS);
            if found.is_empty() {
                Err("no address".to_owned())
            } else {
                Ok(found)
            }
        }
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("no answer in time".to_owned()),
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
    fn a_name_that_does_not_exist_is_an_error_not_an_empty_answer() {
        assert!(lookup("no-such-name.invalid").is_err());
    }
}

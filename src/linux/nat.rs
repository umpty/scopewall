use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::netlink::{NETFILTER, SocketAddrNetlink};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, bind, recv, send, socket, sockopt,
};

use crate::error::Error;
use crate::hostnat::{masquerade_batch, read_acks};

/// Holds the table with the one translation rule. The kernel removes the table when this is dropped or the process ends.
pub struct HostNat {
    _socket: OwnedFd,
}

impl HostNat {
    pub fn create(table: &str, interface: &str, sequence: u32) -> Result<HostNat, Error> {
        let handle =
            socket(AddressFamily::NETLINK, SocketType::RAW, Some(NETFILTER)).map_err(|error| {
                Error::io("could not talk to the firewall of the kernel", error.into())
            })?;
        bind(&handle, &SocketAddrNetlink::new(0, 0)).map_err(|error| {
            Error::io("could not talk to the firewall of the kernel", error.into())
        })?;
        sockopt::set_socket_timeout(
            &handle,
            sockopt::Timeout::Recv,
            Some(Duration::from_secs(5)),
        )
        .map_err(|error| Error::io("could not talk to the firewall of the kernel", error.into()))?;
        let batch = masquerade_batch(table, interface, sequence);
        send(&handle, &batch, SendFlags::empty())
            .map_err(|error| Error::io("could not send rules to the kernel", error.into()))?;
        let mut acknowledged = 0;
        let mut buffer = vec![0u8; 8192];
        while acknowledged < 3 {
            let (count, _) = recv(&handle, &mut buffer[..], RecvFlags::empty()).map_err(
                |error| match error {
                    Errno::AGAIN => {
                        Error::Setup("the kernel did not answer the rules for the host".to_owned())
                    }
                    other => Error::io("could not read the answer of the kernel", other.into()),
                },
            )?;
            match read_acks(buffer.get(..count).unwrap_or(&[])) {
                Ok(more) => acknowledged += more,
                Err(errno) => return Err(explain(errno)),
            }
        }
        Ok(HostNat { _socket: handle })
    }
}

fn explain(errno: i32) -> Error {
    match errno {
        1 | 13 => Error::Setup("the kernel refused the rules for the host: this needs root rights".to_owned()),
        22 | 95 => Error::Setup("the kernel cannot make a table that goes away with this process (Linux 5.12 or newer is needed)".to_owned()),
        2 | 93 | 94 => Error::Setup("the kernel has no support for address translation in nftables (the modules nf_tables and nft_masq)".to_owned()),
        other => Error::Setup(format!("the kernel refused the rules for the host (error {other})")),
    }
}

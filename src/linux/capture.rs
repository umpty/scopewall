//! The watch needs two things from the kernel that safe interfaces do not give: on which link a frame was seen and
//! in which direction, and a limit on how much of each frame is kept. This is the second place with unsafe code,
//! next to `control.rs`, and the two calls here are the whole of it.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

pub struct Seen {
    pub length: usize,
    pub link: u32,
    pub outgoing: bool,
}

const PACKET_OUTGOING: u8 = 4;
const PACKET_STATISTICS: libc::c_int = 6;

/// Reads one frame into the buffer and says where it was seen.
#[expect(
    unsafe_code,
    reason = "the link and the direction of a frame only come with the address that recvfrom fills in"
)]
pub fn receive(fd: &impl AsFd, buffer: &mut [u8]) -> io::Result<Seen> {
    let mut address = libc::sockaddr_ll {
        sll_family: 0,
        sll_protocol: 0,
        sll_ifindex: 0,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let mut size = libc::socklen_t::try_from(size_of::<libc::sockaddr_ll>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the buffer and the address are valid for the lengths that are passed, and nothing else uses them during the call.
    let count = unsafe {
        libc::recvfrom(
            fd.as_fd().as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            0,
            (&raw mut address).cast(),
            &raw mut size,
        )
    };
    let length = usize::try_from(count).map_err(|_| io::Error::last_os_error())?;
    Ok(Seen {
        length,
        link: u32::try_from(address.sll_ifindex).unwrap_or(0),
        outgoing: address.sll_pkttype == PACKET_OUTGOING,
    })
}

/// Keeps only the first bytes of every frame, so that a large frame does not take the room of many small ones.
#[expect(unsafe_code, reason = "attaching a filter needs a pointer to it")]
pub fn keep_only(fd: &impl AsFd, bytes: u32) -> io::Result<()> {
    let mut program = [libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: bytes,
    }];
    let filter = libc::sock_fprog {
        len: 1,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: the filter and the program it points to live until the call returns, and the size is that of the filter.
    let result = unsafe {
        libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const filter).cast(),
            libc::socklen_t::try_from(size_of::<libc::sock_fprog>())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// How many frames the kernel had to drop for this watch since the last time it was asked.
#[expect(unsafe_code, reason = "the count only comes through getsockopt")]
pub fn dropped(fd: &impl AsFd) -> io::Result<u32> {
    let mut stats = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut size = libc::socklen_t::try_from(size_of::<libc::tpacket_stats>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the statistics and the size are valid for the call, which writes at most `size` bytes.
    let result = unsafe {
        libc::getsockopt(
            fd.as_fd().as_raw_fd(),
            libc::SOL_PACKET,
            PACKET_STATISTICS,
            (&raw mut stats).cast(),
            &raw mut size,
        )
    };
    if result == 0 {
        Ok(stats.tp_drops)
    } else {
        Err(io::Error::last_os_error())
    }
}

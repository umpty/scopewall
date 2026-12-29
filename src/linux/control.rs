//! The pipes between the parts of the wall are inherited by number. Taking an inherited number
//! as an owned file is the one thing in this project that the compiler cannot check.

use std::fs::File;
use std::io::BufReader;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};

use crate::error::Error;

pub struct Control {
    pub reader: BufReader<File>,
    pub writer: File,
}

/// Owns the two inherited pipe ends named by the first two arguments and closes them for every program started later.
pub fn take(arguments: &[String]) -> Result<Control, Error> {
    let read = number(arguments.first())?;
    let write = number(arguments.get(1))?;
    Ok(Control {
        reader: BufReader::new(File::from(own(read)?)),
        writer: File::from(own(write)?),
    })
}

/// Owns the one inherited pipe end named by an argument, and closes it for every program started later.
pub fn take_one(argument: Option<&String>) -> Result<File, Error> {
    Ok(File::from(own(number(argument)?)?))
}

fn number(argument: Option<&String>) -> Result<RawFd, Error> {
    let value: RawFd = argument.and_then(|text| text.parse().ok()).ok_or_else(|| {
        Error::Setup("a part of the wall was started without its pipes".to_owned())
    })?;
    if value < 3 {
        return Err(Error::Setup(
            "a part of the wall was started with the wrong pipes".to_owned(),
        ));
    }
    Ok(value)
}

#[expect(
    unsafe_code,
    reason = "an inherited file number can only be owned through from_raw_fd"
)]
fn own(number: RawFd) -> Result<OwnedFd, Error> {
    let probe = File::open(format!("/proc/self/fd/{number}"))
        .map_err(|_| Error::Setup("a pipe of the wall is not open".to_owned()))?;
    drop(probe);
    // SAFETY: the parent opened this number for us and nothing else in this process uses it. The
    // check above shows that it is open, and it is taken once.
    let owned = unsafe { OwnedFd::from_raw_fd(number) };
    let flags =
        fcntl_getfd(&owned).map_err(|error| Error::io("could not inspect a pipe", error.into()))?;
    fcntl_setfd(&owned, flags | FdFlags::CLOEXEC)
        .map_err(|error| Error::io("could not close a pipe for programs", error.into()))?;
    Ok(owned)
}

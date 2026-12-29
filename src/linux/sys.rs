use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Error;

fn proc_path(key: &str) -> Result<String, Error> {
    if key.is_empty()
        || !key.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/_-".contains(&byte)
        })
        || key.contains("..")
    {
        return Err(Error::Setup(format!(
            "not a setting of the kernel: {}",
            crate::text::clean(key)
        )));
    }
    Ok(format!("/proc/sys/{key}"))
}

pub fn sysctl_read(key: &str) -> Result<String, Error> {
    let path = proc_path(key)?;
    fs::read_to_string(&path)
        .map(|text| text.trim().to_owned())
        .map_err(|error| Error::io(format!("could not read {path}"), error))
}

/// Sets a kernel setting of the network of this process and reads it back.
pub fn sysctl_set(key: &str, value: &str) -> Result<(), Error> {
    let path = proc_path(key)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|error| Error::io(format!("could not open {path} for writing"), error))?;
    file.write_all(value.as_bytes())
        .map_err(|error| Error::io(format!("could not set {path}"), error))?;
    drop(file);
    let now = sysctl_read(key)?;
    if now != value {
        return Err(Error::Setup(format!(
            "{path} is {now} after it was set to {value}"
        )));
    }
    Ok(())
}

#[must_use]
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

pub fn random_u64() -> Result<u64, Error> {
    let mut bytes = [0u8; 8];
    let mut filled = 0;
    while filled < bytes.len() {
        let count =
            rustix::rand::getrandom(&mut bytes[filled..], rustix::rand::GetRandomFlags::empty())
                .map_err(|error| Error::io("no random numbers", error.into()))?;
        filled += count;
    }
    Ok(u64::from_ne_bytes(bytes))
}

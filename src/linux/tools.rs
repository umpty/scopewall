use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::Error;

const DIRECTORIES: [&str; 6] = [
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
];
const LIMIT: Duration = Duration::from_secs(30);
const MAX_OUTPUT: u64 = 8 * 1024 * 1024;

/// The two programs that talk to the kernel for us, found in fixed places and owned by root.
#[derive(Clone, Debug)]
pub struct Tools {
    pub ip: PathBuf,
    pub nft: PathBuf,
}

impl Tools {
    pub fn find() -> Result<Tools, Error> {
        Ok(Tools {
            ip: locate("ip")?,
            nft: locate("nft")?,
        })
    }

    pub fn ip(&self, arguments: &[&str]) -> Result<String, Error> {
        run(&self.ip, arguments, None)
    }

    pub fn ip_batch(&self, lines: &str) -> Result<String, Error> {
        run(&self.ip, &["-batch", "-"], Some(lines))
    }

    pub fn nft(&self, arguments: &[&str], script: Option<&str>) -> Result<String, Error> {
        run(&self.nft, arguments, script)
    }
}

fn locate(name: &str) -> Result<PathBuf, Error> {
    for directory in DIRECTORIES {
        let path = Path::new(directory).join(name);
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
            continue;
        }
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(Error::Setup(format!(
                "{} is not owned by root or can be changed by others, so it is not used",
                path.display()
            )));
        }
        return Ok(path);
    }
    Err(Error::Setup(format!(
        "the program {name} is needed and was not found in {}",
        DIRECTORIES.join(", ")
    )))
}

pub fn run(program: &Path, arguments: &[&str], stdin: Option<&str>) -> Result<String, Error> {
    let shown = format!(
        "{} {}",
        program
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("?"),
        arguments.join(" ")
    );
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| Error::io(format!("could not start {shown}"), error))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let text = text.to_owned();
        thread::spawn(move || {
            use std::io::Write;
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out = thread::spawn(move || read_all(stdout.as_mut()));
    let err = thread::spawn(move || read_all(stderr.as_mut()));
    let deadline = Instant::now() + LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Setup(format!(
                    "{shown} did not finish in {} seconds",
                    LIMIT.as_secs()
                )));
            }
            Err(error) => return Err(Error::io(format!("could not wait for {shown}"), error)),
        }
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        let detail = err.trim();
        let detail = if detail.is_empty() {
            out.trim()
        } else {
            detail
        };
        Err(Error::Setup(format!(
            "{shown} failed: {}",
            crate::text::clean(detail.lines().next().unwrap_or("no message"))
        )))
    }
}

fn read_all<R: Read>(source: Option<&mut R>) -> String {
    let mut text = String::new();
    if let Some(source) = source {
        let _ = source.take(MAX_OUTPUT).read_to_string(&mut text);
    }
    text
}

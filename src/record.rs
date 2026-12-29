use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::Serialize;

use crate::error::Error;

const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// The record of one run: one line of JSON for each thing that happened. It never holds packet content.
pub struct Record {
    file: File,
    path: PathBuf,
    written: u64,
    truncated: bool,
    failed: bool,
}

impl Record {
    /// Makes a new file that only the owner can read. It must not exist yet.
    pub fn create(path: &Path) -> Result<Record, Error> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| {
                Error::io(
                    format!(
                        "could not create the record {}",
                        crate::text::clean(&path.display().to_string())
                    ),
                    error,
                )
            })?;
        Ok(Record {
            file,
            path: path.to_owned(),
            written: 0,
            truncated: false,
            failed: false,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Writes one line. Past the size limit only lines that close the record are still written.
    pub fn line<T: Serialize>(&mut self, value: &T, essential: bool) {
        if self.truncated && !essential {
            return;
        }
        let Ok(mut text) = serde_json::to_string(value) else {
            return;
        };
        text.push('\n');
        if !essential && self.written + text.len() as u64 > MAX_BYTES {
            self.truncated = true;
            return;
        }
        if self.file.write_all(text.as_bytes()).is_ok() {
            self.written += text.len() as u64;
        } else {
            self.failed = true;
        }
    }

    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed
    }

    #[cfg(all(test, target_os = "linux"))]
    fn over(file: File, path: &Path) -> Record {
        Record {
            file,
            path: path.to_owned(),
            written: 0,
            truncated: false,
            failed: false,
        }
    }

    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

/// `acme-2027-01-10-2301.jsonl`, in UTC, from the name of the scope.
#[must_use]
pub fn file_name(scope_name: &str, now: Timestamp, attempt: u32) -> String {
    let mut slug = String::new();
    for character in scope_name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug: String = slug.chars().take(32).collect();
    let slug = if slug.is_empty() {
        "scope"
    } else {
        slug.trim_end_matches('-')
    };
    let stamp = now.strftime("%Y%m%d-%H%M");
    if attempt == 0 {
        format!("{slug}-{stamp}.jsonl")
    } else {
        format!("{slug}-{stamp}-{}.jsonl", attempt + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_disk_is_remembered_not_forgotten() {
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        let mut record = Record::over(full, Path::new("/dev/full"));
        assert!(!record.failed());
        record.line(&serde_json::json!({"event": "x"}), true);
        assert!(record.failed());
    }

    #[test]
    fn names_come_from_the_scope_and_the_time() {
        let now: Timestamp = "2026-12-25T14:02:33Z".parse().unwrap();
        assert_eq!(
            file_name("Acme 2026", now, 0),
            "acme-2026-20261225-1402.jsonl"
        );
        assert_eq!(
            file_name("Acme 2026", now, 1),
            "acme-2026-20261225-1402-2.jsonl"
        );
        assert_eq!(
            file_name("../../etc/passwd", now, 0),
            "etc-passwd-20261225-1402.jsonl"
        );
        assert_eq!(
            file_name("\u{202e}\u{1b}[--]", now, 0),
            "scope-20261225-1402.jsonl"
        );
        assert!(file_name(&"a".repeat(500), now, 0).len() < 60);
    }

    #[test]
    fn the_file_is_private_and_never_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.jsonl");
        let mut record = Record::create(&path).unwrap();
        record.line(&serde_json::json!({"event": "start"}), true);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"event\":\"start\"}\n"
        );
        assert!(Record::create(&path).is_err());
    }

    #[test]
    fn a_line_with_odd_characters_stays_one_line() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.jsonl");
        let mut record = Record::create(&path).unwrap();
        record.line(&serde_json::json!({"name": "a\nb\u{1b}[2J"}), false);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn a_symlink_in_the_way_is_not_followed() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let link = directory.path().join("link.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Record::create(&link).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
}

//! Paths that are read before the view of files of the program replaces some of them.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const MAX_LINKS: usize = 16;

/// The file that a path stands for, with every link followed and no `..` left, also when the file is not there.
/// It must be asked before any place on the way is replaced.
#[must_use]
pub fn real_target(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let mut path = path.to_owned();
    for _ in 0..MAX_LINKS {
        let Ok(link) = std::fs::read_link(&path) else {
            break;
        };
        path = path.parent().unwrap_or(Path::new("/")).join(link);
    }
    normalized(&path)
}

fn normalized(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// The places on disk of the local sockets that the kernel lists in `/proc/net/unix`. Names that are not paths from
/// the root are left out: the abstract ones belong to a network, and a relative one does not say where it is.
///
/// A shared ssh connection binds its socket under a name with a random ending and then renames it, and the kernel
/// keeps the first name. So the name without its ending is listed as well.
#[must_use]
pub fn bound_sockets(listing: &str) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for line in listing.lines().skip(1) {
        let mut rest = line;
        for _ in 0..7 {
            rest = rest.trim_start();
            rest = rest.find(char::is_whitespace).map_or("", |at| &rest[at..]);
        }
        let name = rest.strip_prefix(' ').unwrap_or(rest);
        if !name.starts_with('/') {
            continue;
        }
        if let Some((stem, ending)) = name.rsplit_once('.')
            && ending.len() == 16
            && ending.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            found.insert(PathBuf::from(stem));
        }
        found.insert(PathBuf::from(name));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_relative_link_is_followed_to_a_path_without_dots() {
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("run/resolve")).unwrap();
        std::fs::write(root.join("run/resolve/stub.conf"), "x").unwrap();
        symlink("../run/resolve/stub.conf", root.join("etc/resolv.conf")).unwrap();
        assert_eq!(
            real_target(&root.join("etc/resolv.conf")),
            root.join("run/resolve/stub.conf")
        );
        symlink("../run/resolve/gone.conf", root.join("etc/dangling")).unwrap();
        assert_eq!(
            real_target(&root.join("etc/dangling")),
            root.join("run/resolve/gone.conf")
        );
    }

    #[test]
    fn every_socket_with_a_path_from_the_root_is_listed() {
        let listing = "Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 20001 /srv/x/helper.sock\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 20002 @/tmp/abstract\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 20003\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 20004 relative.sock\n\
            0000000000000000: 00000002 00000000 00010000 0001 01   7 /home/alice/a b/s p\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 20005 /home/alice/.ssh/cm.AbCdEfGhIjKlMnOp\n";
        let found: Vec<String> = bound_sockets(listing)
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        assert_eq!(
            found,
            [
                "/home/alice/.ssh/cm",
                "/home/alice/.ssh/cm.AbCdEfGhIjKlMnOp",
                "/home/alice/a b/s p",
                "/srv/x/helper.sock",
            ]
        );
    }
}

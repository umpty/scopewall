use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub(crate) const SCOPE: &str = r#"
name = "Acme 2026"
agreed_by = "J. Janssen, 2026-12-20"
until = 2037-01-31T18:00:00+01:00
allow = ["10.20.0.0/16", "shop.acme.example", "2001:db8::/32"]
deny = ["10.20.0.7"]
"#;

pub(crate) fn scopewall(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scopewall"))
        .args(arguments)
        .env_remove("SUDO_UID")
        .output()
        .expect("the binary starts")
}

pub(crate) fn scope_file(directory: &Path, text: &str) -> PathBuf {
    let path = directory.join("scope.toml");
    std::fs::write(&path, text).expect("the file is written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("the mode is set");
    path
}

pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

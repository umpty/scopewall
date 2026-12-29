use crate::common::{scopewall, text};

#[test]
fn help_shows_usage_exit_codes_and_an_example() {
    for arguments in [&["--help"][..], &["-h"], &["help"]] {
        let output = scopewall(arguments);
        assert_eq!(output.status.code(), Some(0), "{arguments:?}");
        let out = text(&output.stdout);
        assert!(out.contains("Usage: scopewall"), "{out}");
        assert!(
            out.contains("Exit codes of run:")
                && out.contains("70")
                && out.contains("71")
                && out.contains("127")
        );
        assert!(out.contains("Exit codes of check:"));
        assert!(out.contains("sudo scopewall run --scope acme.toml -- nmap"));
    }
}

#[test]
fn the_subcommands_describe_their_options() {
    let run = text(&scopewall(&["run", "--help"]).stdout);
    for option in ["--scope", "--record", "--hide", "--quiet"] {
        assert!(run.contains(option), "{option}");
    }
    let check = text(&scopewall(&["check", "--help"]).stdout);
    for option in ["--scope", "--at", "--resolve", "--json"] {
        assert!(check.contains(option), "{option}");
    }
    for forbidden in ["--no-wall", "--off", "--disable", "--allow-all"] {
        assert!(!run.contains(forbidden) && !check.contains(forbidden));
    }
}

#[test]
fn the_version_is_printed() {
    let output = scopewall(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        text(&output.stdout),
        format!("scopewall {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn no_arguments_and_wrong_ones_are_usage_errors() {
    for arguments in [
        &[][..],
        &["nonsense"],
        &["run"],
        &["run", "--scope"],
        &["check"],
        &["run", "--scope", "x"],
        &["--bogus"],
    ] {
        let output = scopewall(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert_eq!(text(&output.stdout), "", "{arguments:?}");
        assert!(text(&output.stderr).contains("--help"), "{arguments:?}");
    }
}

#[test]
fn options_are_never_matched_by_prefix() {
    let output = scopewall(&["check", "--sco", "x", "10.0.0.1"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn completions_and_the_manual_page_are_generated() {
    for shell in ["bash", "zsh", "fish"] {
        let output = scopewall(&["completions", shell]);
        assert_eq!(output.status.code(), Some(0), "{shell}");
        assert!(text(&output.stdout).contains("scopewall"));
    }
    let man = text(&scopewall(&["man"]).stdout);
    assert!(man.contains(".TH scopewall"), "{man}");
    assert_eq!(
        scopewall(&["completions", "nushell"]).status.code(),
        Some(2)
    );
}

#[test]
fn a_closed_pipe_ends_quietly() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    for arguments in [&["completions", "bash"][..], &["man"], &["--help"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_scopewall"))
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        let status = child.wait().unwrap();
        assert!(!err.contains("panicked"), "{arguments:?}: {err}");
        assert_eq!(status.code(), Some(0), "{arguments:?}");
    }
}

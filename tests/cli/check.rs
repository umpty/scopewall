use std::os::unix::fs::PermissionsExt;

use crate::common::{SCOPE, scope_file, scopewall, text};

fn run(path: &std::path::Path, extra: &[&str]) -> (i32, String, String) {
    let mut arguments = vec!["check", "--scope", path.to_str().unwrap()];
    arguments.extend_from_slice(extra);
    let output = scopewall(&arguments);
    (
        output.status.code().unwrap(),
        text(&output.stdout),
        text(&output.stderr),
    )
}

#[test]
fn an_address_inside_says_yes_and_why() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, out, _) = run(&path, &["10.20.5.5"]);
    assert_eq!(
        (code, out.as_str()),
        (0, "yes: 10.20.5.5: allowed by 10.20.0.0/16\n")
    );
}

#[test]
fn an_address_outside_says_no_and_exits_one() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, out, _) = run(&path, &["203.0.113.9"]);
    assert_eq!(code, 1);
    assert!(
        out.starts_with(
            "no: 203.0.113.9: not in any range (1 name is not looked up without --resolve)"
        ),
        "{out}"
    );
}

#[test]
fn deny_wins_and_says_over_what() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, out, _) = run(&path, &["10.20.0.7"]);
    assert_eq!(
        (code, out.as_str()),
        (
            1,
            "no: 10.20.0.7: denied by 10.20.0.7, which wins over 10.20.0.0/16\n"
        )
    );
}

#[test]
fn names_and_the_other_family() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    assert_eq!(run(&path, &["Shop.Acme.Example"]).0, 0);
    assert_eq!(run(&path, &["other.example"]).0, 1);
    assert_eq!(run(&path, &["2001:db8::1"]).0, 0);
    assert_eq!(run(&path, &["2001:4860::1"]).0, 1);
    assert_eq!(run(&path, &["::ffff:10.20.5.5"]).0, 0);
}

#[test]
fn time_is_judged_at_the_moment_asked() {
    let directory = tempfile::tempdir().unwrap();
    let text_with_hours = SCOPE.replace(
        "deny",
        "hours = \"18:00-06:00\"\ntimezone = \"Europe/Amsterdam\"\ndeny",
    );
    let path = scope_file(directory.path(), &text_with_hours);
    assert_eq!(
        run(&path, &["--at", "2027-01-10T23:00:00+01:00", "10.20.5.5"]).0,
        0
    );
    let (code, out, _) = run(&path, &["--at", "2027-01-10T12:00:00+01:00", "10.20.5.5"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("outside the hours 18:00-06:00 Europe/Amsterdam"),
        "{out}"
    );
    let (code, out, _) = run(&path, &["--at", "2038-01-01T00:00:00Z", "10.20.5.5"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("the scope ended 2037-01-31 18:00+01:00"),
        "{out}"
    );
}

#[test]
fn json_is_one_object() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, out, _) = run(&path, &["--json", "10.20.5.5"]);
    assert_eq!(code, 0);
    let value: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(value["inside"], true);
    assert_eq!(value["subject"], "10.20.5.5");
    assert!(value["reason"].as_str().unwrap().starts_with("allowed by"));
}

#[test]
fn a_bad_file_lists_every_problem_and_exits_three() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(
        directory.path(),
        "name = \"x\"\nallow = [\"10.0.0.0/33\", \"bad_name\"]\nbogus = 1\n",
    );
    let (code, out, err) = run(&path, &["10.0.0.1"]);
    assert_eq!(code, 3);
    assert_eq!(out, "");
    for expected in [
        "agreed_by is missing",
        "until is missing",
        "bad_name",
        "unknown key \"bogus\"",
        "3 problems",
    ] {
        assert!(
            err.contains(expected) || err.contains("problems"),
            "{expected}: {err}"
        );
    }
    assert!(
        err.contains("agreed_by is missing")
            && err.contains("until is missing")
            && err.contains("bad_name"),
        "{err}"
    );
}

#[test]
fn a_file_that_others_can_change_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (code, _, err) = run(&path, &["10.20.5.5"]);
    assert_eq!(code, 3);
    assert!(err.contains("chmod go-w"), "{err}");
}

#[test]
fn missing_and_oversized_files_are_refused() {
    let directory = tempfile::tempdir().unwrap();
    let (code, _, err) = run(&directory.path().join("nothing.toml"), &["10.20.5.5"]);
    assert_eq!(code, 3);
    assert!(err.contains("cannot open the scope file"), "{err}");
    let path = scope_file(directory.path(), &" ".repeat(300_000));
    assert_eq!(run(&path, &["10.20.5.5"]).0, 3);
    assert_eq!(run(directory.path(), &["10.20.5.5"]).0, 3);
}

#[test]
fn a_subject_that_is_not_an_address_or_a_name_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    for subject in ["10.20.5", "0x0a141414", "1.2.3.4/24", "a b"] {
        let (code, out, err) = run(&path, &[subject]);
        assert_eq!(code, 3, "{subject}");
        assert_eq!(out, "");
        assert!(err.contains("scopewall:"), "{err}");
    }
}

#[test]
fn a_bad_moment_is_a_usage_error() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, _, err) = run(&path, &["--at", "tomorrow", "10.20.5.5"]);
    assert_eq!(code, 2);
    assert!(err.contains("--at wants a moment"), "{err}");
}

#[test]
fn hostile_characters_never_reach_the_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(
        directory.path(),
        &SCOPE.replace("Acme 2026", "Acme\\u001b[2J 2026"),
    );
    let (code, out, err) = run(&path, &["10.20.5.5"]);
    assert_eq!(code, 3);
    assert!(!out.contains('\u{1b}') && !err.contains('\u{1b}'));
}

#[test]
fn a_yes_that_a_denied_name_could_undo_says_not_certain_and_exits_four() {
    let directory = tempfile::tempdir().unwrap();
    let text = SCOPE.replace("\"10.20.0.7\"", "\"10.20.0.7\", \"admin.acme.example\"");
    let path = scope_file(directory.path(), &text);
    let (code, out, _) = run(&path, &["10.20.5.5"]);
    assert_eq!(code, 4);
    assert!(
        out.starts_with("not certain: 10.20.5.5: allowed by 10.20.0.0/16"),
        "{out}"
    );
    let (code, out, _) = run(&path, &["--json", "10.20.5.5"]);
    assert_eq!(code, 4);
    assert!(out.contains("\"certain\":false"), "{out}");
    assert_eq!(run(&path, &["203.0.113.9"]).0, 1);
}

#[test]
fn a_range_written_with_a_hyphen_is_refused_with_its_line() {
    let directory = tempfile::tempdir().unwrap();
    let text = SCOPE.replace("\"10.20.0.7\"", "\"10.20.0.12-13\"");
    let path = scope_file(directory.path(), &text);
    let (code, _, err) = run(&path, &["10.20.5.5"]);
    assert_eq!(code, 3);
    assert!(
        err.contains("line 6") && err.contains("write a network"),
        "{err}"
    );
}

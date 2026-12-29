use crate::common::{SCOPE, scope_file, scopewall, text};

fn run(scope: &std::path::Path, program: &[&str]) -> (i32, String) {
    let mut arguments = vec!["run", "--scope", scope.to_str().unwrap(), "--"];
    arguments.extend_from_slice(program);
    let output = scopewall(&arguments);
    assert_eq!(
        text(&output.stdout),
        "",
        "scopewall writes nothing to stdout of its own"
    );
    (output.status.code().unwrap(), text(&output.stderr))
}

#[test]
fn an_ended_scope_starts_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(
        directory.path(),
        &SCOPE.replace("2037-01-31T18:00:00+01:00", "2020-01-31T18:00:00+01:00"),
    );
    let (code, err) = run(&path, &["true"]);
    assert_eq!(code, 70);
    assert!(
        err.contains("the scope ended 2020-01-31 18:00+01:00: nothing is started"),
        "{err}"
    );
}

#[test]
fn outside_the_hours_starts_nothing_and_says_when_it_opens() {
    let directory = tempfile::tempdir().unwrap();
    let now = jiff::Timestamp::now();
    let later = now
        .checked_add(jiff::SignedDuration::from_hours(12))
        .unwrap();
    let hour = later.strftime("%H").to_string();
    let text_with_hours = SCOPE.replace(
        "deny",
        &format!("hours = \"{hour}:00-{hour}:30\"\ntimezone = \"UTC\"\ndeny"),
    );
    let path = scope_file(directory.path(), &text_with_hours);
    let (code, err) = run(&path, &["true"]);
    assert_eq!(code, 70);
    assert!(
        err.contains("outside the hours of the scope") && err.contains("the next window opens"),
        "{err}"
    );
}

#[test]
fn a_bad_scope_file_is_three() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), "name = 1\n");
    let (code, err) = run(&path, &["true"]);
    assert_eq!(code, 3);
    assert!(err.contains("name must be text"), "{err}");
}

#[test]
fn a_program_that_does_not_exist_is_127_before_anything_is_made() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(directory.path(), SCOPE);
    let (code, err) = run(&path, &["no-such-program-anywhere"]);
    assert_eq!(code, 127);
    assert!(err.contains("no-such-program-anywhere: not found"), "{err}");
    let (code, _) = run(&path, &["/etc/passwd"]);
    assert_eq!(code, 126);
    let (code, _) = run(&path, &["/no/such/dir/program"]);
    assert_eq!(code, 127);
}

#[test]
fn nothing_is_created_when_a_run_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = scope_file(
        directory.path(),
        &SCOPE.replace("2037-01-31T18:00:00+01:00", "2020-01-31T18:00:00+01:00"),
    );
    let record = directory.path().join("record.jsonl");
    let output = scopewall(&[
        "run",
        "--scope",
        path.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
        "--",
        "true",
    ]);
    assert_eq!(output.status.code(), Some(70));
    assert!(!record.exists());
}

#[test]
fn there_is_no_way_to_run_without_a_scope() {
    let output = scopewall(&["run", "--", "true"]);
    assert_eq!(output.status.code(), Some(2));
    let output = scopewall(&["run", "--scope", "/nonexistent/scope.toml", "--", "true"]);
    assert_eq!(output.status.code(), Some(3));
}

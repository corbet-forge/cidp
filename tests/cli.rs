//! The command line: what is not ported yet answers exit 2 before any network call or token read, so a deployed unit
//! that calls it by accident does nothing. The verdict mode (`apply --state-dir`) is the exception: it takes no
//! token path here, fails as a run, and still exits 0 with its verdict published.
//! that calls it by accident does nothing. `check` is ported: without `--settings` it is a usage failure (exit 1),
//! read before the token or any network call.
use std::process::Command;

fn run_in(args: &[&str], temp: &tempfile::TempDir) -> (i32, String) {
    let declaration = temp.path().join("declaration.json");
    let placement = temp.path().join("placement.json");
    std::fs::write(
        &declaration,
        r#"{"schema": 1, "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {}}"#,
    )
    .unwrap();
    std::fs::write(&placement, r#"{"repositories": []}"#).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cidp"))
        .args(args)
        .args(["--declaration", declaration.to_str().unwrap()])
        .args(["--placement", placement.to_str().unwrap()])
        // a token directory that does not exist: a run that got as far as the token would fail with exit 1
        .args(["--token-dir", "/nonexistent-token-dir"])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run(args: &[&str]) -> (i32, String) {
    let temp = tempfile::tempdir().unwrap();
    run_in(args, &temp)
}

#[test]
fn validate_and_the_lists_need_no_forge() {
    let (code, _) = run(&["validate"]);
    assert_eq!(code, 0);
    for mode in ["forbidden-list", "moved-list", "signed-push-list"] {
        let (code, _) = run(&[mode]);
        assert_eq!(code, 0, "{mode}");
    }
}

/// `check` without `--settings` exits 1 before the token is read (the token directory here does not exist, so a
/// run that got as far as the token would say so instead).
#[test]
fn check_without_settings_exits_1() {
    let (code, stderr) = run(&["check"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("--settings"), "{stderr}");
}

/// `--only` with a name that is not `owner/repo` is a usage error (exit 2),
/// before the declaration or any token is read.
#[test]
fn a_malformed_only_name_is_a_usage_error() {
    for args in [
        &["plan", "--only", "team"][..],
        &["plan", "--only", "a/b/c"][..],
        &["plan", "--only", "/tool"][..],
        &["plan", "--only", "team/"][..],
        &["plan", "--only", "team/t ool"][..],
        &["apply", "--only", "nope"],
    ] {
        let (code, stderr) = run(args);
        assert_eq!(code, 2, "{args:?}: {stderr}");
        assert!(stderr.contains("--only"), "{args:?}: {stderr}");
    }
}

/// A well-formed `--only` is accepted for `plan` and `apply`: it proceeds
/// to the token, which is missing here (exit 1).
#[test]
fn a_well_formed_only_is_accepted() {
    for args in [
        &["plan", "--only", "team/tool"][..],
        &["apply", "--only", "team/tool"],
        &["plan", "--only", "team/a", "team/b"][..],
    ] {
        let (code, stderr) = run(args);
        assert_eq!(code, 1, "{args:?}: {stderr}");
    }
}

/// A run that fails (here: no token) exits 1, never 2 (not ported) or 3 (drift).
#[test]
fn a_failed_run_exits_1() {
    for args in [&["plan"][..], &["apply"]] {
        let (code, stderr) = run(args);
        assert_eq!(code, 1, "{args:?}: {stderr}");
    }
}

/// `apply --state-dir` without a token: the run fails, the verdict says `failing` (the marker is set), and the
/// exit status is 0 — the unit is deliberately not failed.
#[test]
fn apply_with_a_state_dir_without_a_token_publishes_a_failing_verdict_and_exits_0() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let (code, stderr) = run_in(&["apply", "--state-dir", state.to_str().unwrap()], &temp);
    assert_eq!(code, 0, "{stderr}");
    let text = std::fs::read_to_string(state.join("status.json")).unwrap();
    let verdict: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(verdict["state"], "failing", "{verdict}");
    assert!(verdict["lastCheckedAt"].as_i64().unwrap() > 0, "{verdict}");
    assert!(
        verdict["error"].as_str().unwrap().contains("token"),
        "{verdict}"
    );
    assert!(state.join("failing").exists());
    assert!(stderr.contains("failing"), "{stderr}");
    // no stale verdict, no temporary left behind by a successful publish
    assert!(!state.join(".status.json.tmp").exists());
}

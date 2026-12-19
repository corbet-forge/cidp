//! The command line: what is not ported yet answers exit 2 before any network call or token read, so a deployed unit
//! that calls it by accident does nothing.
use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let dir = tempfile::tempdir().unwrap();
    let declaration = dir.path().join("declaration.json");
    let placement = dir.path().join("placement.json");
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

#[test]
fn what_is_not_ported_answers_exit_2_before_anything_else() {
    for args in [
        &["apply", "--state-dir", "/nonexistent-state"][..],
        &["apply", "--only", "team/tool"],
        &["apply", "--rotate-hook-secrets"],
        &["plan", "--only", "team/tool"],
        &["check"],
    ] {
        let (code, stderr) = run(args);
        assert_eq!(code, 2, "{args:?}: {stderr}");
        assert!(stderr.contains("not yet ported"), "{args:?}: {stderr}");
    }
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

/// A run that fails (here: no token) exits 1, never 2 (not ported) or 3 (drift).
#[test]
fn a_failed_run_exits_1() {
    for args in [&["plan"][..], &["apply"]] {
        let (code, stderr) = run(args);
        assert_eq!(code, 1, "{args:?}: {stderr}");
    }
}

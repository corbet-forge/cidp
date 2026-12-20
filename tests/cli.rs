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

#[test]
fn another_forge_needs_its_own_token_and_the_public_token_is_never_used_for_it() {
    // No token file named: refused before any token read or request, although --token-dir exists as a path.
    let (code, stderr) = run(&["plan", "--forge-url", "http://127.0.0.1:1"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("--forge-token-file"), "{stderr}");
    // A token file without --forge-url belongs to nothing.
    let (code, stderr) = run(&["plan", "--forge-token-file", "/nonexistent-token-file"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("belongs to --forge-url"), "{stderr}");
}

fn run_with_env(args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let temp = tempfile::tempdir().unwrap();
    let declaration = temp.path().join("declaration.json");
    let placement = temp.path().join("placement.json");
    std::fs::write(
        &declaration,
        r#"{"schema": 1, "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {}}"#,
    )
    .unwrap();
    std::fs::write(&placement, r#"{"repositories": []}"#).unwrap();
    let token = temp.path().join("token");
    std::fs::write(&token, "example-token\n").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_cidp"));
    command
        .args(args)
        .args(["--declaration", declaration.to_str().unwrap()])
        .args(["--placement", placement.to_str().unwrap()])
        .args(["--forge-token-file", token.to_str().unwrap()])
        .env_remove("FORGE_STATE_SECRETS");
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_secrets_variable_of_the_public_forge_is_ignored_and_said_so_for_another_forge() {
    let (code, stderr) = run_with_env(
        &["plan", "--forge-url", "http://127.0.0.1:1"],
        &[("FORGE_STATE_SECRETS", "/nonexistent-secrets")],
    );
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("FORGE_STATE_SECRETS is ignored"),
        "{stderr}"
    );
}

#[test]
fn an_apply_to_another_forge_needs_its_own_secrets() {
    let (code, stderr) = run_with_env(&["apply", "--forge-url", "http://127.0.0.1:1"], &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("--secret-dir DIR or --secrets DIR"),
        "{stderr}"
    );
}

#[test]
fn an_apply_to_a_remote_forge_is_refused_unless_its_exact_host_is_named() {
    let remote = [
        "apply",
        "--forge-url",
        "https://forge.example.invalid",
        "--secret-dir",
        "/nonexistent-dir",
    ];
    let (code, stderr) = run_with_env(&remote, &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("--allow-apply-to forge.example.invalid"),
        "{stderr}"
    );
    // Another host's name does not open it.
    let mut other = remote.to_vec();
    other.extend(["--allow-apply-to", "other.example.invalid"]);
    let (code, stderr) = run_with_env(&other, &[]);
    assert_eq!(code, 2, "{stderr}");
    // A user-info address has no host to name.
    let userinfo = [
        "apply",
        "--forge-url",
        "https://127.0.0.1@forge.example.invalid",
        "--secret-dir",
        "/nonexistent-dir",
    ];
    let (code, stderr) = run_with_env(&userinfo, &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("no usable host"), "{stderr}");
}

#[test]
fn allow_apply_to_belongs_to_a_custom_forge() {
    let (code, stderr) = run_with_env(&["plan", "--allow-apply-to", "forge.example.invalid"], &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("belongs to --forge-url"), "{stderr}");
}

#[test]
fn a_refused_address_exits_at_once_before_any_connection() {
    let started = std::time::Instant::now();
    for url in [
        "http://127.0.0.1:1@other.example",
        "http://127.0.0.1:x@other.example/",
        "http://other.example",
        "ftp://other.example",
        "https://other.example:80x",
    ] {
        let (code, stderr) = run_with_env(&["plan", "--forge-url", url], &[]);
        assert_eq!(code, 2, "{url}: {stderr}");
        assert!(
            stderr.contains("no usable host")
                || stderr.contains("plain http is only for a loopback"),
            "{url}: {stderr}"
        );
        assert!(!stderr.contains("example-token"), "{stderr}");
    }
    // Decided from the text: no retry path, no network. The retry of a refused request took a minute.
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

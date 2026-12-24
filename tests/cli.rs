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
        r#"{"schema": 1, "personal_namespaces": ["alice"], "reserved_identities": ["sso-alice"], "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {"team/tool": {"visibility": "public"}, "team/a": {"visibility": "public"}, "team/b": {"visibility": "public"}}}"#,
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

/// A `--only` name the declaration and the placement do not know is left out and named; with no known name the call is
/// refused (exit 2) before the token is read.
#[test]
fn an_unknown_only_name_is_skipped_and_without_a_known_one_refused() {
    for mode in ["plan", "apply"] {
        let (code, stderr) = run(&[mode, "--only", "team/gone", "other/x"]);
        assert_eq!(code, 2, "{stderr}");
        assert!(
            stderr.contains("team/gone, other/x") && !stderr.contains("skipped"),
            "{stderr}"
        );
        // with a known one (in any case) the run goes on to the token, which is missing: it fails as a run
        let (code, stderr) = run(&[mode, "--only", "team/gone", "Team/Tool"]);
        assert_eq!(code, 1, "{stderr}");
        assert!(stderr.contains("skipped, in neither"), "{stderr}");
    }
}

/// With `--skip-unknown` (the event Job) unknown names are one line and no failure: with no known name the call ends
/// 0 before the token is read, with one it goes on as a run of that one. The flag belongs to `--only`.
#[test]
fn skip_unknown_passes_over_unknown_names_without_failing() {
    for mode in ["plan", "apply"] {
        let (code, stderr) = run(&[mode, "--only", "team/gone", "other/x", "--skip-unknown"]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(
            stderr,
            "cidp: --only: skipped, in neither the declaration nor the placement: team/gone, other/x\n"
        );
        // with a known one the run goes on to the token, which is missing: it fails as a run
        let (code, stderr) = run(&[mode, "--skip-unknown", "--only", "team/gone", "team/tool"]);
        assert_eq!(code, 1, "{stderr}");
        assert!(stderr.contains("skipped, in neither"), "{stderr}");
        let (code, stderr) = run(&[mode, "--only", "nope", "--skip-unknown"]);
        assert_eq!(code, 2, "{stderr}");
        let (code, stderr) = run(&[mode, "--skip-unknown"]);
        assert_eq!(code, 2, "{stderr}");
        assert!(stderr.contains("--only"), "{stderr}");
    }
}

/// `--only` belongs to plan and apply, and publishes no verdict: every other call with it is a usage error before
/// anything is read.
#[test]
fn only_is_refused_outside_plan_and_apply_and_with_a_state_dir() {
    for mode in [
        "validate",
        "check",
        "forbidden-list",
        "moved-list",
        "signed-push-list",
        "shadow",
        "contexts",
        "runners",
    ] {
        let (code, stderr) = run(&[mode, "--only", "team/tool"]);
        assert_eq!(code, 2, "{mode}: {stderr}");
        assert!(
            stderr.contains("--only applies to plan and apply"),
            "{stderr}"
        );
    }
    for mode in ["plan", "apply"] {
        let (code, stderr) = run(&[mode, "--only", "team/tool", "--state-dir", "state"]);
        assert_eq!(code, 2, "{mode}: {stderr}");
        assert!(
            stderr.contains("cannot be combined with --state-dir"),
            "{stderr}"
        );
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
        r#"{"schema": 1, "personal_namespaces": ["alice"], "reserved_identities": ["sso-alice"], "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {"team/tool": {"visibility": "public"}, "team/a": {"visibility": "public"}, "team/b": {"visibility": "public"}}}"#,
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

/// Run `cidp contexts` over the given files (no declaration, no token: it must not read either).
fn run_contexts(paths: &[std::path::PathBuf]) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cidp"));
    command.arg("contexts");
    for path in paths {
        command.arg(path);
    }
    let output = command.output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

const RENDERED_HEAD: &str = "# Generated by ccid render v1; edit .ci/ccid.toml instead.\n# Forgejo Actions adapter: runs of the declared checks.\nname: ";

/// The `rendered()` shape of `src/tests_protection.rs`, copied so the CLI is held to the same samples.
fn rendered(
    name: &str,
    jobs: &[&str],
    pr_paths: bool,
    push_paths: bool,
    matrix: bool,
    event_pr: bool,
) -> String {
    let body: String = jobs
        .iter()
        .map(|j| {
            format!(
                "  {j}:\n    runs-on: linux\n{}    steps:\n      - name: Run\n",
                if matrix {
                    "    strategy:\n      matrix:\n        os: [a, b]\n"
                } else {
                    ""
                }
            )
        })
        .collect();
    let paths = "    paths:\n      - \"src/**\"\n";
    let pull = if event_pr {
        format!("  pull_request:\n{}", if pr_paths { paths } else { "" })
    } else {
        String::new()
    };
    format!(
        "{RENDERED_HEAD}{name}\non:\n  push:\n    branches: [main]\n{}{pull}  workflow_dispatch:\nconcurrency:\n  group: ccid-{name}-${{{{ github.ref }}}}\njobs:\n{body}",
        if push_paths { paths } else { "" },
    )
}

fn plain(name: &str, jobs: &[&str]) -> String {
    rendered(name, jobs, false, true, false, true)
}

/// The contexts of the samples `the_contexts_of_the_rendered_samples` pins, through the CLI: stdout is what
/// `plan` uses for branch protection (sorted, one per line), the notes are on stderr.
#[test]
fn contexts_of_the_rendered_samples_through_the_cli() {
    let temp = tempfile::tempdir().unwrap();
    let samples: [(&str, String); 7] = [
        ("ci.yml", plain("ci", &["verify", "types"])),
        ("unit-tests.yml", plain("unit-tests", &["unit-tests"])),
        (
            "slow.yml",
            rendered("slow", &["slow"], true, true, false, true),
        ),
        ("mx.yml", rendered("mx", &["m"], false, true, true, true)),
        (
            "rel.yml",
            rendered("release", &["publish"], false, true, false, false),
        ),
        (
            "both.yml",
            rendered("both", &["a", "b"], false, false, false, true),
        ),
        (
            "hand.yml",
            "name: hand\non: pull_request\njobs:\n  h: {}\n".into(),
        ),
    ];
    let mut paths = Vec::new();
    for (file, text) in &samples {
        let path = temp.path().join(file);
        std::fs::write(&path, text).unwrap();
        paths.push(path);
    }
    let (code, stdout, stderr) = run_contexts(&paths);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stdout,
        "both / a (pull_request)\nboth / b (pull_request)\nci / types (pull_request)\nci / verify (pull_request)\nunit-tests / unit-tests (pull_request)\n"
    );
    assert_eq!(
        stderr,
        "slow.yml: the pull_request trigger has a path filter, its jobs may not start, not required\nmx.yml: job m is a matrix job, not required\nhand.yml: not rendered by ccid, not derived\n"
    );
}

#[test]
fn contexts_fails_closed_without_a_file_on_a_missing_file_and_on_a_malformed_file() {
    // No FILE: non-zero, nothing on stdout.
    let (code, stdout, stderr) = run_contexts(&[]);
    assert_ne!(code, 0, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    // A missing file: non-zero, nothing on stdout.
    let temp = tempfile::tempdir().unwrap();
    let (code, stdout, stderr) = run_contexts(&[temp.path().join("missing.yml")]);
    assert_ne!(code, 0, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    // A malformed (non-UTF-8) file: non-zero, nothing on stdout.
    let bad = temp.path().join("bad.yml");
    std::fs::write(&bad, [0xff, 0xfe, 0x00]).unwrap();
    let (code, stdout, stderr) = run_contexts(&[bad]);
    assert_ne!(code, 0, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(!stderr.is_empty(), "the error is said");
    // A rendered file that is no workflow, beside a good one: no list at all (a shorter one would drop its jobs).
    let twice = temp.path().join("ci.yml");
    let text = plain("ci", &["verify"]).replacen("jobs:\n", "env: {}\nenv: {}\njobs:\n", 1);
    std::fs::write(&twice, text).unwrap();
    let good = temp.path().join("unit.yml");
    std::fs::write(&good, plain("unit", &["unit"])).unwrap();
    let (code, stdout, stderr) = run_contexts(&[twice, good]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("ci.yml: unparsable ("), "{stderr}");
}

/// A read that is asked for again says so on stderr, so that a slow forge shows in the run's log. The forge here is a
/// socket that answers the first request with 503 and every later one with 404.
#[test]
fn a_repeated_read_is_said_on_stderr_and_the_run_says_its_files() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request);
            let status = if number == 0 {
                "503 Service Unavailable\r\nRetry-After: 0"
            } else {
                "404 Not Found"
            };
            let _ = stream.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let declaration = temp.path().join("declaration.json");
    let placement = temp.path().join("placement.json");
    let token = temp.path().join("token");
    std::fs::write(
        &declaration,
        r#"{"schema": 1, "personal_namespaces": ["alice"], "reserved_identities": ["sso-alice"], "organizations": {}, "repositories": {}}"#,
    )
    .unwrap();
    std::fs::write(&placement, r#"{"repositories": []}"#).unwrap();
    std::fs::write(&token, "stand-in\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cidp"))
        .args(["plan", "--forge-url", &address])
        .args(["--forge-token-file", token.to_str().unwrap()])
        .args(["--declaration", declaration.to_str().unwrap()])
        .args(["--placement", placement.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("cidp: read repeated after"), "{stderr}");
    let used = format!("cidp: declaration {}", declaration.display());
    assert!(stderr.contains(&used), "{stderr}");
}

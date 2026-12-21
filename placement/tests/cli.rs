//! The command line of the binary: exit codes, standard streams, files written (no network).
use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cidp-placement"))
}

const PLACEMENT: &str = r#"{
  "native": {
    "repositories": [
      {
        "path": "a/one",
        "destinations": [
          {
            "provider": "bitbucket",
            "path": "ws/one",
            "namespace": "CORE",
            "repository_id": "{old}"
          }
        ]
      }
    ]
  }
}
"#;

fn report(old: &str) -> String {
    format!(
        r#"{{"repositories": [{{"state": "transferred", "provider": "bitbucket", "old_repository_id": "{old}", "destination": "ws/two", "source": "a/one", "detail": {{"repository_id": "{{new}}"}}}}]}}"#
    )
}

#[test]
fn apply_check_then_write_then_current() {
    let dir = tempfile::tempdir().unwrap();
    let placement = dir.path().join("placement.json");
    let rep = dir.path().join("report.json");
    std::fs::write(&placement, PLACEMENT).unwrap();
    std::fs::write(&rep, report("{old}")).unwrap();
    let p = placement.to_str().unwrap();
    let r = rep.to_str().unwrap();

    let out = bin()
        .args(["apply-transfers", "--placement", p, "--check", r])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "bitbucket ws/one/{old} -> ws/two/{new}\n"
    );
    assert_eq!(std::fs::read_to_string(&placement).unwrap(), PLACEMENT);

    let out = bin()
        .args(["apply-transfers", "--placement", p, r])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let written = std::fs::read_to_string(&placement).unwrap();
    assert_eq!(
        written,
        PLACEMENT
            .replace("ws/one\"", "ws/two\"")
            .replace("{old}", "{new}")
    );

    let out = bin()
        .args(["apply-transfers", "--placement", p, "--check", r])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn the_report_can_come_from_standard_input() {
    let dir = tempfile::tempdir().unwrap();
    let placement = dir.path().join("placement.json");
    std::fs::write(&placement, PLACEMENT).unwrap();
    let mut child = bin()
        .args([
            "apply-transfers",
            "--placement",
            placement.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(report("{old}").as_bytes())
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(std::fs::read_to_string(&placement)
        .unwrap()
        .contains("{new}"));
}

#[test]
fn an_unmatched_row_writes_nothing_and_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let placement = dir.path().join("placement.json");
    let rep = dir.path().join("report.json");
    std::fs::write(&placement, PLACEMENT).unwrap();
    std::fs::write(&rep, report("{ghost}")).unwrap();
    let out = bin()
        .args([
            "apply-transfers",
            "--placement",
            placement.to_str().unwrap(),
            rep.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("0 destinations match repository_id {ghost}")
    );
    assert_eq!(std::fs::read_to_string(&placement).unwrap(), PLACEMENT);
}

#[test]
fn missing_files_fail_with_1_and_bad_usage_with_2() {
    let out = bin()
        .args([
            "apply-transfers",
            "--placement",
            "/nonexistent/p.json",
            "/nonexistent/r.json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    for args in [
        vec![],
        vec!["apply-transfers"],
        vec!["apply-transfers", "--placement", "p"],
        vec!["nope"],
        vec!["record-ids", "--bogus"],
    ] {
        assert_eq!(
            bin().args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
}

#[test]
fn top_level_help_and_subcommand_help_exit_0_with_usage() {
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["help"],
        vec!["apply-transfers", "--help"],
    ] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("cidp-placement"), "{args:?}: {stdout}");
    }
}

#[test]
fn version_flags_exit_0_and_print_the_version() {
    let want = format!("cidp-placement {}\n", env!("CARGO_PKG_VERSION"));
    for args in [vec!["--version"], vec!["-V"]] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{args:?}");
    }
}

#[test]
fn record_ids_reads_from_the_given_bases() {
    // no destination is a gitlab or bitbucket one, so nothing is asked and nothing changes
    let dir = tempfile::tempdir().unwrap();
    let placement = dir.path().join("placement.json");
    let text = PLACEMENT.replace("bitbucket", "github");
    std::fs::write(&placement, &text).unwrap();
    let out = bin()
        .args([
            "record-ids",
            "--placement",
            placement.to_str().unwrap(),
            "--check",
            "--gitlab-base",
            "http://127.0.0.1:9/",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&placement).unwrap(), text);
}

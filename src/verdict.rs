//! The verdict mode (`apply --state-dir`, the script's `advisory`): run the reconciliation, publish its verdict in
//! `<state-dir>/status.json`, and never fail the calling unit. A forge-data reconciler is not an operating-system
//! health signal: the unit's exit status is 0 in every case — healthy, drift, a failure of the run, a panic, and a
//! run that exceeds its limit. Only `failing` (the reconciliation itself failed) sets the `failing` marker in the
//! state directory, the ccid unit's condition; drift does not, because the ccid gate checks the visibility of every
//! location it writes itself. The state directory also holds the probe cache (`ci-probes.json`, the planner's), so
//! the planner is given it, as the script gives it; the digests file (`--digests`) is a separate file and is not
//! taken from here.
//!
//! The run goes on a worker thread and the caller waits with a timeout ([`LIMIT`], 600 seconds as the script's
//! `advisory(limit=600)`): the script stops a run with a signal, which a thread cannot be stopped with, so on expiry
//! the verdict is `failing` and the program exits, which ends the worker.
use crate::obj;
use crate::plan::{lock, Drift, Failure, Judged, Options, Planner, Unreached};
use crate::report::{self, Report};
use serde_json::{json, Value};
use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The limit of one verdict run: the script's `advisory(limit=600)`.
pub(crate) const LIMIT: Duration = Duration::from_secs(600);

/// One line for a drift entry, as the script's `describe`. Each kind the planner records is named here; an unnamed
/// kind is still described, by its kind, so the verdict is always written instead of failing on the entry.
pub(crate) fn describe(drift: &Drift) -> String {
    let field = |key: &str| {
        drift
            .fields
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let what = {
        let repository = field("repository");
        if repository.is_empty() {
            field("organization")
        } else {
            repository
        }
    };
    match drift.kind.as_str() {
        "visibility" => format!(
            "{what} is {}, declared {}",
            field("live"),
            field("declared")
        ),
        "private-history" | "forbidden-history" => format!("{what} contains forbidden commits"),
        "ci-workflow-missing" => format!("{what} is missing its CI workflow"),
        "ci-workflow-unreadable" => format!(
            "{what} has an unreadable CI workflow, {}: {}",
            field("file"),
            field("reason")
        ),
        "ci-missing" => format!("{what} holds code but no .ci/ccid.toml: no build job runs"),
        "ci-dispatch-failed" => format!(
            "{what} had its Actions switched on but ci.yml could not be dispatched (status {})",
            drift
                .fields
                .get("status")
                .map_or_else(|| "None".to_owned(), |s| s.to_string())
        ),
        "renamed" => {
            let refused = drift
                .fields
                .get("refused")
                .and_then(Value::as_str)
                .unwrap_or("renamed");
            format!("{what} is absent: {refused}")
        }
        kind => format!("{what} drifts ({kind})"),
    }
}

/// The first 300 characters, as the script slices the error text.
fn truncate(text: String) -> String {
    text.chars().take(300).collect()
}

fn failure_error(failure: &Failure) -> String {
    truncate(format!("Failure: {failure}"))
}

fn panic_error(payload: &(dyn Any + Send)) -> String {
    let message = if let Some(text) = payload.downcast_ref::<&str>() {
        *text
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text
    } else {
        "reconciliation panicked"
    };
    truncate(format!("panic: {message}"))
}

/// The limit as the script writes it in the timeout message (`600`, `1`).
fn format_limit(limit: Duration) -> String {
    if limit.subsec_nanos() == 0 {
        limit.as_secs().to_string()
    } else {
        format!("{}", limit.as_secs_f64())
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

fn system_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Run `run` on a worker thread, waiting at most `limit`, publish the verdict in `directory`, and return the state
/// (`"healthy"`, `"drift"` or `"failing"`). A failure of the run, a panic and a timeout are all `failing`. The clock
/// is injected so a caller (a test) decides the `lastCheckedAt` it reads back.
pub(crate) fn advisory<F>(
    directory: &Path,
    limit: Duration,
    now: impl Fn() -> i64 + Send + Sync + 'static,
    unreached: &Unreached,
    judged: &Judged,
    run: F,
) -> String
where
    F: FnOnce() -> Result<Vec<Drift>, Failure> + Send + 'static,
{
    let (send, received) = mpsc::channel();
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        let _ = send.send(outcome);
    });
    let (state, error, drift) = match received.recv_timeout(limit) {
        Ok(Ok(Ok(drift))) => {
            if drift.is_empty() {
                ("healthy", None, drift)
            } else {
                ("drift", None, drift)
            }
        }
        Ok(Ok(Err(failure))) => ("failing", Some(failure_error(&failure)), Vec::new()),
        Ok(Err(payload)) => ("failing", Some(panic_error(&*payload)), Vec::new()),
        Err(mpsc::RecvTimeoutError::Timeout) => (
            "failing",
            Some(truncate(format!(
                "TimeoutError: reconciliation exceeded {} seconds",
                format_limit(limit)
            ))),
            Vec::new(),
        ),
        Err(mpsc::RecvTimeoutError::Disconnected) => (
            "failing",
            Some("panic: reconciliation panicked".into()),
            Vec::new(),
        ),
    };
    let unreached: Vec<String> = lock(unreached).iter().cloned().collect();
    if !unreached.is_empty() {
        eprintln!("cidp: not reached: {}", unreached.join(", "));
    }
    let unprobed = judged.unprobed.load(std::sync::atomic::Ordering::SeqCst);
    let failed: Vec<String> = lock(&judged.failed).iter().take(20).cloned().collect();
    publish(
        directory,
        state,
        now(),
        error,
        &drift,
        &unreached,
        (unprobed, &failed),
    );
    state.to_owned()
}

/// Publish the verdict: `status.json` atomically (a temporary file renamed over it), `json.dumps(verdict) + "\n"`
/// in the script's key order and separators. The `failing` marker is set before the status file is written and
/// removed only after it was written, so a stale or missing `status.json` is what the watchdog sees as down. An
/// unwritable verdict is printed to stderr; the state is still returned (and the caller still exits 0). A state
/// other than healthy is the script's line on stderr.
fn publish(
    directory: &Path,
    state: &str,
    at: i64,
    error: Option<String>,
    drift: &[Drift],
    unreached: &[String],
    judged: (u32, &[String]),
) {
    if let Err(e) = write_verdict(directory, state, at, error, drift, unreached, judged) {
        eprintln!(
            "cidp: the verdict could not be written to {}: {e}",
            directory.join("status.json").display()
        );
    }
    if state != "healthy" {
        eprintln!(
            "forge-state: {state}; the unit is deliberately not failed, see {}",
            directory.join("status.json").display()
        );
    }
}

fn write_verdict(
    directory: &Path,
    state: &str,
    at: i64,
    error: Option<String>,
    drift: &[Drift],
    unreached: &[String],
    (unprobed, failed): (u32, &[String]),
) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    let marker = directory.join("failing");
    if state == "failing" {
        // `touch`: create if absent, leave what is there alone.
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&marker)?;
    }
    let mut verdict = obj! {"state" => state, "lastCheckedAt" => at};
    // Their Actions switches were not judged by this run, whatever the state says.
    if unprobed > 0 {
        verdict.insert("ci_unprobed".into(), json!(unprobed));
    }
    if let Some(error) = &error {
        verdict.insert("error".into(), json!(error));
    }
    if !failed.is_empty() {
        verdict.insert("failed".into(), json!(failed));
    }
    if state == "drift" {
        let mut lines: Vec<Value> = drift.iter().take(20).map(|d| json!(describe(d))).collect();
        if drift.len() > 20 {
            lines.push(json!(format!("and {} more", drift.len() - 20)));
        }
        verdict.insert("drift".into(), Value::Array(lines));
    }
    if !unreached.is_empty() {
        verdict.insert("unreached".into(), json!(unreached));
    }
    let temporary = directory.join(".status.json.tmp");
    std::fs::write(
        &temporary,
        format!("{}\n", report::dumps(&Value::Object(verdict))),
    )?;
    std::fs::rename(&temporary, directory.join("status.json"))?;
    if state != "failing" {
        match std::fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What one apply run needs, built on the caller's thread and moved to the verdict's worker: the declaration, the
/// forge and its one adaptive transport, the token, and the planner's options (whose state directory is the
/// verdict's, so the probe cache is read and written there as the script does).
pub(crate) struct Prepared {
    pub(crate) declaration: crate::declaration::Declaration,
    pub(crate) forge: cidf::Forge,
    pub(crate) gate:
        std::sync::Arc<crate::adaptive::Adaptive<std::sync::Arc<dyn cidf::http::Http>>>,
    pub(crate) token: cidf::Token,
    pub(crate) options: Options,
}

/// The verdict mode's run: the apply of the declaration, on a worker thread under [`LIMIT`], its verdict published
/// in `directory`. A preparation that failed (no token) is the run's failure: `failing`, never a failed unit.
pub(crate) fn advisory_apply(directory: PathBuf, prepared: Result<Prepared, String>) -> String {
    let (unreached, judged) = prepared
        .as_ref()
        .map(|p| (p.options.unreached.clone(), p.options.judged.clone()))
        .unwrap_or_default();
    advisory(
        &directory,
        LIMIT,
        system_now,
        &unreached,
        &judged,
        move || {
            let prepared = prepared.map_err(Failure)?;
            let Prepared {
                declaration,
                forge,
                gate,
                token,
                options,
            } = prepared;
            // the second guard under the typed bodies: no write but a repository's creation may carry a visibility field
            let http: std::sync::Arc<dyn cidf::http::Http> =
                std::sync::Arc::new(crate::guard::NoVisibilityWrite(gate.clone()));
            let admin = cidf::administer(forge.clone(), http.clone(), Some(token.clone()));
            let editor = cidf::editor(forge.clone(), http.clone(), Some(token.clone()));
            let admin_maker: std::sync::Arc<dyn Fn() -> cidf::Admin + Send + Sync> = {
                let forge = forge.clone();
                let gate = gate.clone();
                let token = token.clone();
                std::sync::Arc::new(move || {
                    cidf::administer(
                        forge.clone(),
                        std::sync::Arc::new(crate::guard::NoVisibilityWrite(gate.clone())),
                        Some(token.clone()),
                    )
                })
            };
            let api: Box<dyn cidf::Api> =
                cidf::connect(forge.clone(), http.clone(), Some(token.clone()));
            let mut planner =
                Planner::with_editor(&declaration, &admin, &editor, Report::stdout(), options)
                    .with_dispatcher(Box::new(move |repo, dispatch| {
                        cidf::Api::dispatch_workflow(&*api, repo, dispatch)
                    }));
            planner = planner.with_gate(gate, admin_maker);
            planner.run().map(|(_, drift)| drift)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declaration::Declaration;
    use crate::guard::NoVisibilityWrite;
    use crate::obj;
    use crate::plan::Planner;
    use cidf::http::{Http, Request, Response};
    use cidf::testing::FakeForgejo;
    use cidf::{administer, editor, Error, Forge, Kind, TransportKind};
    use serde_json::json;
    use std::sync::Arc;

    /// The script's `Moved`: every call answers a redirect, here as the forge's 301 error.
    struct Moved;

    impl Http for Moved {
        fn send(&self, _request: &Request) -> cidf::Result<Response> {
            Err(Error::Status {
                status: 301,
                body: "moved".into(),
            })
        }
    }

    /// The script's `Slow`: every call takes seconds (the verdict's limit is injected far below it).
    struct Slow;

    impl Http for Slow {
        fn send(&self, _request: &Request) -> cidf::Result<Response> {
            std::thread::sleep(Duration::from_secs(2));
            Err(Error::Transport {
                kind: TransportKind::Other,
                detail: "slow".into(),
            })
        }
    }

    fn empty_declaration() -> Declaration {
        Declaration::parse(r#"{"schema": 1, "organizations": {}, "repositories": {}}"#).unwrap()
    }

    /// One apply run of the empty declaration over `http`, as the verdict's worker runs it.
    fn planner_run(http: Arc<dyn Http>) -> impl FnOnce() -> Result<Vec<Drift>, Failure> + Send {
        move || {
            let forge = Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
            let guarded: Arc<dyn Http> = Arc::new(NoVisibilityWrite(http));
            let admin = administer(forge.clone(), guarded.clone(), None);
            let editor = editor(forge.clone(), guarded.clone(), None);
            let api: Box<dyn cidf::Api> = cidf::connect(forge, guarded, None);
            let declaration = empty_declaration();
            let planner = Planner::with_editor(
                &declaration,
                &admin,
                &editor,
                Report::new(std::io::sink()),
                Options::new(&[], None),
            )
            .with_dispatcher(Box::new(move |repo, dispatch| {
                cidf::Api::dispatch_workflow(&*api, repo, dispatch)
            }));
            let mut planner = planner;
            planner.run().map(|(_, drift)| drift)
        }
    }

    fn read_verdict(directory: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(directory.join("status.json")).unwrap())
            .unwrap()
    }

    /// The script's `Advisory` test: a run is a verdict, never a failed unit — failing (301, then the timeout) sets
    /// the marker, healthy and drift publish and clear it, and an unwritable verdict still returns its state.
    #[test]
    fn a_run_is_a_verdict_never_a_failed_unit() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let marker = dir.join("failing");
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 1234,
                &Unreached::default(),
                &Judged::default(),
                planner_run(Arc::new(Moved) as Arc<dyn Http>),
            ),
            "failing"
        );
        let verdict = read_verdict(dir);
        assert_eq!(
            (verdict["state"].as_str(), verdict["lastCheckedAt"].as_i64()),
            (Some("failing"), Some(1234))
        );
        assert!(
            verdict["error"].as_str().unwrap().contains("301"),
            "{verdict}"
        );
        assert!(marker.exists());

        assert_eq!(
            advisory(
                dir,
                Duration::from_millis(50),
                || 0,
                &Unreached::default(),
                &Judged::default(),
                planner_run(Arc::new(Slow) as Arc<dyn Http>),
            ),
            "failing"
        );
        let error = read_verdict(dir)["error"].as_str().unwrap().to_owned();
        assert!(error.contains("TimeoutError"), "{error}");
        assert!(error.contains("reconciliation exceeded"), "{error}");

        let quiet = Arc::new(FakeForgejo::new());
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 5678,
                &Unreached::default(),
                &Judged::default(),
                planner_run(quiet.clone())
            ),
            "healthy"
        );
        assert_eq!(
            read_verdict(dir),
            json!({"state": "healthy", "lastCheckedAt": 5678})
        );
        // `json.dumps(verdict) + "\n"`: the script's separators and key order, byte for byte
        assert_eq!(
            std::fs::read_to_string(dir.join("status.json")).unwrap(),
            "{\"state\": \"healthy\", \"lastCheckedAt\": 5678}\n"
        );
        assert!(!marker.exists());

        let drifting = Arc::new(FakeForgejo::new());
        drifting.org("team", 7, "public"); // undeclared: private
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 9,
                &Unreached::default(),
                &Judged::default(),
                planner_run(drifting.clone())
            ),
            "drift"
        );
        assert_eq!(
            read_verdict(dir),
            json!({"state": "drift", "lastCheckedAt": 9, "drift": ["team is public, declared private"]})
        );
        assert!(!marker.exists());
        assert!(drifting.writes().is_empty());

        // an unwritable verdict (the state directory is a file) is printed, and the state is still the verdict's
        let blocked = dir.join("file");
        std::fs::write(&blocked, "not a directory").unwrap();
        assert_eq!(
            advisory(
                &blocked,
                LIMIT,
                || 0,
                &Unreached::default(),
                &Judged::default(),
                planner_run(quiet)
            ),
            "healthy"
        );

        // the run itself, outside the verdict, still fails with the forge's answer
        let failure = planner_run(Arc::new(Moved) as Arc<dyn Http>)().unwrap_err();
        assert!(failure.0.contains("301"), "{failure}");
    }

    /// The script's `Describe` test: one entry of each kind, including a visibility with no live or declared field
    /// elsewhere, described without a missing key.
    #[test]
    fn every_kind_is_described_without_a_missing_key() {
        let drift = |kind: &str, fields: serde_json::Map<String, Value>| Drift {
            kind: kind.into(),
            fields,
        };
        let entries = [
            drift(
                "visibility",
                obj! {"repository" => "team/new", "declared" => "private", "live" => "public"},
            ),
            drift(
                "visibility",
                obj! {"organization" => "team", "declared" => "public", "live" => "private"},
            ),
            drift(
                "private-history",
                obj! {"repository" => "team/pub", "commits" => ["aaa"]},
            ),
            drift(
                "forbidden-history",
                obj! {"repository" => "team/old", "commits" => ["bbb"]},
            ),
            drift("ci-workflow-missing", obj! {"repository" => "team/new"}),
            drift("ci-missing", obj! {"repository" => "team/b"}),
            drift(
                "ci-dispatch-failed",
                obj! {"repository" => "team/new", "ref" => "main", "status" => 422},
            ),
            drift(
                "renamed",
                obj! {"repository" => "team/new", "refused" => "renamed to team/other"},
            ),
        ];
        let described: Vec<String> = entries.iter().map(describe).collect();
        assert_eq!(
            described,
            [
                "team/new is public, declared private",
                "team is private, declared public",
                "team/pub contains forbidden commits",
                "team/old contains forbidden commits",
                "team/new is missing its CI workflow",
                "team/b holds code but no .ci/ccid.toml: no build job runs",
                "team/new had its Actions switched on but ci.yml could not be dispatched (status 422)",
                "team/new is absent: renamed to team/other",
            ]
        );
        // a renamed entry without the refused text still names the rename
        assert_eq!(
            describe(&drift("renamed", obj! {"repository" => "team/new"})),
            "team/new is absent: renamed"
        );
    }

    #[test]
    fn an_unnamed_kind_is_described_by_its_kind_and_never_raises() {
        let drift = Drift {
            kind: "other".into(),
            fields: obj! {"repository" => "team/new"},
        };
        assert_eq!(describe(&drift), "team/new drifts (other)");
    }

    /// A panic of the run is a failing verdict, marker included, not a crashed unit.
    #[test]
    fn a_panic_is_a_failing_verdict() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 42,
                &Unreached::default(),
                &Judged::default(),
                move || panic!("boom")
            ),
            "failing"
        );
        let verdict = read_verdict(dir);
        assert!(
            verdict["error"].as_str().unwrap().contains("boom"),
            "{verdict}"
        );
        assert!(dir.join("failing").exists());
    }

    /// At most twenty drift lines are published, then how many more there are.
    #[test]
    fn more_than_twenty_drifts_are_summarised() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let drift: Vec<Drift> = (0..25)
            .map(|i| Drift {
                kind: "visibility".into(),
                fields: obj! {"repository" => format!("team/r{i}"), "declared" => "private", "live" => "public"},
            })
            .collect();
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 7,
                &Unreached::default(),
                &Judged::default(),
                move || Ok(drift)
            ),
            "drift"
        );
        let lines = read_verdict(dir)["drift"].as_array().unwrap().clone();
        assert_eq!(lines.len(), 21);
        assert_eq!(lines[0], json!("team/r0 is public, declared private"));
        assert_eq!(lines[20], json!("and 5 more"));
    }

    /// The published error is the first 300 characters of `<Type>: <message>`.
    #[test]
    fn an_error_is_truncated_to_300_characters() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        assert_eq!(
            advisory(
                dir,
                LIMIT,
                || 7,
                &Unreached::default(),
                &Judged::default(),
                move || { Err(Failure("x".repeat(400))) }
            ),
            "failing"
        );
        let error = read_verdict(dir)["error"].as_str().unwrap().to_owned();
        assert_eq!(error.chars().count(), 300);
        assert!(error.starts_with("Failure: "), "{error}");
    }
}

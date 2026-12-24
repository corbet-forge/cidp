//! One repository's failure does not stop the others, and what a run did not judge is said.
use crate::adaptive::{Adaptive, Clock};
use crate::plan::{lock, Judged, Options, Planner, Unreached};
use crate::report::Report;
use crate::tests::*;
use crate::validate::validate;
use crate::verdict::advisory;
use cidf::http::{Http, Method, Request, Response};
use cidf::testing::FakeForgejo;
use cidf::{administer, editor, Forge, Kind};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A clock whose sleep moves it on instead of waiting: the transport's pauses before a read is repeated cost the tests
/// nothing.
struct NoWait {
    base: Instant,
    slept: AtomicU64,
}

impl NoWait {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            slept: AtomicU64::new(0),
        }
    }
}

impl Clock for NoWait {
    fn now(&self) -> Instant {
        self.base + Duration::from_nanos(self.slept.load(Ordering::SeqCst))
    }
    fn sleep(&self, duration: Duration) {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.slept.fetch_add(nanos, Ordering::SeqCst);
    }
    fn unix_secs(&self) -> f64 {
        0.0
    }
}

/// Fails every request of one method on one path with a transport error.
struct Broken {
    inner: Arc<FakeForgejo>,
    method: Method,
    path: &'static str,
}

impl Http for Broken {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let path = request.url.split('?').next().unwrap_or_default();
        if request.method == self.method && path.ends_with(self.path) {
            return Err(cidf::Error::Transport {
                kind: cidf::TransportKind::Other,
                detail: "no answer".into(),
            });
        }
        self.inner.send(request)
    }
}

/// Four ccid repositories `team/a` to `team/d` with Actions off.
fn forge_of_four() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    for (id, name) in ["a", "b", "c", "d"].iter().enumerate() {
        let name = format!("team/{name}");
        repo(
            &fake,
            &name,
            true,
            json!({"has_actions": false, "default_branch": "main", "id": id + 1, "updated_at": "t1"}),
        );
        fake.file(&name, ".ci/ccid.toml");
        fake.file(&name, ".forgejo/workflows/ci.yml");
    }
    fake
}

fn decl() -> Value {
    json!({"schema": 1, "personal_namespaces": ["alice"],
           "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {}})
}

fn switched(fake: &FakeForgejo) -> Vec<String> {
    fake.writes()
        .iter()
        .filter(|w| w.method == Method::Patch)
        .map(|w| w.path.clone())
        .collect()
}

fn run(
    http: Arc<dyn Http>,
    concurrent: bool,
    apply: bool,
    options: Options,
) -> (Result<u32, String>, Buf) {
    let gate = Arc::new(Adaptive::with_clock(http, Box::new(NoWait::new())));
    let forge = || Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
    let admin = administer(forge(), gate.clone(), None);
    let editor = editor(forge(), gate.clone(), None);
    let d = parse(&decl()).unwrap();
    validate(&d, None).unwrap();
    let out = Buf::default();
    let report = Report::new(Box::new(out.clone()));
    let mut planner = if apply {
        Planner::with_editor(&d, &admin, &editor, report, options)
    } else {
        Planner::new(&d, &admin, report, options)
    };
    if concurrent {
        let gate_for = gate.clone();
        let maker = Arc::new(move || administer(forge(), gate_for.clone(), None));
        planner = planner.with_gate(gate, maker);
    }
    let result = planner.run().map(|r| r.0).map_err(|e| e.to_string());
    (result, out)
}

#[test]
fn a_repository_whose_write_fails_does_not_stop_the_others() {
    for concurrent in [false, true] {
        let fake = forge_of_four();
        let broken = Arc::new(Broken {
            inner: fake.clone(),
            method: Method::Patch,
            path: "/repos/team/a",
        });
        let options = Options::new(&[], None);
        let judged = options.judged.clone();
        let (result, out) = run(broken, concurrent, true, options);
        assert!(result.is_err());
        assert_eq!(
            switched(&fake),
            ["/repos/team/b", "/repos/team/c", "/repos/team/d"]
        );
        assert_eq!(lock(&judged.failed).clone(), ["team/a"]);
        assert!(out
            .lines()
            .iter()
            .any(|l| l["repository"] == "team/a" && l["failed"].is_string()));
    }
}

#[test]
fn a_repository_that_cannot_be_observed_does_not_stop_the_others() {
    for concurrent in [false, true] {
        let fake = forge_of_four();
        let broken = Arc::new(Broken {
            inner: fake.clone(),
            method: Method::Get,
            path: "/repos/team/b/contents/.ci/ccid.toml",
        });
        let options = Options::new(&[], None);
        let judged = options.judged.clone();
        let (result, _) = run(broken, concurrent, true, options);
        assert!(result.is_err(), "concurrent {concurrent}");
        assert_eq!(
            switched(&fake),
            ["/repos/team/a", "/repos/team/c", "/repos/team/d"]
        );
        assert_eq!(lock(&judged.failed).clone(), ["team/b"]);
    }
}

#[test]
fn the_verdict_names_what_failed() {
    let fake = forge_of_four();
    let broken = Arc::new(Broken {
        inner: fake,
        method: Method::Patch,
        path: "/repos/team/a",
    });
    let verdict = tempfile::tempdir().unwrap();
    let judged = Judged::default();
    let mut options = Options::new(&[], None);
    options.judged = judged.clone();
    let state = advisory(
        verdict.path(),
        Duration::from_secs(60),
        || 1,
        &Unreached::default(),
        &judged,
        move || match run(broken, false, true, options).0 {
            Ok(_) => Ok(Vec::new()),
            Err(e) => Err(crate::plan::Failure(e)),
        },
    );
    assert_eq!(state, "failing");
    let status: Value =
        serde_json::from_str(&std::fs::read_to_string(verdict.path().join("status.json")).unwrap())
            .unwrap();
    assert_eq!(status["failed"], json!(["team/a"]));
}

/// The budget of a run takes what was never probed first, in a plan too, and the summary counts what it left.
#[test]
fn the_probe_budget_reaches_every_repository_and_says_what_it_left() {
    for concurrent in [false, true] {
        let fake = forge_of_four();
        let state = tempfile::tempdir().unwrap();
        let mut seen = Vec::new();
        for turn in 0..4 {
            let mut options = Options::new(&[], Some(state.path().to_owned()));
            options.budget = 2;
            let now = 1000.0 + f64::from(turn) * 1e7;
            options.now = Box::new(move || now);
            let (result, out) = run(fake.clone(), concurrent, false, options);
            result.unwrap();
            let lines = out.lines();
            assert_eq!(lines.last().unwrap()["ci_unprobed"], 3, "{lines:?}");
            seen.extend(
                lines
                    .iter()
                    .filter(|l| l["repository"].is_string())
                    .filter_map(|l| l["repository"].as_str().map(str::to_owned)),
            );
        }
        seen.sort();
        seen.dedup();
        assert_eq!(
            seen,
            ["team/a", "team/b", "team/c", "team/d"],
            "concurrent {concurrent}"
        );
    }
}

/// Early names pushed between the runs must not take the budget again and again: a repository never probed goes first.
#[test]
fn pushes_to_early_names_do_not_starve_the_late_ones() {
    for concurrent in [false, true] {
        let fake = forge_of_four();
        let state = tempfile::tempdir().unwrap();
        for turn in 0..4 {
            for (id, name) in ["team/a", "team/b"].iter().enumerate() {
                let at = format!("t{turn}-pushed");
                repo(
                    &fake,
                    name,
                    true,
                    json!({"has_actions": turn > 0, "default_branch": "main", "id": id + 1, "updated_at": at}),
                );
            }
            let mut options = Options::new(&[], Some(state.path().to_owned()));
            options.budget = 4;
            let now = 1000.0 + f64::from(turn) * 10.0;
            options.now = Box::new(move || now);
            run(fake.clone(), concurrent, true, options).0.unwrap();
        }
        for name in ["/repos/team/c", "/repos/team/d"] {
            assert!(
                switched(&fake).iter().any(|p| p == name),
                "concurrent {concurrent}: {name} was never reached: {:?}",
                switched(&fake)
            );
        }
    }
}

/// The verdict counts what the CI probe budget did not reach, so that a healthy state hides no switch that was never
/// judged.
#[test]
fn the_verdict_counts_what_the_probe_budget_did_not_reach() {
    let fake = forge_of_four();
    let verdict = tempfile::tempdir().unwrap();
    let judged = Judged::default();
    let mut options = Options::new(&[], None);
    options.judged = judged.clone();
    options.budget = 2;
    advisory(
        verdict.path(),
        Duration::from_secs(60),
        || 1,
        &Unreached::default(),
        &judged,
        move || match run(fake, false, true, options).0 {
            Ok(_) => Ok(Vec::new()),
            Err(e) => Err(crate::plan::Failure(e)),
        },
    );
    let status: Value =
        serde_json::from_str(&std::fs::read_to_string(verdict.path().join("status.json")).unwrap())
            .unwrap();
    assert_eq!(status["ci_unprobed"], 3);
}

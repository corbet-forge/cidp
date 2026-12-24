//! `--only` (M16): only the named repositories are reconciled. The run still
//! lists organizations and repositories (cheap, needed to find them), but
//! nothing below `/repos/` is read or written for an unnamed repository, no
//! `/orgs` request goes beyond the listing, the probe cache and the digests
//! are neither read nor saved, and the summary is as always.
//!
//! The brief's cases: only the named repositories are read or written; a
//! named repository whose `.ci/ccid.toml` appeared since the probe cache was
//! written gets `has_actions` switched on in the same run (the cache is
//! bypassed); the cache file is unchanged after the run; unnamed drift is
//! not reported; a named repository that is not on the forge is reported
//! `absent` with no failure. (A malformed name is exit 2: `tests/cli.rs`.)
use crate::adaptive::Adaptive;
use crate::plan::{Options, Planner};
use crate::report::Report;
use crate::tests::*;
use crate::validate::validate;
use cidf::http::Http;
use cidf::testing::FakeForgejo;
use cidf::{administer, editor, Admin, Editor, Forge, Kind};
use serde_json::{json, Value};
use std::sync::Arc;

fn only(names: &[&str]) -> Option<Vec<String>> {
    Some(names.iter().map(|n| (*n).to_owned()).collect())
}

fn only_options(names: &[&str], state_dir: Option<std::path::PathBuf>) -> Options {
    let mut o = Options::new(&contributed(), state_dir);
    o.only = only(names);
    o
}

/// The path of every request below `/repos/` (the listing is `/repos/search`).
fn repo_requests(fake: &FakeForgejo) -> Vec<String> {
    fake.requests()
        .iter()
        .map(|r| r.path.clone())
        .filter(|p| {
            p.starts_with("/repos/")
                && !p.starts_with("/repos/search")
                && p.matches('/').count() >= 3
        })
        .collect()
}

fn org_requests(fake: &FakeForgejo) -> Vec<String> {
    fake.requests()
        .iter()
        .map(|r| r.path.clone())
        .filter(|p| p.starts_with("/orgs"))
        .collect()
}

/// Two declared repositories and one undeclared, all with drift or changes
/// waiting, on a forge where `team` exists.
fn three_repos() -> (Arc<FakeForgejo>, Value) {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    // team/a: a settings drift (description), a topic drift, forbidden history.
    repo(
        &fake,
        "team/a",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1",
               "description": "old", "topics": ["stale"]}),
    );
    fake.commit("team/a", &"a".repeat(40));
    // team/b: a visibility drift (declared private, live public).
    repo(
        &fake,
        "team/b",
        false,
        json!({"has_actions": false, "default_branch": "main", "id": 2, "updated_at": "t1"}),
    );
    // team/free: undeclared.
    repo(
        &fake,
        "team/free",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 3, "updated_at": "t1"}),
    );
    let mut d = declaration();
    d["repositories"] = json!({
        "team/a": {"visibility": "private",
                   "settings": {"description": "new"},
                   "topics": ["rust"],
                   "forbidden_commits": ["a".repeat(40)]},
        "team/b": {"visibility": "private", "settings": {"description": "b"}}});
    d["organizations"]["team"]["description"] = json!("The team");
    (fake, d)
}

fn admin_of(fake: &Arc<FakeForgejo>) -> cidf::Admin {
    administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake.clone(),
        None,
    )
}

type Gate = Arc<Adaptive<Arc<dyn Http>>>;
type AdminMaker = Arc<dyn Fn() -> Admin + Send + Sync>;

/// The concurrent run over one fake: one adaptive gate over the fake (read-only where a plan is), one `Admin` per
/// worker over the same gate, `Planner::with_gate` as `main` builds it. The initial `admin` reads through the gate
/// too, so every read of the run goes through one transport.
fn concurrent_pair(fake: &Arc<FakeForgejo>, read_only: bool) -> (Gate, Admin, AdminMaker) {
    let inner: Arc<dyn Http> = if read_only {
        Arc::new(cidf::http::ReadOnly(fake.clone()))
    } else {
        fake.clone()
    };
    let gate = Arc::new(Adaptive::new(inner));
    let admin_of_gate = {
        let gate = gate.clone();
        move || {
            administer(
                Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
                gate.clone(),
                None,
            )
        }
    };
    let maker: AdminMaker = Arc::new(admin_of_gate.clone());
    (gate, admin_of_gate(), maker)
}

fn concurrent_editor(gate: &Gate) -> Editor {
    let http: Arc<dyn Http> = Arc::new(crate::guard::NoVisibilityWrite(gate.clone()));
    editor(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        http,
        None,
    )
}

pub(crate) fn run_concurrent(
    decl: &Value,
    fake: &Arc<FakeForgejo>,
    options: Options,
    apply: bool,
) -> Plan {
    let out = Buf::default();
    let d = parse(decl).unwrap();
    validate(&d, None).unwrap();
    let (gate, admin, maker) = concurrent_pair(fake, !apply);
    let mut planner = if apply {
        let editor = concurrent_editor(&gate);
        // the editor is borrowed by the planner: leak it for the run, as an apply's editor outlives the run
        let editor = Box::leak(Box::new(editor));
        Planner::with_editor(&d, &admin, editor, Report::new(out.clone()), options)
    } else {
        Planner::new(&d, &admin, Report::new(out.clone()), options)
    };
    planner = planner.with_gate(gate, maker);
    Plan {
        result: planner.run(),
        out,
    }
}

#[test]
fn only_the_named_repository_is_read_or_written() {
    let (fake, d) = three_repos();
    let plan = run_with(&d, &admin_of(&fake), only_options(&["team/a"], None));
    let (_, drift) = plan.result.unwrap();
    let lines = plan.out.lines();

    // the named repository's own changes and drift are reported …
    assert!(lines
        .iter()
        .any(|l| l["change"] == "settings" && l["repository"] == "team/a"));
    assert!(lines
        .iter()
        .any(|l| l["change"] == "topics" && l["repository"] == "team/a"));
    assert!(drift
        .iter()
        .any(|dr| dr.kind == "forbidden-history" && dr.fields["repository"] == "team/a"));
    assert!(lines.last().unwrap()["changes"].as_u64().unwrap() >= 2);

    // … and nothing else is: no visibility drift of team/b, no organization
    // description, no settings of team/b or team/free.
    assert!(!drift.iter().any(|dr| dr.fields["repository"] == "team/b"));
    assert!(!lines.iter().any(|l| l["organization"] == "team"));
    assert!(!lines
        .iter()
        .any(|l| l["repository"] == "team/b" || l["repository"] == "team/free"));

    // the request log: listing only, plus requests for the named one below
    // /repos/; nothing for any other repository and no /orgs beyond the
    // listing.
    for p in repo_requests(&fake) {
        assert!(
            p.starts_with("/repos/team/a"),
            "a request for an unnamed repository: {p}"
        );
    }
    assert!(repo_requests(&fake)
        .iter()
        .any(|p| p.starts_with("/repos/team/a")));
    assert!(
        org_requests(&fake)
            .iter()
            .all(|p| p == "/orgs" || p.starts_with("/orgs?")),
        "{:?}",
        org_requests(&fake)
    );
    assert!(fake.writes().is_empty()); // a plan
}

#[test]
fn a_named_repository_absent_is_reported_and_not_a_failure() {
    let (fake, d) = three_repos();
    // team/gone is declared (with a second field, so it is no redundant
    // entry) and not on the forge.
    let mut d = d.clone();
    d["repositories"]["team/gone"] =
        json!({"visibility": "private", "settings": {"description": "gone"}});
    let plan = run_with(
        &d,
        &admin_of(&fake),
        only_options(&["team/gone", "team/a"], None),
    );
    let (changes, drift) = plan.result.unwrap();
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/gone", "state": "absent"})));
    // no failure, and team/a was still reconciled
    assert!(changes >= 1, "{changes}");
    let _ = drift;
    for p in repo_requests(&fake) {
        // the absent name is asked for, as the script asks
        assert!(
            p.starts_with("/repos/team/a") || p == "/repos/team/gone",
            "{p}"
        );
    }
}

#[test]
fn an_absent_named_repository_that_is_not_declared_is_reported() {
    let (fake, d) = three_repos();
    let plan = run_with(&d, &admin_of(&fake), only_options(&["team/nowhere"], None));
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (0, 0));
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/nowhere", "state": "absent"})));
    // asked for by name, and nothing else is read
    assert_eq!(repo_requests(&fake), ["/repos/team/nowhere"]);
}

#[test]
fn only_creates_a_named_declared_repository() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/other",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 2, "updated_at": "t1",
               "description": "other"}),
    );
    let mut d = declaration();
    d["repositories"]["team/new"] =
        json!({"visibility": "private", "create": true, "settings": {"description": "new repo"}});
    d["repositories"]["team/other"] =
        json!({"visibility": "private", "settings": {"description": "declared"}});
    // a plan of the named, absent, create-declared repository reports its
    // creation (and nothing for team/other, whose description also drifts).
    let plan = run_with(&d, &admin_of(&fake), only_options(&["team/new"], None));
    let (changes, drift) = plan.result.unwrap();
    assert_eq!(drift.len(), 0);
    assert!(plan
        .out
        .lines()
        .contains(&json!({"action": "create", "repository": "team/new", "applied": false})));
    assert_eq!(changes, 1);
    assert!(fake.writes().is_empty());
    assert!(fake.stored_repo("team/new").is_none());
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| l["repository"] == "team/other"));
}

/// A cache written for `team/a` without a `.ci/ccid.toml`: the file has since
/// appeared, so the named repository gets Actions on in the same run (the
/// cache is bypassed); the cache file is unchanged after the run; and the
/// unnamed repository is not probed at all.
#[test]
fn the_probe_cache_is_bypassed_and_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    // the cached answer for team/a (id 1, updated_at t1) says: no ccid.toml.
    let cache_before =
        r#"{"1": {"at": "t1", "time": 1000.0, "ccid": false, "workflows": false, "code": false}} "#
            .strip_suffix(' ')
            .unwrap()
            .to_owned();
    std::fs::write(dir.path().join("ci-probes.json"), &cache_before).unwrap();

    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/a",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("team/a", ".ci/ccid.toml");
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    repo(
        &fake,
        "team/b",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 2, "updated_at": "t1"}),
    );
    fake.file("team/b", ".ci/ccid.toml");
    let mut d = ci_declaration(json!({}));
    d["repositories"] = json!({});

    let mut options = only_options(&["team/a"], Some(dir.path().to_owned()));
    options.now = Box::new(|| 1001.0);
    let plan = run_with(&d, &admin_of(&fake), options);
    plan.result.as_ref().unwrap();

    // has_actions switched on for the named one, read fresh …
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/a", "change": "settings", "to": {"has_actions": true}, "applied": false})
    ));
    // … the unnamed one was not probed and got no line …
    assert!(fake.reads().iter().all(|p| !p.starts_with("/repos/team/b")));
    assert!(!plan.out.lines().iter().any(|l| l["repository"] == "team/b"));
    // … a fresh read of the named one's contents happened …
    assert!(fake
        .reads()
        .iter()
        .any(|p| p.starts_with("/repos/team/a/contents")));
    // … and the cache file is exactly what it was.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("ci-probes.json")).unwrap(),
        cache_before
    );
}

/// The same cache, without `--only`, would answer from the cache and leave
/// Actions off: the bypass above is what switches it on.
#[test]
fn without_only_the_fresh_cache_would_keep_actions_off() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ci-probes.json"),
        r#"{"1": {"at": "t1", "time": 1000.0, "ccid": false, "workflows": false, "code": false}}"#,
    )
    .unwrap();
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/a",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("team/a", ".ci/ccid.toml");
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    let mut options = Options::new(&[], Some(dir.path().to_owned()));
    options.now = Box::new(|| 1001.0);
    // well within the TTL, so the cache answers
    let plan = run_with(&ci_declaration(json!({})), &admin_of(&fake), options);
    plan.result.as_ref().unwrap();
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| { l["repository"] == "team/a" && l["change"] == "settings" }));
}

/// With `--only`, no digests are read or written either, even when a digests
/// path is named.
#[test]
fn digests_are_neither_read_nor_written_with_only() {
    let dir = tempfile::tempdir().unwrap();
    let digests = dir.path().join("digests.json");
    std::fs::write(&digests, "{\"format\":1,\"entries\":{}}\n").unwrap();
    let (fake, d) = three_repos();
    let mut options = only_options(&["team/a"], None);
    options.digests_path = Some(digests.clone());
    let plan = run_with(&d, &admin_of(&fake), options);
    plan.result.unwrap();
    assert_eq!(
        std::fs::read_to_string(&digests).unwrap(),
        "{\"format\":1,\"entries\":{}}\n"
    );
}

/// The forge-wide kinds (system hooks, OAuth2 applications, teams, organization secrets) are not a repository's: with
/// `--only` they are neither read nor written, in a plan or in an apply.
#[test]
fn a_restricted_run_leaves_the_forge_wide_kinds_alone() {
    let (fake, mut d) = three_repos();
    d["system_hooks"] = json!([{"type": "forgejo", "url": "https://hooks.example/s", "content_type": "json",
        "events": ["push"], "branch_filter": "*", "active": true, "secret": "brain:forge.yml:hmac"}]);
    d["oauth2_applications"] = json!([{"name": "tool", "redirect_uris": ["http://127.0.0.1/"], "confidential_client": false}]);
    d["organizations"]["team"]["teams"] =
        json!({"yard": {"permission": "write", "repositories": ["a"]}});
    d["org_actions_secrets"] =
        json!([{"name": "ONE", "secret": "secrets/v.enc", "organizations": ["team"]}]);
    let plan = run_with(&d, &admin_of(&fake), only_options(&["team/a"], None));
    plan.result.unwrap();
    let (admin, editor) = crate::tests_repos::pair(&fake);
    let mut options = only_options(&["team/a"], None);
    options.secrets = Some(secret_dir());
    crate::tests_repos::apply_with(&d, &admin, &editor, options)
        .result
        .unwrap();
    let all: Vec<String> = fake.requests().iter().map(|r| r.path.clone()).collect();
    for kind in ["/admin/", "/user/", "/teams", "/actions/secrets"] {
        assert!(
            !all.iter().any(|p| p.contains(kind)),
            "{kind} was asked for: {all:?}"
        );
    }
    assert!(
        !fake
            .writes()
            .iter()
            .any(|w| !w.path.starts_with("/repos/team/a")),
        "{:?}",
        fake.writes()
    );
}

// --------------------------------------------------------------------------------------------------- concurrent

/// The three central `--only` cases through the CONCURRENT path (`Planner::with_gate`, as production runs it):
/// only the named repository is read or written.
#[test]
fn concurrently_only_the_named_repository_is_read_or_written() {
    let (fake, d) = three_repos();
    let plan = run_concurrent(&d, &fake, only_options(&["team/a"], None), false);
    let (_, drift) = plan.result.as_ref().unwrap();
    let lines = plan.out.lines();

    assert!(lines
        .iter()
        .any(|l| l["change"] == "settings" && l["repository"] == "team/a"));
    assert!(lines
        .iter()
        .any(|l| l["change"] == "topics" && l["repository"] == "team/a"));
    assert!(drift
        .iter()
        .any(|dr| dr.kind == "forbidden-history" && dr.fields["repository"] == "team/a"));
    assert!(!drift.iter().any(|dr| dr.fields["repository"] == "team/b"));
    assert!(!lines.iter().any(|l| l["organization"] == "team"));
    assert!(!lines
        .iter()
        .any(|l| l["repository"] == "team/b" || l["repository"] == "team/free"));

    for p in repo_requests(&fake) {
        assert!(
            p.starts_with("/repos/team/a"),
            "a request for an unnamed repository: {p}"
        );
    }
    assert!(repo_requests(&fake)
        .iter()
        .any(|p| p.starts_with("/repos/team/a")));
    assert!(
        org_requests(&fake)
            .iter()
            .all(|p| p == "/orgs" || p.starts_with("/orgs?")),
        "{:?}",
        org_requests(&fake)
    );
    assert!(fake.writes().is_empty()); // a plan

    // an apply through the same path writes only the named repository
    let plan = run_concurrent(&d, &fake, only_options(&["team/a"], None), true);
    plan.result.as_ref().unwrap();
    assert!(
        fake.writes()
            .iter()
            .all(|w| w.path.starts_with("/repos/team/a")),
        "{:?}",
        fake.writes()
    );
    assert!(
        !fake.writes().is_empty(),
        "the apply wrote the named repository"
    );
}

/// Concurrently, a named repository whose `.ci/ccid.toml` appeared since the probe cache was written gets
/// Actions on in the same run, and the cache file is unchanged.
#[test]
fn concurrently_the_probe_cache_is_bypassed_and_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let cache_before =
        r#"{"1": {"at": "t1", "time": 1000.0, "ccid": false, "workflows": false, "code": false}}"#;
    std::fs::write(dir.path().join("ci-probes.json"), cache_before).unwrap();

    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/a",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("team/a", ".ci/ccid.toml");
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    repo(
        &fake,
        "team/b",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 2, "updated_at": "t1"}),
    );
    fake.file("team/b", ".ci/ccid.toml");
    let mut d = ci_declaration(json!({}));
    d["repositories"] = json!({});

    let mut options = only_options(&["team/a"], Some(dir.path().to_owned()));
    options.now = Box::new(|| 1001.0);
    let plan = run_concurrent(&d, &fake, options, false);
    plan.result.as_ref().unwrap();

    assert!(plan.out.lines().contains(
        &json!({"repository": "team/a", "change": "settings", "to": {"has_actions": true}, "applied": false})
    ));
    assert!(fake.reads().iter().all(|p| !p.starts_with("/repos/team/b")));
    assert!(!plan.out.lines().iter().any(|l| l["repository"] == "team/b"));
    assert!(fake
        .reads()
        .iter()
        .any(|p| p.starts_with("/repos/team/a/contents")));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("ci-probes.json")).unwrap(),
        cache_before
    );
}

/// Concurrently, an absent named repository is reported, with no failure, and
/// the present named one is still reconciled.
#[test]
fn concurrently_an_absent_named_repository_is_reported() {
    let (fake, d) = three_repos();
    let mut d = d.clone();
    d["repositories"]["team/gone"] =
        json!({"visibility": "private", "settings": {"description": "gone"}});
    let plan = run_concurrent(
        &d,
        &fake,
        only_options(&["team/gone", "team/a"], None),
        false,
    );
    let (changes, _) = plan.result.as_ref().unwrap();
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/gone", "state": "absent"})));
    assert!(*changes >= 1, "{changes}");
    for p in repo_requests(&fake) {
        // the absent name is asked for, as the script asks
        assert!(
            p.starts_with("/repos/team/a") || p == "/repos/team/gone",
            "{p}"
        );
    }
}

/// A named repository of a live but UNDECLARED organization: the serial path probes it (its owner is ours for
/// the derivation), so the concurrent observer must probe it too — the same report, the same reads.
#[test]
fn concurrently_a_named_repository_of_an_undeclared_organization_is_probed_like_the_serial_path() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "else", 9, "public");
    repo(
        &fake,
        "else/tool",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("else/tool", ".ci/ccid.toml");
    let mut d = ci_declaration(json!({}));
    d["repositories"] = json!({});

    let serial = run_with(&d, &admin_of(&fake), only_options(&["else/tool"], None));
    serial.result.as_ref().unwrap();
    assert!(serial.out.lines().contains(
        &json!({"repository": "else/tool", "change": "settings", "to": {"has_actions": true}, "applied": false})
    ));
    let serial_reads = fake.reads();

    fake.clear_log();
    let concurrent = run_concurrent(&d, &fake, only_options(&["else/tool"], None), false);
    concurrent.result.as_ref().unwrap();
    assert_eq!(serial.out.text(), concurrent.out.text());
    assert_eq!(
        format!("{:?}", serial.result),
        format!("{:?}", concurrent.result)
    );
    let mut concurrent_reads = fake.reads();
    let mut serial_reads = serial_reads;
    concurrent_reads.sort();
    serial_reads.sort();
    assert_eq!(concurrent_reads, serial_reads);
}

/// Absent `--only` names are reported in command-line order (declared and undeclared alike), duplicates once.
#[test]
fn absent_named_repositories_are_reported_in_command_line_order() {
    let (fake, d) = three_repos();
    let mut d = d.clone();
    d["repositories"]["team/gone"] =
        json!({"visibility": "private", "settings": {"description": "gone"}});
    let names = [
        "team/zzz-gone",
        "team/gone",
        "team/aaa-gone",
        "team/zzz-gone",
        "team/a",
    ];
    let plan = run_with(&d, &admin_of(&fake), only_options(&names, None));
    plan.result.as_ref().unwrap();
    // the named present repository is still reconciled; the absent ones are
    // reported as below and nothing else is.
    let absent: Vec<Value> = plan
        .out
        .lines()
        .into_iter()
        .filter(|l| l["state"] == "absent")
        .collect();
    assert_eq!(
        absent,
        [
            json!({"repository": "team/zzz-gone", "state": "absent"}),
            json!({"repository": "team/gone", "state": "absent"}),
            json!({"repository": "team/aaa-gone", "state": "absent"}),
        ]
    );
}

/// With both budgets at zero a full run probes nothing and derives nothing; with
/// `--only` the named repository is probed and derived whatever the budgets, on
/// the serial and the concurrent path alike, while the other repository is left alone.
#[test]
fn only_probes_named_repositories_whatever_the_budgets() {
    // A rendered `ci.yml` as `ccid render` writes it (one always-on PR job).
    let workflow = "# Generated by ccid render v1; edit .ci/ccid.toml instead.\n# Forgejo Actions adapter: runs of the declared checks.\nname: ci\non:\n  push:\n    branches: [main]\n  pull_request:\n  workflow_dispatch:\nconcurrency:\n  group: ccid-ci-${{ github.ref }}\njobs:\n  verify:\n    runs-on: linux\n    steps:\n      - name: Run\n";
    let setup = || {
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 7, "public");
        for (id, name) in [(1, "team/a"), (2, "team/b")] {
            repo(
                &fake,
                name,
                true,
                json!({"has_actions": false, "default_branch": "main", "id": id, "updated_at": "t1"}),
            );
            fake.file(name, ".ci/ccid.toml");
            fake.file_text(name, ".forgejo/workflows/ci.yml", workflow);
            fake.protection(
                name,
                json!({"rule_name": "main", "branch_name": "main", "enable_push": true,
                       "apply_to_admins": true, "enable_status_check": false}),
            );
        }
        (fake, ci_declaration(json!({})))
    };
    let zero_budgets = |mut options: Options| {
        options.budget = 0;
        options.protection_budget = 0;
        options
    };
    let has_actions_line = |plan: &Plan, name: &str| {
        plan.out.lines().iter().any(|l| {
            l["repository"] == name && l["change"] == "settings" && l["to"]["has_actions"] == true
        })
    };
    let derived_line = |plan: &Plan, name: &str| {
        plan.out
            .lines()
            .iter()
            .any(|l| l["repository"] == name && l["change"] == "branch-protection-derived-update")
    };

    // Full run at zero budgets: neither repository is probed or derived.
    let (fake, d) = setup();
    let plan = run_with(
        &d,
        &admin_of(&fake),
        zero_budgets(Options::new(&contributed(), None)),
    );
    plan.result.as_ref().unwrap();
    for name in ["team/a", "team/b"] {
        assert!(!has_actions_line(&plan, name), "full run probed {name}");
        assert!(!derived_line(&plan, name), "full run derived {name}");
    }

    // Serial restricted run: the named repository is probed and derived, the other untouched.
    let (fake, d) = setup();
    let plan = run_with(
        &d,
        &admin_of(&fake),
        zero_budgets(only_options(&["team/a"], None)),
    );
    plan.result.as_ref().unwrap();
    assert!(
        has_actions_line(&plan, "team/a"),
        "serial --only did not probe team/a"
    );
    assert!(
        derived_line(&plan, "team/a"),
        "serial --only did not derive team/a"
    );
    assert!(
        !has_actions_line(&plan, "team/b"),
        "serial --only probed team/b"
    );
    assert!(
        !derived_line(&plan, "team/b"),
        "serial --only derived team/b"
    );
    assert!(fake
        .reads()
        .iter()
        .all(|p| !p.starts_with("/repos/team/b/contents")));

    // Concurrent restricted run: the same, through `with_gate`.
    let (fake, d) = setup();
    let plan = run_concurrent(
        &d,
        &fake,
        zero_budgets(only_options(&["team/a"], None)),
        false,
    );
    plan.result.as_ref().unwrap();
    assert!(
        has_actions_line(&plan, "team/a"),
        "concurrent --only did not probe team/a"
    );
    assert!(
        derived_line(&plan, "team/a"),
        "concurrent --only did not derive team/a"
    );
    assert!(
        !has_actions_line(&plan, "team/b"),
        "concurrent --only probed team/b"
    );
    assert!(
        !derived_line(&plan, "team/b"),
        "concurrent --only derived team/b"
    );
    assert!(fake
        .reads()
        .iter()
        .all(|p| !p.starts_with("/repos/team/b/contents")));
}

/// The summary of a run of named repositories says which they were, in the order given and each once; a full run's does
/// not have the key.
#[test]
fn the_summary_of_a_named_run_names_its_repositories() {
    let (fake, d) = three_repos();
    let plan = run_with(
        &d,
        &admin_of(&fake),
        only_options(&["team/gone", "team/a", "team/A"], None),
    );
    plan.result.as_ref().unwrap();
    let lines = plan.out.lines();
    assert_eq!(
        lines.last().unwrap()["only"],
        json!(["team/gone", "team/a"])
    );
    let full = run_with(&d, &admin_of(&fake), Options::new(&contributed(), None));
    full.result.as_ref().unwrap();
    assert!(full.out.lines().last().unwrap().get("only").is_none());
}

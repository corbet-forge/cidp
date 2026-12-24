//! Apply for organizations and repositories (`scripts/forge-state.test.py`: the creates, settings, topics, visibility,
//! organization description and derived-CI groups) against `cidf::testing::FakeForgejo`, and the rule that a plan has no
//! way to write.
use crate::complete::{objects, required, Is};
use crate::plan::{Failure, Options, Planner};
use crate::report::Report;
use crate::tests::*;
use crate::validate::validate;
use cidf::http::{Http, Method, Request, Response};
use cidf::testing::{FakeForgejo, Logged};
use cidf::{administer, editor, Admin, Editor, Forge, Kind};
use serde_json::{json, Value};
use std::sync::Arc;

const VISIBILITY_KEYS: [&str; 4] = ["private", "visibility", "internal", "is_private"];

/// The stand-in forge states only what a case gave it; Forgejo states every field. So a field the program requires is
/// added with its empty value, except to an object a case marks `_half`, and to an organization (`tests::org`).
pub(crate) struct Whole(pub Arc<FakeForgejo>);

impl Http for Whole {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let mut response = self.0.send(request)?;
        if request.method != Method::Get || !(200..300).contains(&response.status) {
            return Ok(response);
        }
        let Some((what, fields)) = required(&request.url) else {
            return Ok(response);
        };
        let Ok(mut answer) = serde_json::from_slice::<Value>(&response.body) else {
            return Ok(response);
        };
        if what != "an organization" {
            for object in objects(&mut answer) {
                if object.get("_half").is_some() {
                    continue;
                }
                let Some(object) = object.as_object_mut() else {
                    continue;
                };
                for (field, is) in fields {
                    let name = &field[1..];
                    let empty = match (is, name) {
                        (Is::Flag, _) => json!(false),
                        (Is::AnyText, _) => json!(""),
                        (Is::ListOrNull | Is::MapOrNull, _) => Value::Null,
                        (Is::Text, "updated_at") => json!("2026-01-01T00:00:00Z"),
                        (Is::Number, "id") if what == "a repository" => json!(object
                            .get("full_name")
                            .and_then(Value::as_str)
                            .map_or(0, |n| n
                                .bytes()
                                .fold(7_u64, |a, b| a.wrapping_mul(31) + u64::from(b))
                                % 1_000_000_007)),
                        _ => continue,
                    };
                    if let Some((outer, inner)) = name.split_once('/') {
                        if let Some(map) = object.get_mut(outer).and_then(Value::as_object_mut) {
                            map.entry(inner).or_insert(empty);
                        }
                    } else {
                        object.entry(name).or_insert(empty);
                    }
                }
            }
        }
        response.body = answer.to_string().into_bytes();
        Ok(response)
    }
}

pub(crate) fn pair(fake: &Arc<FakeForgejo>) -> (Admin, Editor) {
    let forge = || Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
    (
        // the reads of the program: a half object is refused
        administer(
            forge(),
            Arc::new(crate::complete::CompleteObjects(Whole(fake.clone()))),
            None,
        ),
        // the apply transport of the program: every write goes through the visibility guard
        editor(
            forge(),
            Arc::new(crate::guard::NoVisibilityWrite(fake.clone())),
            None,
        ),
    )
}

/// The dispatch client of an apply over `fake`: cidf's `connect` over the same guarded transport as the editor.
pub(crate) fn dispatcher(fake: &Arc<FakeForgejo>) -> Box<dyn cidf::Api> {
    cidf::connect(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        Arc::new(crate::guard::NoVisibilityWrite(fake.clone())),
        None,
    )
}

pub(crate) fn apply_with(decl: &Value, admin: &Admin, editor: &Editor, options: Options) -> Plan {
    apply_with_dispatcher(decl, admin, editor, None, options)
}

pub(crate) fn apply_with_dispatcher(
    decl: &Value,
    admin: &Admin,
    editor: &Editor,
    api: Option<&(dyn cidf::Api + Send + Sync)>,
    options: Options,
) -> Plan {
    let out = Buf::default();
    let d = parse(decl).unwrap();
    validate(&d, None).unwrap();
    let mut planner = Planner::with_editor(&d, admin, editor, Report::new(out.clone()), options);
    if let Some(api) = api {
        planner = planner.with_dispatcher(Box::new(move |repo, dispatch| {
            api.dispatch_workflow(repo, dispatch)
        }));
    }
    let result = planner.run();
    Plan { result, out }
}

fn apply(decl: &Value, fake: &Arc<FakeForgejo>) -> Plan {
    let (admin, editor) = pair(fake);
    let api = dispatcher(fake);
    apply_with_dispatcher(
        decl,
        &admin,
        &editor,
        Some(&*api),
        options_with_secrets(&[], None),
    )
}

/// No write of a run carries a visibility field, except the body that creates a repository.
fn no_visibility_write(fake: &FakeForgejo) {
    for w in fake.writes() {
        let creating = w.method == cidf::http::Method::Post
            && w.path.starts_with("/orgs/")
            && w.path.ends_with("/repos");
        let has = w
            .body
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|o| VISIBILITY_KEYS.iter().any(|k| o.contains_key(*k)));
        assert!(!has || creating, "{w:?}");
    }
}

fn writes_to(fake: &FakeForgejo, prefix: &str) -> Vec<Logged> {
    fake.writes()
        .into_iter()
        .filter(|w| w.path.starts_with(prefix))
        .collect()
}

#[test]
fn apply_creates_on_a_404_and_reconciles_the_rest_in_the_same_run() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    let decl = create_declaration(true, json!({"has_wiki": true}));
    let plan = apply(&decl, &fake);
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (2, 0));
    let writes = fake.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(
        (
            writes[0].method,
            writes[0].path.as_str(),
            writes[0].body.clone()
        ),
        (
            cidf::http::Method::Post,
            "/orgs/team/repos",
            Some(
                json!({"name": "new", "private": true, "description": "new repo", "auto_init": false, "default_branch": "main"})
            )
        )
    );
    assert_eq!(
        (
            writes[1].method,
            writes[1].path.as_str(),
            writes[1].body.clone()
        ),
        (
            cidf::http::Method::Patch,
            "/repos/team/new",
            Some(json!({"has_wiki": true}))
        )
    );
    assert!(plan
        .out
        .lines()
        .contains(&json!({"action": "create", "repository": "team/new", "applied": true})));
    let made = fake.stored_repo("team/new").unwrap();
    assert_eq!(
        (&made["private"], &made["description"], &made["has_wiki"]),
        (&json!(true), &json!("new repo"), &json!(true))
    );
    no_visibility_write(&fake);
    // converged: a second run writes nothing
    let before = fake.writes().len();
    let again = apply(&decl, &fake);
    assert_eq!(again.result.unwrap(), (0, vec![]));
    assert_eq!(fake.writes().len(), before);
}

#[test]
fn a_public_declaration_creates_a_public_repository() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    let mut decl = create_declaration(true, json!({}));
    decl["repositories"]["team/new"]["visibility"] = json!("public");
    apply(&decl, &fake).result.unwrap();
    assert_eq!(fake.stored_repo("team/new").unwrap()["private"], false);
    assert_eq!(fake.writes()[0].body.as_ref().unwrap()["private"], false);
}

#[test]
fn apply_does_not_create_without_the_flag() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    let plan = apply(&create_declaration(false, json!({})), &fake);
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/new", "state": "absent"})));
    assert_eq!(plan.result.unwrap().0, 0);
    assert!(fake.writes().is_empty());
    assert!(fake.stored_repo("team/new").is_none());
}

#[test]
fn a_redirect_refuses_creation_in_apply_too() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    fake.moved("team/new", "/api/v1/repos/team/renamed");
    let plan = apply(&create_declaration(true, json!({})), &fake);
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (0, 1));
    assert!(plan.out.lines().contains(&json!({"repository": "team/new", "state": "absent", "refused": "renamed to /api/v1/repos/team/renamed"})));
    assert!(plan
        .out
        .lines()
        .contains(&json!({"changes": 0, "drift": 1, "apply": true})));
    assert!(fake.writes().is_empty());
    assert!(fake.stored_repo("team/new").is_none());
}

#[test]
fn visibility_drift_is_reported_and_no_write_touches_it() {
    let (fake, _) = visibility_forge();
    let (_, drift) = apply(&declaration(), &fake).result.unwrap();
    assert_eq!(drift.len(), 5);
    assert!(writes_to(&fake, "/orgs/").is_empty());
    for name in ["team/public", "team/deploy", "team/new"] {
        // a settings write may come (CI is derived); none of them carries a visibility field
        assert!(writes_to(&fake, &format!("/repos/{name}")).iter().all(|w| w
            .body
            .as_ref()
            .unwrap()
            .get("private")
            .is_none()));
    }
    no_visibility_write(&fake);
    // live is untouched
    assert_eq!(fake.stored_repo("team/public").unwrap()["private"], true);
    assert_eq!(fake.stored_repo("team/new").unwrap()["private"], false);
}

#[test]
fn topics_are_replaced_as_a_set_read_back_and_left_alone_when_equal() {
    let mut d = declaration();
    d["repositories"]["team/public"]["topics"] = json!(["rust", "library"]);
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({"topics": ["stale"]}));
    repo(&fake, "team/deploy", true, json!({}));
    let plan = apply(&d, &fake);
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["topics"],
        json!(["library", "rust"])
    );
    assert!(plan.out.lines().contains(&json!({"repository": "team/public", "change": "topics", "to": ["library", "rust"], "applied": true})));
    let puts = writes_to(&fake, "/repos/team/public/topics");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body, Some(json!({"topics": ["library", "rust"]})));
    let before = fake.writes().len();
    assert_eq!(apply(&d, &fake).result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), before);
}

#[test]
fn settings_are_patched_with_the_difference_only_and_read_back() {
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] =
        json!({"has_wiki": false, "description": "d", "has_issues": true});
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({"description": "other"}));
    repo(&fake, "team/deploy", true, json!({"has_actions": false}));
    apply(&d, &fake).result.unwrap();
    let patches = writes_to(&fake, "/repos/team/public");
    // CI is derived: the repository has no default branch in this fake, so nothing but the declared difference
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].body,
        Some(json!({"has_wiki": false, "description": "d"}))
    );
    no_visibility_write(&fake);
}

#[test]
fn a_forge_that_does_not_apply_a_write_fails_the_run_instead_of_pretending() {
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] = json!({"has_wiki": false});
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    fake.ignoring("/repos/team/public");
    let failure: Failure = apply(&d, &fake).result.unwrap_err();
    assert!(
        failure
            .0
            .contains("Repository settings did not converge: team/public"),
        "{failure}"
    );
    // topics
    let mut d = declaration();
    d["repositories"]["team/public"]["topics"] = json!(["rust"]);
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({"topics": []}));
    repo(&fake, "team/deploy", true, json!({}));
    fake.ignoring("/repos/team/public/topics");
    let failure = apply(&d, &fake).result.unwrap_err();
    assert!(
        failure.0.contains("Topics did not converge: team/public"),
        "{failure}"
    );
    // the description of an organization
    let mut d = declaration();
    d["organizations"]["team"]["description"] = json!("new");
    let (fake, _) = forge();
    fake.ignoring("/orgs/team");
    let failure = apply(&d, &fake).result.unwrap_err();
    assert!(
        failure
            .0
            .contains("Organization description did not converge: team"),
        "{failure}"
    );
}

#[test]
fn an_organization_description_is_patched_with_the_live_fields_then_nothing() {
    let fake = Arc::new(FakeForgejo::new());
    fake.org_json(
        json!({"id": 7, "name": "team", "visibility": "public", "full_name": "The Team",
        "website": "https://team.example", "location": "Here", "description": "old"}),
    );
    fake.org_json(
        json!({"id": 9, "name": "other", "visibility": "private", "description": "left alone", "full_name": "", "website": "", "location": ""}),
    );
    let mut d = declaration();
    d["organizations"]["team"]["description"] = json!("new");
    d["organizations"]["other"] = json!({"id": 9, "visibility": "private"});
    // planned: nothing written
    let (admin, _) = pair(&fake);
    let plan = run(&d, &admin);
    assert!(plan.out.lines().contains(
        &json!({"organization": "team", "change": "description", "to": "new", "applied": false})
    ));
    assert!(writes_to(&fake, "/orgs/").is_empty());
    apply(&d, &fake).result.unwrap();
    let writes = writes_to(&fake, "/orgs/");
    assert_eq!(writes.len(), 1);
    assert_eq!(
        (
            writes[0].method,
            writes[0].path.as_str(),
            writes[0].body.clone()
        ),
        (
            cidf::http::Method::Patch,
            "/orgs/team",
            Some(
                json!({"full_name": "The Team", "website": "https://team.example", "location": "Here", "description": "new"})
            )
        )
    );
    let (admin, _) = pair(&fake);
    let team = admin.organization("team").unwrap().unwrap();
    assert_eq!(
        (
            team.description.as_str(),
            team.visibility.as_str(),
            team.full_name.as_str()
        ),
        ("new", "public", "The Team")
    );
    assert_eq!(
        admin.organization("other").unwrap().unwrap().description,
        "left alone"
    );
    let again = apply(&d, &fake);
    assert!(!again
        .out
        .lines()
        .iter()
        .any(|l| l["organization"] == "team"));
    assert_eq!(writes_to(&fake, "/orgs/").len(), 1);
}

fn ci_apply_forge() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    for (n, name) in [
        "a", "b", "c", "contrib", "forked", "pulled", "old", "new", "empty",
    ]
    .iter()
    .enumerate()
    {
        repo(
            &fake,
            &format!("team/{name}"),
            true,
            json!({
            "has_actions": *name == "c", "default_branch": "main", "id": n + 1, "updated_at": "t1",
            "fork": *name == "forked", "mirror": *name == "pulled", "archived": *name == "old", "empty": *name == "empty"}),
        );
    }
    for name in ["a", "contrib", "forked", "pulled", "old", "new", "empty"] {
        fake.file(&format!("team/{name}"), ".ci/ccid.toml");
    }
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    fake.file("team/old", ".forgejo/workflows/ci.yml");
    fake.file("team/b", "Cargo.toml");
    fake.file("team/c", "README.md");
    fake
}

fn patches(fake: &FakeForgejo) -> std::collections::BTreeMap<String, Value> {
    fake.writes()
        .into_iter()
        .filter(|w| w.method == cidf::http::Method::Patch)
        .map(|w| (w.path, w.body.unwrap()))
        .collect()
}

#[test]
fn actions_are_switched_to_what_ccid_toml_says_without_any_declaration() {
    let fake = ci_apply_forge();
    let (admin, editor) = pair(&fake);
    let api = dispatcher(&fake);
    let plan = apply_with_dispatcher(
        &ci_declaration(json!({})),
        &admin,
        &editor,
        Some(&*api),
        Options::new(&contributed(), None),
    );
    let (_, drift) = plan.result.unwrap();
    let want = |pairs: &[(&str, bool)]| -> std::collections::BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(n, v)| (format!("/repos/team/{n}"), json!({"has_actions": v})))
            .collect()
    };
    assert_eq!(
        patches(&fake),
        want(&[("a", true), ("c", false), ("new", true)])
    );
    let kinds: Vec<&str> = drift.iter().map(|d| d.kind.as_str()).collect();
    assert_eq!(kinds, ["ci-missing", "ci-workflow-missing"]);
    // turning Actions on for `a` dispatched its ci.yml once; `new` has no workflow to dispatch
    let all_writes = fake.writes();
    let dispatched: Vec<&Logged> = all_writes
        .iter()
        .filter(|w| w.path.contains("/dispatches"))
        .collect();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(
        (
            dispatched[0].method,
            dispatched[0].path.as_str(),
            dispatched[0].body.clone()
        ),
        (
            cidf::http::Method::Post,
            "/repos/team/a/actions/workflows/ci.yml/dispatches",
            Some(json!({"ref": "main"}))
        )
    );
    // converged: nothing more
    let before = fake.writes().len();
    let plan = apply_with_dispatcher(
        &ci_declaration(json!({})),
        &admin,
        &editor,
        Some(&*api),
        Options::new(&contributed(), None),
    );
    assert_eq!(plan.result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), before);
    no_visibility_write(&fake);
}

#[test]
fn a_declared_flag_is_an_exception_that_wins_in_apply() {
    let fake = ci_apply_forge();
    let decl = ci_declaration(json!({
        "team/c": {"visibility": "private", "settings": {"has_actions": true}},
        "team/a": {"visibility": "private", "settings": {"has_actions": false}}}));
    let (admin, editor) = pair(&fake);
    apply_with(&decl, &admin, &editor, Options::new(&contributed(), None))
        .result
        .unwrap();
    // a: declared off, forge off already; c: declared on, on already; new: derived on
    let got = patches(&fake);
    assert_eq!(got.keys().cloned().collect::<Vec<_>>(), ["/repos/team/new"]);
}

#[test]
fn an_organization_without_ci_gets_actions_off_everywhere() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/old",
        true,
        json!({"has_actions": true, "archived": true, "default_branch": "main", "id": 1}),
    );
    repo(
        &fake,
        "team/c",
        true,
        json!({"has_actions": true, "default_branch": "main", "id": 2}),
    );
    repo(
        &fake,
        "team/off",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 3}),
    );
    let mut decl = ci_declaration(json!({}));
    decl["organizations"]["team"]["ci"] = json!(false);
    apply(&decl, &fake).result.unwrap();
    assert_eq!(
        patches(&fake).keys().cloned().collect::<Vec<_>>(),
        ["/repos/team/c", "/repos/team/old"]
    );
    assert!(fake.reads().iter().all(|p| !p.contains("/contents")));
}

/// A plan has no way to write: the planner holds no editor, its transport refuses writes, and over the same forge
/// with the same declaration it reports what apply then does.
#[test]
fn a_plan_reports_what_apply_then_does_and_writes_nothing() {
    let make = || {
        let fake = ci_apply_forge();
        fake.org_json(
            json!({"id": 9, "name": "extra", "visibility": "public", "description": "x", "full_name": "", "website": "", "location": ""}),
        );
        fake
    };
    let mut decl = ci_declaration(json!({
        "team/b": {"visibility": "private", "settings": {"description": "other"}, "topics": ["x"]},
        "team/zzz": {"visibility": "private", "create": true, "settings": {"description": "new"}}}));
    decl["organizations"]["team"]["description"] = json!("The team");
    decl["organizations"]["extra"] = json!({"id": 9, "visibility": "public", "description": "y"});
    let planned = make();
    let (admin, _) = pair(&planned);
    let plan = run_with(&decl, &admin, Options::new(&contributed(), None));
    plan.result.as_ref().unwrap();
    assert!(planned.writes().is_empty());
    let applied = make();
    let (admin, editor) = pair(&applied);
    let done = apply_with(&decl, &admin, &editor, Options::new(&contributed(), None));
    done.result.as_ref().unwrap();
    let strip = |lines: Vec<Value>| -> Vec<Value> {
        lines
            .into_iter()
            .map(|mut l| {
                if let Some(o) = l.as_object_mut() {
                    o.remove("applied");
                    o.remove("apply");
                }
                l
            })
            .collect()
    };
    assert_eq!(strip(plan.out.lines()), strip(done.out.lines()));
    assert!(done.out.lines().iter().any(|l| l["applied"] == true));
    assert!(!plan.out.lines().iter().any(|l| l["applied"] == true));
    assert!(!applied.writes().is_empty());
}

/// Fails the nth write (1-based) with a transport error and passes everything else.
struct Flaky {
    inner: Arc<FakeForgejo>,
    writes: std::sync::atomic::AtomicUsize,
    fail_at: std::sync::atomic::AtomicUsize,
}

impl cidf::http::Http for Flaky {
    fn send(&self, r: &cidf::http::Request) -> cidf::Result<cidf::http::Response> {
        use std::sync::atomic::Ordering;
        if !matches!(r.method, cidf::http::Method::Get | cidf::http::Method::Head) {
            let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.fail_at.load(Ordering::SeqCst) {
                return Err(cidf::Error::Transport {
                    kind: cidf::TransportKind::Other,
                    detail: "cut".into(),
                });
            }
        }
        self.inner.send(r)
    }
}

/// A run cut in the middle is finished by the next one, which repeats nothing; the one after it writes nothing. Nothing
/// is rolled back and nothing is created twice.
#[test]
fn a_run_cut_after_two_writes_is_finished_by_the_next_without_repeating() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({"topics": []}));
    repo(&fake, "team/deploy", true, json!({}));
    let mut d = declaration();
    d["organizations"]["team"]["description"] = json!("The team");
    d["repositories"]["team/public"]["settings"] = json!({"has_wiki": false, "description": "d"});
    d["repositories"]["team/public"]["topics"] = json!(["rust"]);
    d["repositories"]["team/deploy"]["settings"] = json!({"has_wiki": false});
    d["repositories"]["team/new"] =
        json!({"visibility": "private", "create": true, "settings": {"description": "n"}});
    let flaky = Arc::new(Flaky {
        inner: fake.clone(),
        writes: AtomicUsize::new(0),
        fail_at: AtomicUsize::new(3),
    });
    let run = |flaky: &Arc<Flaky>| {
        let forge = || Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
        let http: Arc<dyn cidf::http::Http> = flaky.clone();
        let (admin, ed) = (
            administer(forge(), http.clone(), None),
            editor(forge(), http, None),
        );
        apply_with(&d, &admin, &ed, options_with_secrets(&[], None))
    };
    let names = |from: usize| -> Vec<String> {
        fake.writes()[from..]
            .iter()
            .map(|w| format!("{:?} {}", w.method, w.path))
            .collect()
    };
    // run 1: the organization, the creation, then the third write is cut. That ends the work of its repository only:
    // the others are done, and the run fails at its end.
    assert!(run(&flaky).result.is_err());
    assert_eq!(
        names(0),
        [
            "Patch /orgs/team",
            "Post /orgs/team/repos",
            "Patch /repos/team/public",
            "Put /repos/team/public/topics"
        ]
    );
    // run 2: what is left, once each.
    flaky.fail_at.store(0, Ordering::SeqCst);
    run(&flaky).result.unwrap();
    assert_eq!(
        names(4),
        [
            "Patch /repos/team/deploy",
            "Post /repos/team/deploy/hooks",
            "Post /repos/team/deploy/keys"
        ]
    );
    // run 3: converged
    let n = fake.writes().len();
    assert_eq!(run(&flaky).result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), n);
    assert_eq!(
        fake.writes()
            .iter()
            .filter(|w| w.path == "/orgs/team/repos")
            .count(),
        1
    );
}

fn dispatch_forge(extra: Value, with_workflow: bool) -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/main", true, extra);
    fake.file("team/main", ".ci/ccid.toml");
    if with_workflow {
        fake.file("team/main", ".forgejo/workflows/ci.yml");
    }
    fake
}

fn dispatches(fake: &FakeForgejo) -> Vec<Logged> {
    fake.writes()
        .into_iter()
        .filter(|w| w.path.contains("/dispatches"))
        .collect()
}

fn dispatch_decl(declared_on: bool) -> Value {
    if declared_on {
        ci_declaration(
            json!({"team/main": {"visibility": "private", "settings": {"has_actions": true}}}),
        )
    } else {
        ci_declaration(json!({}))
    }
}

/// Turning Actions on dispatches ci.yml once on the default branch; a second, converged run dispatches nothing.
#[test]
fn turning_actions_on_dispatches_ci_yml_once() {
    let fake = dispatch_forge(
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        true,
    );
    let plan = apply(&dispatch_decl(false), &fake);
    assert_eq!(plan.result.as_ref().unwrap().1.len(), 0);
    let sent = dispatches(&fake);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].method, sent[0].path.as_str(), sent[0].body.clone()),
        (
            cidf::http::Method::Post,
            "/repos/team/main/actions/workflows/ci.yml/dispatches",
            Some(json!({"ref": "main"}))
        )
    );
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/main", "change": "ci-dispatch", "ref": "main", "applied": true})
    ));
    let before = fake.writes().len();
    assert_eq!(apply(&dispatch_decl(false), &fake).result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), before);
    // a declared `has_actions: true` turning on dispatches too, and off never does
    let fake = dispatch_forge(
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        true,
    );
    apply(&dispatch_decl(true), &fake).result.unwrap();
    assert_eq!(dispatches(&fake).len(), 1);
    let fake = dispatch_forge(
        json!({"has_actions": true, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        true,
    );
    let mut decl = dispatch_decl(true);
    decl["repositories"]["team/main"]["settings"]["has_actions"] = json!(false);
    apply(&decl, &fake).result.unwrap();
    assert!(dispatches(&fake).is_empty());
}

/// Plan records the would-be dispatch and calls nothing.
#[test]
fn plan_records_the_dispatch_and_calls_nothing() {
    let fake = dispatch_forge(
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        true,
    );
    let (admin, _) = pair(&fake);
    let plan = run(&dispatch_decl(false), &admin);
    plan.result.as_ref().unwrap();
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/main", "change": "ci-dispatch", "ref": "main", "applied": false})
    ));
    assert!(fake.writes().is_empty());
}

/// No ci.yml on the default branch: the dispatch is skipped with a reason, and nothing is posted.
#[test]
fn a_missing_workflow_skips_the_dispatch_with_a_reason() {
    let fake = dispatch_forge(
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        false,
    );
    let plan = apply(&dispatch_decl(false), &fake);
    plan.result.as_ref().unwrap();
    assert!(dispatches(&fake).is_empty());
    let skipped: Vec<Value> = plan
        .out
        .lines()
        .into_iter()
        .filter(|l| l["change"] == "ci-dispatch-skipped")
        .collect();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["repository"], "team/main");
    assert_eq!(skipped[0]["ref"], "main");
    assert!(skipped[0]["reason"].as_str().unwrap().contains("ci.yml"));
}

/// A failed dispatch is a finding: the switch stays on, the run succeeds, and no `ci-dispatch` change is recorded.
#[test]
fn a_failed_dispatch_is_a_finding_not_a_failure() {
    let fake = dispatch_forge(
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        true,
    );
    fake.failing("/repos/team/main/actions/workflows/ci.yml/dispatches", 422);
    let plan = apply(&dispatch_decl(false), &fake);
    let (_, drift) = plan.result.unwrap();
    assert_eq!(
        fake.stored_repo("team/main").unwrap()["has_actions"],
        json!(true)
    );
    assert_eq!(
        drift
            .iter()
            .map(|d| (d.kind.as_str(), d.fields.clone()))
            .collect::<Vec<_>>(),
        vec![(
            "ci-dispatch-failed",
            serde_json::json!({"repository": "team/main", "ref": "main", "status": 422})
                .as_object()
                .unwrap()
                .clone()
        )]
    );
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| l["change"] == "ci-dispatch"));
}

/// Never for an archived repository or a mirror.
#[test]
fn archived_and_mirror_repositories_are_never_dispatched() {
    for extra in [
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1", "archived": true}),
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1", "mirror": true}),
    ] {
        let fake = dispatch_forge(extra, true);
        apply(&dispatch_decl(false), &fake).result.unwrap();
        assert!(dispatches(&fake).is_empty());
    }
}

/// A declaration that states a visibility other than the live one is drift, and no apply write touches it.
#[test]
fn a_declared_public_for_a_live_private_is_never_written() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", true, json!({}));
    repo(&fake, "team/deploy", false, json!({}));
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] = json!({"has_wiki": false});
    let (_, drift) = apply(&d, &fake).result.unwrap();
    assert_eq!(drift.len(), 2);
    assert!(!fake.writes().is_empty());
    no_visibility_write(&fake);
    for w in fake.writes() {
        let s = w.body.map(|b| b.to_string()).unwrap_or_default();
        assert!(!s.contains("private") && !s.contains("visibility"), "{s}");
    }
    assert_eq!(fake.stored_repo("team/public").unwrap()["private"], true);
    assert_eq!(fake.stored_repo("team/deploy").unwrap()["private"], false);
}

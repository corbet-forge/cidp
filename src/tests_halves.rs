//! Half answers: what the forge states incompletely, or does not answer, fails and writes nothing.
use crate::plan::Options;
use crate::tests::*;
use crate::tests_only::run_concurrent;
use crate::tests_repos::{apply_with, apply_with_dispatcher, pair};
use cidf::http::{Http, Method, Request, Response};
use cidf::testing::FakeForgejo;
use cidf::{connect, Forge, Kind};
use serde_json::{json, Value};
use std::sync::Arc;

/// `team/x`, private, with no Actions yet.
pub(crate) fn base() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/x",
        true,
        json!({"default_branch": "main", "id": 1, "updated_at": "t", "has_actions": false}),
    );
    fake
}

pub(crate) fn declared(repository: Value) -> Value {
    json!({"schema": 1, "organizations": {"team": {"id": 7, "visibility": "public"}},
           "repositories": {"team/x": repository}})
}

fn failed_without_a_write(fake: &Arc<FakeForgejo>, plan: &Plan, what: &str) {
    let error = plan.result.as_ref().map(|_| ()).unwrap_err();
    assert!(error.0.contains(what), "{what}: {}", error.0);
    let writes: Vec<String> = fake
        .writes()
        .iter()
        .map(|w| format!("{:?} {}", w.method, w.path))
        .collect();
    assert!(writes.is_empty(), "{what}: {writes:?}");
}

fn apply(fake: &Arc<FakeForgejo>, declaration: &Value) -> Plan {
    let (admin, editor) = pair(fake);
    apply_with(declaration, &admin, &editor, Options::new(&[], None))
}

#[test]
fn a_half_stated_repository_object_is_never_deleted() {
    let whole_hook = json!({"id": 5, "type": "gitea", "active": true, "events": ["push"],
                            "branch_filter": "", "config": {"url": "https://h.example/", "content_type": "json"}});
    let without = |object: &Value, pointer: &str| {
        let mut half = object.clone();
        half["_half"] = json!(true); // `Whole` leaves it as it is
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        half.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        half
    };
    for (pointer, what) in [
        ("/config/url", "a hook without config.url"),
        ("/type", "a hook without type"),
        ("/active", "a hook without active"),
        ("/events", "a hook without events"),
    ] {
        let fake = base();
        fake.hook("team/x", without(&whole_hook, pointer));
        let plan = apply(
            &fake,
            &declared(json!({"visibility": "private", "hooks": []})),
        );
        failed_without_a_write(&fake, &plan, what);
    }
    let whole_key = json!({"id": 9, "title": "t", "key": "ssh-ed25519 AAAA", "read_only": true});
    for (pointer, what) in [
        ("/key", "a deploy key without key"),
        ("/title", "a deploy key without title"),
        ("/read_only", "a deploy key without read_only"),
    ] {
        let fake = base();
        fake.deploy_key("team/x", without(&whole_key, pointer));
        let plan = apply(
            &fake,
            &declared(json!({"visibility": "private", "deploy_keys": []})),
        );
        failed_without_a_write(&fake, &plan, what);
    }
    for (rule, what) in [
        (
            json!({"enable_push": true, "_half": true}),
            "without rule_name",
        ),
        (
            json!({"rule_name": "main", "_half": true}),
            "without enable_push",
        ),
    ] {
        let fake = base();
        fake.protection("team/x", rule);
        let plan = apply(
            &fake,
            &declared(json!({"visibility": "private", "branch_protections": []})),
        );
        failed_without_a_write(&fake, &plan, what);
    }
}

#[test]
fn an_organization_read_without_the_fields_sent_back_is_not_written() {
    let fake = Arc::new(FakeForgejo::new());
    // `org` of the fake states no full_name, website or location
    fake.org("team", 7, "public");
    let mut declaration = declared(json!({"visibility": "private"}));
    declaration["repositories"] = json!({});
    declaration["organizations"]["team"]["description"] = json!("new");
    let plan = apply(&fake, &declaration);
    failed_without_a_write(&fake, &plan, "an organization without full_name");
}

#[test]
fn a_half_stated_global_object_is_never_created_a_second_time() {
    let fake = base();
    fake.system_hook(
        json!({"id": 1, "type": "forgejo", "active": true, "events": ["push"], "branch_filter": "", "config": {}, "_system": true, "_half": true}),
    );
    let mut declaration =
        declared(json!({"visibility": "private", "settings": {"has_wiki": true}}));
    declaration["system_hooks"] = json!([{"type": "forgejo", "url": "https://h.example/",
        "events": ["push"], "secret": "brain:hooks.yml:token"}]);
    let plan = apply(&fake, &declaration);
    failed_without_a_write(&fake, &plan, "a system hook without config.url");

    let fake = base();
    fake.oauth2_application(
        json!({"id": 2, "redirect_uris": [], "confidential_client": false, "_half": true}),
    );
    let mut declaration =
        declared(json!({"visibility": "private", "settings": {"has_wiki": true}}));
    declaration["oauth2_applications"] = json!([{"name": "cli",
        "redirect_uris": ["http://127.0.0.1/"], "confidential_client": false}]);
    let plan = apply(&fake, &declaration);
    failed_without_a_write(&fake, &plan, "an OAuth2 application without name");
}

/// The dispatch POST never gets an answer.
struct NoAnswer(Arc<FakeForgejo>);

impl Http for NoAnswer {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        if request.method == Method::Post && request.url.ends_with("/dispatches") {
            return Err(cidf::Error::Transport {
                kind: cidf::TransportKind::Limit,
                detail: "timed out".into(),
            });
        }
        self.0.send(request)
    }
}

#[test]
fn a_dispatch_without_an_answer_fails_the_repository_and_is_no_drift() {
    let fake = base();
    fake.file("team/x", ".ci/ccid.toml");
    fake.file("team/x", ".forgejo/workflows/ci.yml");
    let (admin, editor) = pair(&fake);
    let forge = Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
    let api = connect(forge, Arc::new(NoAnswer(fake.clone())), None);
    let plan = apply_with_dispatcher(
        &declared(json!({"visibility": "private", "settings": {"has_wiki": true}})),
        &admin,
        &editor,
        Some(&*api),
        Options::new(&[], None),
    );
    let error = plan.result.as_ref().map(|_| ()).unwrap_err();
    assert!(error.0.contains("timed out"), "{}", error.0);
    let out = plan.out.text();
    assert!(!out.contains("ci-dispatch"), "{out}");
    assert!(out.contains(r#""failed""#), "{out}");
}

const OID: &str = "0123456789012345678901234567890123456789";

fn both_paths(
    fake_of: impl Fn() -> Arc<FakeForgejo>,
    check: impl Fn(bool, &Arc<FakeForgejo>, Plan),
) {
    let declaration = declared(json!({"visibility": "private", "forbidden_commits": [OID]}));
    let fake = fake_of();
    let plan = apply(&fake, &declaration);
    check(false, &fake, plan);
    let fake = fake_of();
    let options = Options::new(&[], None);
    let plan = run_concurrent(&declaration, &fake, options, true);
    check(true, &fake, plan);
}

fn with_ci() -> Arc<FakeForgejo> {
    let fake = base();
    fake.file("team/x", ".ci/ccid.toml");
    fake.file("team/x", ".forgejo/workflows/ci.yml");
    fake.commit("team/x", OID);
    fake
}

#[test]
fn a_history_that_cannot_be_read_leaves_the_derivation_of_ci() {
    both_paths(
        || {
            let fake = with_ci();
            fake.failing("/repos/team/x/git/commits", 403);
            fake
        },
        |concurrent, fake, plan| {
            assert!(plan.result.is_err(), "{concurrent}");
            assert!(
                fake.writes()
                    .iter()
                    .any(|w| w.path.ends_with("/repos/team/x")),
                "{concurrent}: Actions are switched on all the same: {}",
                plan.out.text()
            );
        },
    );
}

#[test]
fn a_ci_read_that_fails_leaves_the_history_finding() {
    both_paths(
        || {
            let fake = with_ci();
            fake.failing("/repos/team/x/contents", 403);
            fake
        },
        |concurrent, _, plan| {
            assert!(plan.result.is_err(), "{concurrent}");
            let out = plan.out.text();
            assert!(out.contains("forbidden-history"), "{concurrent}: {out}");
            assert!(out.contains(r#""failed""#), "{concurrent}: {out}");
        },
    );
}

/// `--only` reads its repositories by name: a listing that cannot be read elsewhere does not fail the run.
#[test]
fn only_reads_the_named_repositories_by_name() {
    let fake = base();
    fake.failing("/repos/search", 500);
    let names = ["team/x".to_owned()];
    let declaration =
        declared(json!({"visibility": "private", "settings": {"description": "new"}}));
    assert!(apply(&fake, &declaration).result.is_err());
    let (admin, editor) = pair(&fake);
    let mut options = Options::new(&[], None);
    options.only = Some(names.to_vec());
    let plan = apply_with(&declaration, &admin, &editor, options);
    assert!(plan.result.is_ok(), "{}", plan.out.text());
    assert!(!fake.writes().is_empty(), "{}", plan.out.text());
}

#[test]
fn a_repository_view_without_a_field_that_decides_a_write_is_not_written() {
    let fake = base();
    repo(
        &fake,
        "team/x",
        true,
        json!({"default_branch": "main", "id": 1, "updated_at": "t", "_half": true}),
    );
    let declaration = declared(json!({"visibility": "private", "settings": {"has_wiki": true}}));
    let plan = apply(&fake, &declaration);
    failed_without_a_write(&fake, &plan, "a repository without ");
}

/// Hooks and deploy keys as the forge answers them: 30 entries a page unless the request says, the total in a header.
/// `beyond`: how many more entries the header claims than the lists hold.
struct Paged {
    fake: Arc<FakeForgejo>,
    beyond: usize,
}

impl Http for Paged {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let mut response = crate::tests_repos::Whole(self.fake.clone()).send(request)?;
        let path = request.url.split('?').next().unwrap_or_default();
        if request.method == Method::Get && (path.ends_with("/hooks") || path.ends_with("/keys")) {
            let asked = |key: &str, default: usize| {
                request
                    .url
                    .split(['?', '&'])
                    .find_map(|p| p.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
                    .unwrap_or(default)
            };
            let all: Vec<Value> = serde_json::from_slice(&response.body).unwrap();
            let size = asked("limit", 30).min(30);
            let page: Vec<&Value> = all
                .iter()
                .skip((asked("page", 1) - 1) * size)
                .take(size)
                .collect();
            response.body = json!(page).to_string().into_bytes();
            response.headers.push((
                "x-total-count".into(),
                (all.len() + self.beyond).to_string(),
            ));
        }
        Ok(response)
    }
}

/// One hook and one key more than a page, every one of them declared; applied over `Paged`.
fn thirty_one(beyond: usize) -> (Arc<FakeForgejo>, Plan) {
    let fake = base();
    let (mut hooks, mut keys) = (Vec::new(), Vec::new());
    for n in 0..31 {
        let url = format!("https://h.example/{n}");
        let key = format!("ssh-ed25519 AAAA{n}");
        fake.hook(
            "team/x",
            json!({"id": n + 1, "type": "gitea", "active": true, "events": ["push"],
                   "config": {"url": url, "content_type": "json"}}),
        );
        fake.deploy_key(
            "team/x",
            json!({"id": n + 1, "title": format!("k{n}"), "key": key, "read_only": true}),
        );
        hooks.push(json!({"type": "gitea", "url": url, "events": ["push"],
                          "secret": "secrets/hook.enc"}));
        keys.push(json!({"title": format!("k{n}"), "key": key, "read_only": true}));
    }
    let declaration = declared(
        json!({"visibility": "private", "hooks": hooks, "deploy_keys": keys,
               "settings": {"has_actions": false}}),
    );
    let forge = || Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap();
    let paged = Paged {
        fake: fake.clone(),
        beyond,
    };
    let admin = cidf::administer(
        forge(),
        Arc::new(crate::complete::CompleteObjects(paged)),
        None,
    );
    let (_, editor) = pair(&fake);
    let plan = apply_with(&declaration, &admin, &editor, Options::new(&[], None));
    (fake, plan)
}

#[test]
fn the_thirty_first_hook_and_key_are_not_created_a_second_time() {
    let (fake, plan) = thirty_one(0);
    assert!(plan.result.is_ok(), "{}", plan.out.text());
    let writes: Vec<String> = fake
        .writes()
        .iter()
        .map(|w| format!("{:?} {}", w.method, w.path))
        .collect();
    assert!(writes.is_empty(), "{writes:?}");
}

#[test]
fn a_total_beyond_what_could_be_read_is_an_error_and_nothing_is_written() {
    let (fake, plan) = thirty_one(1);
    failed_without_a_write(&fake, &plan, "31 of the 32 entries");
}

//! Half answers: what the forge states incompletely, or does not answer, fails and writes nothing.
use crate::plan::Options;
use crate::tests::*;
use crate::tests_repos::{apply_with, apply_with_dispatcher, pair};
use cidf::http::{Http, Method, Request, Response};
use cidf::testing::FakeForgejo;
use cidf::{connect, Forge, Kind};
use serde_json::{json, Value};
use std::sync::Arc;

/// `team/x`, private, with no Actions yet.
pub(crate) fn base() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    fake.org("team", 7, "public");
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
                            "config": {"url": "https://h.example/", "content_type": "json"}});
    let without = |object: &Value, pointer: &str| {
        let mut half = object.clone();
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
        (json!({"enable_push": true}), "without rule_name"),
        (json!({"rule_name": "main"}), "without enable_push"),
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
fn a_half_stated_global_object_is_never_created_a_second_time() {
    let fake = base();
    fake.system_hook(
        json!({"id": 1, "type": "forgejo", "active": true, "events": ["push"], "config": {}, "_system": true}),
    );
    let mut declaration =
        declared(json!({"visibility": "private", "settings": {"has_wiki": true}}));
    declaration["system_hooks"] = json!([{"type": "forgejo", "url": "https://h.example/",
        "events": ["push"], "secret": "brain:hooks.yml:token"}]);
    let plan = apply(&fake, &declaration);
    failed_without_a_write(&fake, &plan, "a system hook without config.url");

    let fake = base();
    fake.oauth2_application(json!({"id": 2, "redirect_uris": [], "confidential_client": false}));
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

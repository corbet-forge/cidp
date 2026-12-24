//! The system hooks and OAuth2 applications (`scripts/forge-state.test.py`: `SystemHooks` and `OAuth2Applications`)
//! against `cidf::testing::FakeForgejo`.
use crate::plan::Options;
use crate::secrets::Secrets;
use crate::tests::*;
use crate::tests_repos::{apply_with, pair};
use cidf::testing::FakeForgejo;
use serde_json::{json, Value};
use std::sync::Arc;

/// The test declaration without the repository hooks and deploy keys (their slice has its own tests): these tests
/// look at one kind of object at a time.
fn plain_declaration() -> Value {
    let mut d = declaration();
    d["repositories"]["team/deploy"]["hooks"] = json!([]);
    d["repositories"]["team/deploy"]["deploy_keys"] = json!([]);
    d
}

const SYSTEM_URL: &str = "http://192.0.2.7:9811/hooks/receiver";
const SYSTEM_SECRET: &str = "brain:hooks.yml:signing_key";

pub(crate) fn system_declaration() -> Value {
    let mut decl = plain_declaration();
    decl["system_hooks"] = json!([{"type": "forgejo", "url": SYSTEM_URL, "content_type": "json",
        "events": ["action_run_success"], "branch_filter": "*", "active": true, "secret": SYSTEM_SECRET}]);
    decl
}

fn forge() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    fake
}

fn options_with_secrets(dir: &std::path::Path) -> Options {
    let mut options = Options::new(&[], None);
    options.secrets = Some(Arc::new(Secrets::new(
        Some(dir),
        std::path::Path::new("/nonexistent"),
        std::path::Path::new("/nonexistent"),
    )));
    options
}

fn secret_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "secrets/example-webhook.enc",
        "secrets/gate-webhook.enc",
        "secrets/relay-webhook.enc",
    ] {
        std::fs::write(
            dir.path().join(name.replace('/', "__")),
            format!("s3cret-{name}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        dir.path().join("brain__hooks.yml__signing_key"),
        format!("s3cret-{SYSTEM_SECRET}\n"),
    )
    .unwrap();
    dir
}

fn apply_decl(decl: &Value, fake: &Arc<FakeForgejo>, dir: &std::path::Path) -> Plan {
    let (admin, editor) = pair(fake);
    apply_with(decl, &admin, &editor, options_with_secrets(dir))
}

fn writes(fake: &FakeForgejo) -> Vec<(cidf::http::Method, String)> {
    fake.writes()
        .iter()
        .map(|w| (w.method, w.path.clone()))
        .collect()
}

#[test]
fn a_system_hook_is_created_once_with_the_brain_secret_and_read_back() {
    let fake = forge();
    let decl = system_declaration();
    let dir = secret_dir();
    // the repositories first, without the system hook
    let (admin, _) = pair(&fake);
    run(&plain_declaration(), &admin).result.unwrap();
    fake.clear_log();
    let plan = run_with(&decl, &admin, options_with_secrets(dir.path()));
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (1, 0), "a plan writes nothing");
    assert!(fake.writes().is_empty());
    assert!(plan.out.lines().contains(
        &json!({"system_hook": SYSTEM_URL, "change": "system-hook-create", "events": ["action_run_success"], "applied": false})
    ));
    let applied = apply_decl(&decl, &fake, dir.path());
    assert_eq!(applied.result.unwrap().0, 1);
    assert_eq!(
        writes(&fake),
        [(cidf::http::Method::Post, "/admin/hooks".into())]
    );
    assert!(
        !applied.out.text().contains(SYSTEM_SECRET),
        "the report never carries a secret reference"
    );
    let stored = &fake.stored_system_hooks()[0];
    assert_eq!(
        (
            stored["type"].as_str(),
            stored["events"].clone(),
            stored["branch_filter"].as_str(),
            stored["active"].as_bool(),
            stored["config"].clone(),
            stored["secret"].as_str(),
        ),
        (
            Some("forgejo"),
            json!(["action_run_success"]),
            Some("*"),
            Some(true),
            json!({"url": SYSTEM_URL, "content_type": "json"}),
            Some(format!("s3cret-{SYSTEM_SECRET}").as_str()),
        )
    );
    fake.clear_log();
    let again = apply_decl(&decl, &fake, dir.path());
    assert_eq!(again.result.unwrap(), (0, vec![]));
    assert!(fake.writes().is_empty(), "a converged forge sees no write");
}

#[test]
fn the_system_hook_is_made_a_system_webhook_and_not_a_default_one() {
    let fake = forge();
    let decl = system_declaration();
    let dir = secret_dir();
    apply_decl(&decl, &fake, dir.path()).result.unwrap();
    let post = fake.writes()[0].body.clone().unwrap();
    assert_eq!(post["config"]["is_system_webhook"], json!("true"));
    assert_eq!(fake.stored_system_hooks()[0]["_system"], json!(true));
    fake.clear_log();
    // a run that cannot see its own hook would make another one every time
    for _ in 0..3 {
        assert_eq!(apply_decl(&decl, &fake, dir.path()).result.unwrap().0, 0);
    }
    assert_eq!(
        (fake.writes().len(), fake.stored_system_hooks().len()),
        (0, 1)
    );
    // the unlisted kind is what a forgetful POST makes (no is_system_webhook): the read-back refuses it. The fake
    // models it: a hook stored without `_system` is never listed, so the run creates another and then does not converge.
    let broken = forge();
    broken.system_hook(json!({"id": 9, "type": "forgejo", "active": true,
        "events": ["action_run_success"], "branch_filter": "*", "_system": false,
        "config": {"url": SYSTEM_URL, "content_type": "json"}, "secret": "x"}));
    // a second, default hook appears on create only if the create body forgets the flag; here the create is correct,
    // so instead model the forgetful forge directly: drop the flag by storing the default hook and ignoring the create.
    let broken2 = forge();
    broken2.ignoring("/admin/hooks");
    let failure = apply_decl(&decl, &broken2, dir.path()).result.unwrap_err();
    assert!(failure.0.contains("did not converge"), "{failure}");
    let _ = broken;
}

#[test]
fn a_changed_system_hook_is_corrected_and_an_undeclared_one_is_left_alone() {
    let fake = forge();
    let decl = system_declaration();
    let dir = secret_dir();
    apply_decl(&decl, &fake, dir.path()).result.unwrap();
    fake.system_hook(
        json!({"id": 1, "type": "forgejo", "active": true, "events": ["push"],
        "branch_filter": "", "_system": true,
        "config": {"url": "http://someone-elses/hook", "content_type": "json"}}),
    );
    // change the declared hook by hand (through the stored state)
    let mut hooks = fake.stored_system_hooks();
    for hook in hooks.iter_mut() {
        if hook["config"]["url"] == SYSTEM_URL {
            hook["events"] = json!(["action_run_success", "push"]);
            hook["active"] = json!(false);
        }
    }
    // rewrite the stored hooks
    let fake2 = forge();
    for hook in &hooks {
        fake2.system_hook(hook.clone());
    }
    fake2.clear_log();
    let plan = apply_decl(&decl, &fake2, dir.path());
    assert_eq!(plan.result.unwrap().0, 1);
    let mine_id = hooks
        .iter()
        .find(|h| h["config"]["url"] == SYSTEM_URL)
        .unwrap()["id"]
        .as_u64()
        .unwrap();
    assert_eq!(
        writes(&fake2),
        [(cidf::http::Method::Patch, format!("/admin/hooks/{mine_id}"))]
    );
    let stored = fake2.stored_system_hooks();
    let mine = stored
        .iter()
        .find(|h| h["config"]["url"] == SYSTEM_URL)
        .unwrap();
    assert_eq!(
        (mine["events"].clone(), mine["active"].clone()),
        (json!(["action_run_success"]), json!(true))
    );
    let mut urls: Vec<String> = stored
        .iter()
        .map(|h| h["config"]["url"].as_str().unwrap().into())
        .collect();
    urls.sort();
    assert_eq!(
        urls,
        [
            SYSTEM_URL.to_owned(),
            "http://someone-elses/hook".to_owned()
        ]
    );
    let (admin, _) = pair(&fake2);
    assert_eq!(run(&decl, &admin).result.unwrap(), (0, vec![]));
}

#[test]
fn system_hook_rotation_is_explicit() {
    let fake = forge();
    let decl = system_declaration();
    let dir = secret_dir();
    apply_decl(&decl, &fake, dir.path()).result.unwrap();
    fake.clear_log();
    assert_eq!(apply_decl(&decl, &fake, dir.path()).result.unwrap().0, 0);
    let mut options = options_with_secrets(dir.path());
    options.rotate = true;
    let (admin, editor) = pair(&fake);
    let plan = apply_with(&decl, &admin, &editor, options);
    // the system hook alone is ported here (the repository hook is another slice): one update
    assert_eq!(plan.result.unwrap().0, 1);
    let mut prefixes: Vec<String> = fake
        .writes()
        .iter()
        .map(|w| w.path.split('/').nth(1).unwrap().to_owned())
        .collect();
    prefixes.sort();
    assert_eq!(prefixes, ["admin"]);
}

#[test]
fn a_forge_that_drops_the_system_hook_event_types_fails_the_run() {
    let fake = forge();
    fake.dropping_events(&["action_run_success"]);
    let dir = secret_dir();
    let failure = apply_decl(&system_declaration(), &fake, dir.path())
        .result
        .unwrap_err();
    assert!(
        failure.0.contains("did not converge") && failure.0.contains("events stored: []"),
        "{failure}"
    );
}

#[test]
fn a_system_hook_type_change_is_refused_not_improvised() {
    let fake = forge();
    let decl = system_declaration();
    let dir = secret_dir();
    apply_decl(&decl, &fake, dir.path()).result.unwrap();
    let mut hooks = fake.stored_system_hooks();
    hooks[0]["type"] = json!("gitea");
    let fake2 = forge();
    fake2.system_hook(hooks[0].clone());
    let failure = apply_decl(&decl, &fake2, dir.path()).result.unwrap_err();
    assert!(failure.0.contains("cannot change its type"), "{failure}");
}

#[test]
fn a_stale_declaration_elsewhere_does_not_keep_the_system_hook_from_existing() {
    let fake = forge();
    let mut decl = system_declaration();
    decl["organizations"]["gone"] = json!({"id": 99, "visibility": "private"});
    let dir = secret_dir();
    let failure = apply_decl(&decl, &fake, dir.path()).result.unwrap_err();
    assert!(
        failure
            .0
            .contains("Declared organization missing on Forgejo: gone"),
        "{failure}"
    );
    let urls: Vec<String> = fake
        .stored_system_hooks()
        .iter()
        .map(|h| h["config"]["url"].as_str().unwrap().into())
        .collect();
    assert_eq!(urls, [SYSTEM_URL]);
    // and the other way round: both fail, the repositories' failure is the one raised, the hook's is reported
    let fake = forge();
    fake.dropping_events(&["action_run_success"]);
    let plan = apply_decl(&decl, &fake, dir.path());
    let failure = plan.result.unwrap_err();
    assert!(
        failure.0.contains("Declared organization missing"),
        "{failure}"
    );
    assert!(
        plan.out.text().contains("system_hook_error"),
        "{}",
        plan.out.text()
    );
    assert!(
        plan.out.text().contains("did not converge"),
        "{}",
        plan.out.text()
    );
}

#[test]
fn a_missing_system_hook_secret_stops_only_the_system_hooks() {
    let fake = forge();
    // team/public wrong by hand (has_wiki off): the repositories are still reconciled in the same run
    let mut decl = system_declaration();
    decl["repositories"]["team/public"]["settings"] = json!({"has_wiki": false});
    let dir = tempfile::tempdir().unwrap(); // no brain secret in it
    let stored_wiki = fake.stored_repo("team/public").unwrap()["has_wiki"].clone();
    assert_eq!(stored_wiki, json!(true));
    let failure = apply_decl(&decl, &fake, dir.path()).result.unwrap_err();
    assert!(!failure.0.is_empty());
    // the repository settings were applied before the failure was raised (system hooks ran first, failed, then repos)
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["has_wiki"],
        json!(false)
    );
    assert!(fake.stored_system_hooks().is_empty());
}

fn oauth_decl(change: serde_json::Map<String, Value>) -> Value {
    let mut app = json!({"name": "reader", "redirect_uris": ["http://127.0.0.1/", "http://[::1]/"],
                         "confidential_client": false});
    for (k, v) in change {
        app[k] = v;
    }
    let mut decl = plain_declaration();
    decl["oauth2_applications"] = json!([app]);
    decl
}

#[test]
fn an_oauth2_application_is_created_once_corrected_and_never_deleted() {
    let fake = forge();
    let dir = secret_dir();
    // the repositories first, without the application
    let (admin, _) = pair(&fake);
    run(&plain_declaration(), &admin).result.unwrap();
    fake.oauth2_application(
        json!({"id": 5, "client_id": "other", "name": "someone else's",
        "redirect_uris": ["https://x/"], "confidential_client": true}),
    );
    fake.clear_log();
    let decl = oauth_decl(serde_json::Map::new());
    // a plan writes nothing
    let plan = run_with(&decl, &admin, options_with_secrets(dir.path()));
    assert_eq!(plan.result.unwrap().0, 1);
    assert!(fake.writes().is_empty(), "a plan writes nothing");
    // apply creates it
    assert_eq!(apply_decl(&decl, &fake, dir.path()).result.unwrap().0, 1);
    assert_eq!(
        writes(&fake),
        [(cidf::http::Method::Post, "/user/applications/oauth2".into())]
    );
    let apps = fake.stored_oauth2_applications();
    assert_eq!(apps.last().unwrap()["confidential_client"], json!(false));
    fake.clear_log();
    assert_eq!(
        apply_decl(&decl, &fake, dir.path()).result.unwrap().0,
        0,
        "a converged forge sees no write"
    );
    // a change is corrected
    let changed = oauth_decl(
        json!({"redirect_uris": ["http://127.0.0.1/"]})
            .as_object()
            .unwrap()
            .clone(),
    );
    let plan = apply_decl(&changed, &fake, dir.path());
    assert_eq!(plan.result.unwrap().0, 1);
    let id = fake.stored_oauth2_applications().last().unwrap()["id"].clone();
    assert_eq!(
        writes(&fake),
        [(
            cidf::http::Method::Patch,
            format!("/user/applications/oauth2/{id}")
        )]
    );
    assert!(
        !plan.out.text().contains("never-kept"),
        "the client secret is never reported"
    );
    assert_eq!(
        fake.stored_oauth2_applications()[0]["name"],
        json!("someone else's"),
        "an application that is not declared is left alone"
    );
}

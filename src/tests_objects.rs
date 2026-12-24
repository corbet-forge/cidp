//! The repository objects (`scripts/forge-state.test.py`: the hooks and deploy-key cases of `Converge`, all of
//! `BranchProtections`, and the use of `StaticSecrets`) against `cidf::testing::FakeForgejo`, with a `Secrets`
//! over a temp dir in place of `StaticSecrets`.
//!
//! The Python `Converge.test_identity_and_absence` and `test_token_dir_...` are not carried over here (the identity
//! case is in `tests.rs`; the token case is not this slice's). The plan/apply pair at the end is the brief's extra:
//! a plan (read-only transport) writes nothing and an apply writes exactly what the plan lists.
use crate::plan::{Options, Planner};
use crate::report::Report;
use crate::tests::*;
use crate::tests_repos::{apply_with, pair};
use crate::validate::validate;
use cidf::http::Method;
use cidf::testing::FakeForgejo;
use serde_json::{json, Value};
use std::sync::Arc;

const OTHER_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOther0 laptop";

fn options() -> Options {
    options_with_secrets(&[], None)
}

fn options_rotate() -> Options {
    let mut o = options();
    o.rotate = true;
    o
}

fn apply_options(decl: &Value, fake: &Arc<FakeForgejo>, options: Options) -> Plan {
    let (admin, editor) = pair(fake);
    apply_with(decl, &admin, &editor, options)
}

fn objects_forge() -> Arc<FakeForgejo> {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({"has_wiki": false}));
    repo(&fake, "team/deploy", true, json!({}));
    fake
}

fn writes_in(fake: &FakeForgejo, needle: &str) -> Vec<cidf::testing::Logged> {
    fake.writes()
        .into_iter()
        .filter(|w| w.path.contains(needle))
        .collect()
}

fn changes_of(plan: &Plan) -> Vec<Value> {
    plan.out
        .lines()
        .into_iter()
        .filter(|l| l.get("change").is_some())
        .collect()
}

/// `Converge.test_from_scratch_every_declared_object_is_created_then_nothing_changes` (and its no-visibility check).
#[test]
fn from_scratch_every_declared_object_is_created_then_nothing_changes() {
    let fake = objects_forge();
    let decl = declaration();
    let (admin, _) = pair(&fake);
    let plan = run_with(&decl, &admin, options());
    let names: Vec<(String, String)> = changes_of(&plan)
        .iter()
        .map(|l| {
            (
                l["repository"].as_str().unwrap_or_default().to_owned(),
                l["change"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        [
            ("team/deploy".to_owned(), "deploy-key-create".to_owned()),
            ("team/deploy".to_owned(), "hook-create".to_owned()),
            ("team/public".to_owned(), "settings".to_owned()),
        ]
    );
    assert_eq!(plan.result.unwrap(), (3, vec![]));
    assert!(fake.writes().is_empty(), "a plan writes nothing");

    let applied = apply_options(&decl, &fake, options());
    assert_eq!(applied.result.unwrap().0, 3);
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["has_wiki"],
        json!(true)
    );
    let hooks = fake.stored_hooks("team/deploy");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0]["config"]["url"], json!(HOOK_URL));
    assert_eq!(hooks[0]["events"], json!(["push"]));
    assert_eq!(hooks[0]["branch_filter"], json!("main"));
    assert_eq!(
        hooks[0]["secret"],
        json!("s3cret-secrets/example-webhook.enc")
    );
    let keys = fake.stored_deploy_keys("team/deploy");
    assert_eq!(
        keys.iter()
            .map(|k| (k["title"].clone(), k["read_only"].clone()))
            .collect::<Vec<_>>(),
        [(json!("ci-render"), json!(false))]
    );
    // no write carries a visibility field
    for w in fake.writes() {
        let has = w.body.as_ref().and_then(Value::as_object).is_some_and(|o| {
            ["private", "visibility", "internal", "is_private"]
                .iter()
                .any(|k| o.contains_key(*k))
        });
        assert!(!has, "{w:?}");
    }
    // converged: an apply writes nothing
    let before = fake.writes().len();
    let again = apply_options(&decl, &fake, options());
    assert!(changes_of(&again).is_empty());
    assert_eq!(again.result.unwrap(), (0, vec![]));
    assert_eq!(fake.writes().len(), before);
}

/// `Converge.test_extra_or_changed_hooks_and_keys_are_corrected`.
#[test]
fn extra_or_changed_hooks_and_keys_are_corrected() {
    let fake = objects_forge();
    apply_options(&declaration(), &fake, options())
        .result
        .unwrap();
    // an extra hook, an extra key, a changed key (read_only by hand), a changed hook's events
    fake.hook(
        "team/deploy",
        json!({"id": 1, "type": "forgejo", "active": true, "events": ["push"], "branch_filter": "",
               "config": {"url": "http://other", "content_type": "json"}}),
    );
    fake.deploy_key(
        "team/deploy",
        json!({"id": 2, "title": "laptop", "key": OTHER_KEY, "read_only": true}),
    );
    let mut held = fake.stored_deploy_keys("team/deploy");
    held[0]["read_only"] = json!(true);
    // replace the stored key through a fresh fake entry: delete then re-add with the changed flag
    let id = held[0]["id"].as_u64().unwrap();
    let key_text = held[0]["key"].as_str().unwrap().to_owned();
    let (admin, editor) = pair(&fake);
    editor
        .delete_deploy_key(&cidf::RepoId::parse("team/deploy").unwrap(), id)
        .unwrap();
    fake.deploy_key(
        "team/deploy",
        json!({"id": id, "title": "ci-render", "key": key_text, "read_only": true}),
    );
    let mut hooks = fake.stored_hooks("team/deploy");
    hooks[0]["events"] = json!(["push", "create"]);
    let hook_id = hooks[0]["id"].as_u64().unwrap();
    editor
        .edit_hook(
            &cidf::RepoId::parse("team/deploy").unwrap(),
            hook_id,
            &cidf::HookEdit {
                active: true,
                events: vec!["push".into(), "create".into()],
                branch_filter: "main".into(),
                config: cidf::HookConfig {
                    url: HOOK_URL.into(),
                    content_type: "json".into(),
                    secret: "s3cret-secrets/example-webhook.enc".into(),
                },
            },
        )
        .unwrap();
    let _ = admin;

    let plan = apply_options(&declaration(), &fake, options());
    plan.result.as_ref().unwrap();
    let hooks = fake.stored_hooks("team/deploy");
    assert_eq!(
        hooks
            .iter()
            .map(|h| h["config"]["url"].clone())
            .collect::<Vec<_>>(),
        [json!(HOOK_URL)]
    );
    assert_eq!(hooks[0]["events"], json!(["push"]));
    let keys = fake.stored_deploy_keys("team/deploy");
    assert_eq!(
        keys.iter()
            .map(|k| (k["key"].clone(), k["read_only"].clone()))
            .collect::<Vec<_>>(),
        [(json!(KEY), json!(false))]
    );
    let lines = changes_of(&plan);
    let kinds: std::collections::HashSet<&str> = lines
        .iter()
        .map(|l| l["change"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "hook-delete",
            "hook-update",
            "deploy-key-delete",
            "deploy-key-create"
        ]
        .into_iter()
        .collect()
    );
    // converged in plan too
    let (admin, _) = pair(&fake);
    assert_eq!(
        run_with(&declaration(), &admin, options()).result.unwrap(),
        (0, vec![])
    );
}

/// `Converge.test_workflow_run_hook_is_accepted_and_a_live_hook_with_another_secret_is_left_alone`, with the
/// `Recording` of the script replaced by a `Secrets` dir that records no reads — the assertions on what was read
/// become assertions on what was sent: only the created hook's secret, and with rotate the gate hook's too.
#[test]
fn a_workflow_run_hook_with_another_secret_is_left_alone_until_rotation() {
    let gate_url = "https://gate.example:8443/";
    let mut decl = declaration();
    decl["repositories"]["team/deploy"]["hooks"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"type": "forgejo", "url": gate_url, "content_type": "json",
                     "events": ["workflow_run_success"], "branch_filter": "*", "active": true,
                     "secret": "secrets/gate-webhook.enc"}),
        );
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/deploy", true, json!({}));
    fake.hook(
        "team/deploy",
        json!({"id": 77, "type": "forgejo", "active": true, "events": ["workflow_run_success"],
               "branch_filter": "*", "config": {"url": gate_url, "content_type": "json"}, "secret": "made-by-hand"}),
    );
    // the declared hook is created; the gate hook (same fields) is not touched, its secret never sent
    apply_options(&decl, &fake, options()).result.unwrap();
    let writes = fake.writes();
    assert_eq!(
        writes.len(),
        2,
        "the deploy key and the one hook: {writes:?}"
    );
    assert!(writes
        .iter()
        .all(|w| w.path.contains("/keys") || w.path.contains("/hooks")));
    assert_eq!(
        writes
            .iter()
            .filter(|w| w.method == Method::Post && w.path.contains("/hooks"))
            .count(),
        1
    );
    let gate: Vec<Value> = fake
        .stored_hooks("team/deploy")
        .into_iter()
        .filter(|h| h["config"]["url"] == gate_url)
        .collect();
    assert_eq!(gate.len(), 1);
    assert_eq!(
        (gate[0]["id"].clone(), gate[0]["secret"].clone()),
        (json!(77), json!("made-by-hand"))
    );
    // with rotate, both hooks are updated and the gate hook's secret is sent
    let before = fake.writes().len();
    apply_options(&decl, &fake, options_rotate())
        .result
        .unwrap();
    let sent: Vec<Value> = fake.writes()[before..]
        .iter()
        .filter(|w| w.method == Method::Patch)
        .map(|w| w.body.clone().unwrap())
        .collect();
    assert_eq!(sent.len(), 2);
    assert!(sent
        .iter()
        .any(|b| b["config"]["secret"] == json!("s3cret-secrets/gate-webhook.enc")));
    let gate: Vec<Value> = fake
        .stored_hooks("team/deploy")
        .into_iter()
        .filter(|h| h["config"]["url"] == gate_url)
        .collect();
    assert_eq!(gate[0]["secret"], json!("s3cret-secrets/gate-webhook.enc"));
}

/// The type of a hook cannot change on the forge: a live hook of another type at the declared url is replaced.
#[test]
fn a_hook_whose_type_differs_is_replaced() {
    let fake = objects_forge();
    fake.hook(
        "team/deploy",
        json!({"id": 9, "type": "gitea", "active": true, "events": ["push"], "branch_filter": "main",
               "config": {"url": HOOK_URL, "content_type": "json"}, "secret": "x"}),
    );
    let plan = apply_options(&declaration(), &fake, options());
    plan.result.as_ref().unwrap();
    let hooks = fake.stored_hooks("team/deploy");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0]["type"], json!("forgejo"));
    assert_ne!(hooks[0]["id"], json!(9));
    let lines = changes_of(&plan);
    let kinds: Vec<&str> = lines
        .iter()
        .map(|l| l["change"].as_str().unwrap())
        .collect();
    assert!(
        kinds.contains(&"hook-delete") && kinds.contains(&"hook-create"),
        "{kinds:?}"
    );
}

/// `BranchProtections` (all of it).
mod branch_protections {
    use super::*;

    const MAIN: &str = r#"{"rule_name": "main", "enable_push": true, "apply_to_admins": true}"#;

    fn decl(rules: Value) -> Value {
        let mut d = declaration();
        d["repositories"]["team/deploy"]["branch_protections"] = rules;
        d
    }

    fn fake() -> Arc<FakeForgejo> {
        objects_forge()
    }

    /// `test_created_once_then_nothing`.
    #[test]
    fn created_once_then_nothing() {
        let fake = fake();
        let rules = json!([serde_json::from_str::<Value>(MAIN).unwrap()]);
        let plan = apply_options(&decl(rules.clone()), &fake, options());
        plan.result.as_ref().unwrap();
        assert!(plan.out.lines().contains(
            &json!({"repository": "team/deploy", "change": "branch-protection-create", "rule": "main",
                    "to": {"enable_push": true, "apply_to_admins": true}, "applied": true})
        ));
        assert_eq!(
            fake.stored_protections("team/deploy")[0]["apply_to_admins"],
            json!(true)
        );
        let before = writes_in(&fake, "branch_protections").len();
        apply_options(&decl(rules), &fake, options())
            .result
            .unwrap();
        assert_eq!(writes_in(&fake, "branch_protections").len(), before);
    }

    /// `test_a_changed_field_is_patched_and_an_undeclared_rule_removed`.
    #[test]
    fn a_changed_field_is_patched_and_an_undeclared_rule_removed() {
        let fake = fake();
        fake.protection(
            "team/deploy",
            json!({"rule_name": "main", "branch_name": "main", "enable_push": true, "apply_to_admins": false}),
        );
        fake.protection(
            "team/deploy",
            json!({"rule_name": "dev", "branch_name": "dev", "enable_push": false, "apply_to_admins": false}),
        );
        apply_options(
            &decl(json!([serde_json::from_str::<Value>(MAIN).unwrap()])),
            &fake,
            options(),
        )
        .result
        .unwrap();
        let writes = fake.writes();
        assert!(writes.iter().any(|w| w.method == Method::Patch
            && w.path == "/repos/team/deploy/branch_protections/main"
            && w.body == Some(json!({"apply_to_admins": true}))));
        assert!(writes.iter().any(|w| w.method == Method::Delete
            && w.path == "/repos/team/deploy/branch_protections/dev"
            && w.body.is_none()));
        let names: Vec<String> = fake
            .stored_protections("team/deploy")
            .iter()
            .map(|p| p["rule_name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["main"]);
    }

    /// The report names the declared fields in the declaration's order (the script goes through the declared dictionary).
    #[test]
    fn a_protection_is_reported_in_the_declared_field_order() {
        let fake = fake();
        let rule: Value = serde_json::from_str(
            r#"{"rule_name": "main", "enable_push": true, "apply_to_admins": false,
                "enable_push_whitelist": true, "push_whitelist_usernames": ["a"], "push_whitelist_deploy_keys": false}"#,
        )
        .unwrap();
        let plan = apply_options(&decl(json!([rule])), &fake, options());
        plan.result.unwrap();
        let text = plan.out.text();
        let line = text
            .lines()
            .find(|l| l.contains("branch-protection-create"))
            .unwrap();
        assert!(
            line.contains(r#""to": {"enable_push": true, "apply_to_admins": false, "enable_push_whitelist": true, "push_whitelist_usernames": ["a"], "push_whitelist_deploy_keys": false}"#),
            "{line}"
        );
    }

    /// `test_the_push_whitelist_is_compared_and_restored`.
    #[test]
    fn the_push_whitelist_is_compared_and_restored() {
        let fake = fake();
        let guard: Value = serde_json::from_str(
            r#"{"rule_name": "main", "enable_push": true, "apply_to_admins": true,
                "enable_push_whitelist": true, "push_whitelist_usernames": [], "push_whitelist_deploy_keys": true}"#,
        )
        .unwrap();
        fake.protection(
            "team/deploy",
            json!({"rule_name": "main", "branch_name": "main", "enable_push": true, "apply_to_admins": true,
                   "enable_push_whitelist": false, "push_whitelist_usernames": [], "push_whitelist_deploy_keys": false}),
        );
        apply_options(&decl(json!([guard.clone()])), &fake, options())
            .result
            .unwrap();
        let writes = fake.writes();
        assert!(writes.iter().any(|w| w.method == Method::Patch
            && w.path == "/repos/team/deploy/branch_protections/main"
            && w.body == Some(json!({"enable_push_whitelist": true, "push_whitelist_deploy_keys": true, "enable_push": true}))),
            "{writes:?}");
        // an added user is removed again; the patch carries enable_push (the forge ignores the whitelist without it — the fake holds that too)
        let editor = pair(&fake).1;
        let stored = fake.stored_protections("team/deploy")[0].clone();
        assert_eq!(stored["enable_push_whitelist"], json!(true));
        editor
            .edit_branch_protection(&cidf::RepoId::parse("team/deploy").unwrap(), "main", &{
                let mut e = cidf::BranchProtectionEdit::default();
                e.set("push_whitelist_usernames", &json!(["alice"]))
                    .unwrap();
                e.enable_push = Some(true);
                e
            })
            .unwrap();
        apply_options(&decl(json!([guard.clone()])), &fake, options())
            .result
            .unwrap();
        let writes = fake.writes();
        assert!(
            writes.iter().any(|w| w.method == Method::Patch
                && w.path == "/repos/team/deploy/branch_protections/main"
                && w.body == Some(json!({"push_whitelist_usernames": [], "enable_push": true}))),
            "{writes:?}"
        );
        let before = writes_in(&fake, "branch_protections").len();
        apply_options(&decl(json!([guard])), &fake, options())
            .result
            .unwrap();
        assert_eq!(writes_in(&fake, "branch_protections").len(), before);
    }

    /// `test_plan_writes_nothing_and_an_empty_list_removes_every_rule`.
    #[test]
    fn plan_writes_nothing_and_an_empty_list_removes_every_rule() {
        let fake = fake();
        let rules = json!([serde_json::from_str::<Value>(MAIN).unwrap()]);
        let (admin, _) = pair(&fake);
        run_with(&decl(rules.clone()), &admin, options())
            .result
            .unwrap();
        assert!(writes_in(&fake, "branch_protections").is_empty());
        apply_options(&decl(rules), &fake, options())
            .result
            .unwrap();
        assert_eq!(fake.stored_protections("team/deploy").len(), 1);
        // a deliberate rewrite: the declaration drops the rule
        apply_options(&decl(json!([])), &fake, options())
            .result
            .unwrap();
        assert!(fake.stored_protections("team/deploy").is_empty());
    }

    /// `test_rules` (the refusals).
    #[test]
    fn rules_are_refused() {
        let main: Value = serde_json::from_str(MAIN).unwrap();
        for (bad, word) in [
            (
                json!([{"rule_name": "main", "enable_push": true}]),
                "missing field",
            ),
            (
                json!([{"rule_name": "main", "enable_push": "yes", "apply_to_admins": true}]),
                "invalid type",
            ),
            (
                json!([{"rule_name": "main", "enable_push": true, "apply_to_admins": true, "extra": 1}]),
                "unknown field",
            ),
            (json!([main.clone(), main.clone()]), "declared twice"),
            (
                json!([{"rule_name": "a b", "enable_push": true, "apply_to_admins": true}]),
                "Invalid branch protection",
            ),
            (json!({"main": true}), "invalid type"),
        ] {
            let refused = parse(&decl(bad.clone())).and_then(|d| validate(&d, None));
            let message = refused.unwrap_err();
            assert!(message.contains(word), "{bad}: {message} lacks {word}");
        }
    }
}

/// A forge that does not apply the object writes fails the run with the script's `NotConverged` texts.
#[test]
fn a_forge_that_does_not_apply_object_writes_does_not_converge() {
    for (prefix, text) in [
        (
            "/repos/team/deploy/hooks",
            "Repository hooks did not converge: team/deploy",
        ),
        (
            "/repos/team/deploy/keys",
            "Deploy keys did not converge: team/deploy",
        ),
    ] {
        let fake = objects_forge();
        fake.ignoring(prefix);
        let failure = apply_options(&declaration(), &fake, options())
            .result
            .unwrap_err();
        assert!(failure.0.contains(text), "{failure}");
    }
    let fake = objects_forge();
    fake.ignoring("/repos/team/deploy/branch_protections");
    let mut d = declaration();
    d["repositories"]["team/deploy"]["branch_protections"] =
        json!([{"rule_name": "main", "enable_push": true, "apply_to_admins": true}]);
    let failure = apply_options(&d, &fake, options()).result.unwrap_err();
    assert!(
        failure
            .0
            .contains("Branch protections did not converge: team/deploy"),
        "{failure}"
    );
}

/// The brief's extra: a plan (read-only transport) writes nothing and an apply writes exactly what the plan lists.
/// The plan's lines (applied stripped) are the apply's lines, and the apply's writes are the plan's changes minus
/// the read (every write is read back, which the fake's request log shows as the GETs after them).
#[test]
fn a_plan_writes_nothing_and_an_apply_writes_exactly_what_the_plan_lists() {
    let make = || {
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 7, "public");
        repo(&fake, "team/public", false, json!({"has_wiki": false}));
        repo(&fake, "team/deploy", true, json!({}));
        fake.protection(
            "team/deploy",
            json!({"rule_name": "stale", "branch_name": "stale", "enable_push": true, "apply_to_admins": false}),
        );
        fake
    };
    let mut decl = declaration();
    decl["repositories"]["team/deploy"]["branch_protections"] =
        json!([{"rule_name": "main", "enable_push": true, "apply_to_admins": true}]);

    // plan over the read-only transport: no editor, writes refused before the wire
    let planned = make();
    let read_only_admin = cidf::administer(
        cidf::Forge::new(cidf::Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        Arc::new(cidf::http::ReadOnly(planned.clone())),
        None,
    );
    let out = Buf::default();
    let d = parse(&decl).unwrap();
    validate(&d, None).unwrap();
    let plan = Planner::new(&d, &read_only_admin, Report::new(out.clone()), options()).run();
    let (changes, _) = plan.unwrap();
    assert!(planned.writes().is_empty());
    let plan_lines: Vec<Value> = out.lines();
    assert!(plan_lines.iter().any(|l| l["applied"] == false));

    // apply over an identical forge: the same lines, and exactly the writes the plan lists
    let applied = make();
    let done = apply_options(&decl, &applied, options());
    assert_eq!(done.result.unwrap().0, changes);
    let strip = |lines: Vec<Value>| -> Vec<Value> {
        lines
            .into_iter()
            .map(|mut l| {
                if let Some(o) = l.as_object_mut() {
                    o.remove("applied");
                    o.remove("apply");
                    if o.get("change").is_some_and(|c| {
                        c.as_str()
                            .is_some_and(|c| c.starts_with("branch-protection-derived"))
                    }) {
                        o.remove("change");
                    }
                }
                l
            })
            .collect()
    };
    assert_eq!(strip(plan_lines), strip(done.out.lines()));
    // the writes, in order: the plan's changes, one write each
    let writes: Vec<String> = applied
        .writes()
        .iter()
        .map(|w| format!("{:?} {}", w.method, w.path))
        .collect();
    assert_eq!(
        writes,
        [
            "Post /repos/team/deploy/hooks",
            "Post /repos/team/deploy/keys",
            "Delete /repos/team/deploy/branch_protections/stale",
            "Post /repos/team/deploy/branch_protections",
            "Patch /repos/team/public",
        ]
    );
    // converged: nothing left to write
    let before = applied.writes().len();
    let again = apply_options(&decl, &applied, options());
    assert_eq!(again.result.unwrap(), (0, vec![]));
    assert_eq!(applied.writes().len(), before);
}

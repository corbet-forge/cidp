//! The tests of the script this program replaces (`scripts/forge-state.test.py`, class `Archived`, from infra
//! `e61d63021c`) for the `archived` setting: the repository is made read-only LAST, and an archived one keeps the rest
//! of its state as it is (Forgejo answers 423, and so does the fake).
//!
//! The Python declaration also has `"hooks": []` on `team/public`, written between the topics and the archive and
//! skipped while frozen, like the topics.
use crate::tests::*;
use crate::tests_repos::{apply_with, pair};
use crate::validate::validate;
use cidf::http::Method;
use cidf::testing::FakeForgejo;
use serde_json::{json, Value};
use std::sync::Arc;

fn decl(archived: bool) -> Value {
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"]["archived"] = json!(archived);
    d["repositories"]["team/public"]["topics"] = json!(["rust"]);
    d["repositories"]["team/public"]["hooks"] = json!([]);
    d
}

/// No write of a run carries a visibility field, except the body that creates a repository (kept here like the apply
/// tests hold it, so the archive writes are checked too).
fn no_visibility_write(fake: &FakeForgejo) {
    const VISIBILITY_KEYS: [&str; 4] = ["private", "visibility", "internal", "is_private"];
    for w in fake.writes() {
        let creating =
            w.method == Method::Post && w.path.starts_with("/orgs/") && w.path.ends_with("/repos");
        let has = w
            .body
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|o| VISIBILITY_KEYS.iter().any(|k| o.contains_key(*k)));
        assert!(!has || creating, "{w:?}");
    }
}

fn writes_to(fake: &FakeForgejo, prefix: &str) -> Vec<cidf::testing::Logged> {
    fake.writes()
        .into_iter()
        .filter(|w| w.path.starts_with(prefix))
        .collect()
}

#[test]
fn it_is_declared_compared_applied_last_and_then_left_alone() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"topics": ["stale"], "archived": false}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    let (admin, editor) = pair(&fake);
    let plan = apply_with(
        &decl(true),
        &admin,
        &editor,
        options_with_secrets(&[], None),
    );
    plan.result.as_ref().unwrap();
    assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], true);
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["topics"],
        json!(["rust"]),
        "the other state is put right BEFORE the archive"
    );
    let order: Vec<String> = fake
        .writes()
        .into_iter()
        .filter(|w| w.path.starts_with("/repos/team/public"))
        .map(|w| w.path)
        .collect();
    assert_eq!(
        order.last().unwrap(),
        "/repos/team/public",
        "the archive is the last write"
    );
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/public", "change": "settings", "to": {"archived": true}, "applied": true})
    ));
    // converged: a second apply writes nothing
    let before = fake.writes().len();
    let again = apply_with(
        &decl(true),
        &admin,
        &editor,
        options_with_secrets(&[], None),
    );
    assert_eq!(again.result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), before);
    no_visibility_write(&fake);
}

#[test]
fn an_archived_repository_is_not_written_to_beyond_the_switch() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"topics": ["other"], "archived": true, "has_actions": false}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    let (admin, editor) = pair(&fake);
    let plan = apply_with(
        &decl(true),
        &admin,
        &editor,
        options_with_secrets(&[], None),
    );
    plan.result.as_ref().unwrap();
    assert!(
        writes_to(&fake, "/repos/team/public").is_empty(),
        "nothing is written to it"
    );
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["topics"],
        json!(["other"])
    );
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| l["repository"] == "team/public" && l["change"] == "topics"));
}

#[test]
fn a_plan_writes_nothing_and_false_lifts_the_archive_first() {
    // a plan writes nothing, though it lists the archive
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"topics": ["stale"], "archived": false}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    let (admin, _) = pair(&fake);
    let plan = run(&decl(true), &admin);
    assert!(plan.result.as_ref().unwrap().0 >= 1);
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/public", "change": "settings", "to": {"archived": true}, "applied": false})
    ));
    assert!(fake.writes().is_empty());
    // `archived: false` lifts the archive first, so the topics can be written again
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"topics": ["stale"], "archived": true}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    let (admin, editor) = pair(&fake);
    apply_with(
        &decl(false),
        &admin,
        &editor,
        options_with_secrets(&[], None),
    )
    .result
    .unwrap();
    assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], false);
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["topics"],
        json!(["rust"]),
        "lifted first, so the topics could be written again"
    );
    // the lift is the first write to this repository
    let writes = writes_to(&fake, "/repos/team/public");
    assert_eq!(
        (
            writes[0].method,
            writes[0].path.as_str(),
            writes[0].body.clone()
        ),
        (
            Method::Patch,
            "/repos/team/public",
            Some(json!({"archived": false}))
        )
    );
}

#[test]
fn the_value_must_be_a_boolean() {
    let mut d = decl(true);
    d["repositories"]["team/public"]["settings"]["archived"] = json!("yes");
    let message = parse(&d).and_then(|d| validate(&d, None)).unwrap_err();
    assert!(
        message.contains("Invalid repository setting archived"),
        "{message}"
    );
}

/// An archived live repository is left out of the derivation: even with a `.ci/ccid.toml`, a rendered workflow and an
/// existing protection its Actions switch gets no `has_actions` change and its protection no derived correction —
/// `first_party` excludes `archived`, so nothing is derived that would write to it.
#[test]
fn an_archived_repository_gets_no_derived_actions_or_protection_correction() {
    // a workflow as `ccid render` writes it, whose only job always reports on a pull request
    let workflow = "# Generated by ccid render v1; edit .ci/ccid.toml instead.\n# Forgejo Actions adapter: runs of the declared checks.\nname: ci\non:\n  push:\n    branches: [main]\n  pull_request:\nconcurrency:\n  group: ccid-ci-${{ github.ref }}\njobs:\n  verify:\n    runs-on: linux\n    steps:\n      - name: Run\n";
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1", "archived": true}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    fake.file("team/public", ".ci/ccid.toml");
    fake.file_text("team/public", ".forgejo/workflows/ci.yml", workflow);
    fake.protection(
        "team/public",
        json!({"rule_name": "main", "branch_name": "main", "enable_push": true, "apply_to_admins": true,
               "enable_status_check": false}),
    );
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] = json!({"has_wiki": true, "archived": true});
    d["repositories"]["team/public"]
        .as_object_mut()
        .unwrap()
        .remove("topics");
    let (admin, editor) = pair(&fake);
    let plan = apply_with(&d, &admin, &editor, options_with_secrets(&[], None));
    plan.result.as_ref().unwrap();
    // no `has_actions` change for it (the derived switch leaves archived repositories out), and no write at all to it:
    // declared archived and archived live, every other step is skipped and the archive itself is already right
    assert!(writes_to(&fake, "/repos/team/public").is_empty());
    assert!(!plan.out.lines().iter().any(|l| {
        l["repository"] == "team/public"
            && l["change"] == "settings"
            && l["to"]
                .as_object()
                .is_some_and(|o| o.contains_key("has_actions"))
    }));
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| l["change"] == "branch-protection-derived-update"
            && l["repository"] == "team/public"));
    // and it was never probed for its CI or its rendered workflows
    assert!(fake
        .reads()
        .iter()
        .all(|p| !p.starts_with("/repos/team/public/contents")));
    assert_eq!(
        fake.stored_protections("team/public")[0]["enable_status_check"],
        false
    );
}

/// A repository declared archived that is not archived yet is archived by the run; the derived correction of its
/// protection (which the forge would answer 423 once archived) is left out of that same run. (The script this program
/// replaces does not skip it and would fail there: a deliberate difference, only where the script would fail.)
#[test]
fn a_repository_declared_archived_gets_no_derived_correction_before_it_is_archived() {
    let workflow = "# Generated by ccid render v1; edit .ci/ccid.toml instead.\n# Forgejo Actions adapter: runs of the declared checks.\nname: ci\non:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  verify:\n    runs-on: linux\n    steps:\n      - name: Run\n";
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/public",
        false,
        json!({"has_actions": true, "default_branch": "main", "id": 1, "updated_at": "t1", "archived": false}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    fake.file("team/public", ".ci/ccid.toml");
    fake.file_text("team/public", ".forgejo/workflows/ci.yml", workflow);
    fake.protection(
        "team/public",
        json!({"rule_name": "main", "branch_name": "main", "enable_push": true, "apply_to_admins": true,
               "enable_status_check": false}),
    );
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] = json!({"has_wiki": true, "archived": true});
    let (admin, editor) = pair(&fake);
    for apply in [false, true] {
        let plan = if apply {
            apply_with(&d, &admin, &editor, options_with_secrets(&[], None))
        } else {
            run(&d, &admin)
        };
        plan.result.as_ref().unwrap();
        assert!(!plan
            .out
            .lines()
            .iter()
            .any(|l| l["change"] == "branch-protection-derived-update"));
    }
    assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], true);
    assert_eq!(
        fake.stored_protections("team/public")[0]["enable_status_check"],
        false
    );
    assert!(fake
        .writes()
        .iter()
        .all(|w| !w.path.contains("branch_protections")));
}

/// Declared archived derives Actions off whatever `.ci/ccid.toml` says; an explicit `has_actions` still wins, and a
/// repository that is not declared archived derives as before. The plan for the archived one (live Actions on) shows
/// `has_actions` true->false and no `ci-dispatch` (turning Actions off never dispatches).
#[test]
fn declared_archived_derives_actions_off_whatever_ccid_toml_says() {
    fn forge() -> (Arc<FakeForgejo>, Value) {
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 7, "public");
        repo(
            &fake,
            "team/public",
            false,
            json!({"has_actions": true, "default_branch": "main", "id": 1, "updated_at": "t1", "archived": false}),
        );
        repo(&fake, "team/deploy", true, json!({}));
        fake.file("team/public", ".ci/ccid.toml");
        fake.file("team/public", ".forgejo/workflows/ci.yml");
        let mut d = declaration();
        d["repositories"]["team/public"]["settings"] = json!({"has_wiki": true, "archived": true});
        d["repositories"]["team/public"]
            .as_object_mut()
            .unwrap()
            .remove("topics");
        (fake, d)
    }
    // plan: has_actions true->false, no ci-dispatch, no probe, no writes
    let (fake, d) = forge();
    let (admin, _) = pair(&fake);
    let plan = run(&d, &admin);
    plan.result.as_ref().unwrap();
    assert!(plan.out.lines().contains(
        &json!({"repository": "team/public", "change": "settings", "to": {"has_actions": false}, "applied": false})
    ));
    assert!(!plan
        .out
        .lines()
        .iter()
        .any(|l| l["repository"] == "team/public"
            && l["change"].as_str().unwrap().starts_with("ci-dispatch")));
    assert!(fake.writes().is_empty());
    assert!(fake
        .reads()
        .iter()
        .all(|p| !p.starts_with("/repos/team/public/contents")));
    // apply: the switch goes off before the archive lands
    let (fake, d) = forge();
    let (admin, editor) = pair(&fake);
    apply_with(&d, &admin, &editor, options_with_secrets(&[], None))
        .result
        .unwrap();
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["has_actions"],
        false
    );
    assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], true);
    // an explicit `has_actions: true` wins over the derived off
    let (fake, mut d) = forge();
    d["repositories"]["team/public"]["settings"]["has_actions"] = json!(true);
    let (admin, editor) = pair(&fake);
    apply_with(&d, &admin, &editor, options_with_secrets(&[], None))
        .result
        .unwrap();
    assert_eq!(
        fake.stored_repo("team/public").unwrap()["has_actions"],
        true
    );
    assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], true);
    // not declared archived: the derivation is unchanged (the ccid.toml keeps Actions on)
    for archived in [None, Some(false)] {
        let (fake, mut d) = forge();
        match archived {
            None => {
                d["repositories"]["team/public"]["settings"] = json!({"has_wiki": true});
            }
            Some(_) => {
                d["repositories"]["team/public"]["settings"]["archived"] = json!(false);
            }
        }
        let (admin, editor) = pair(&fake);
        apply_with(&d, &admin, &editor, options_with_secrets(&[], None))
            .result
            .unwrap();
        assert_eq!(
            fake.stored_repo("team/public").unwrap()["has_actions"],
            true
        );
        assert_eq!(fake.stored_repo("team/public").unwrap()["archived"], false);
    }
}

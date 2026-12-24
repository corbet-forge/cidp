//! `Teams` and `OrgActionsSecrets` of `scripts/forge-state.test.py`, against `cidf::testing::FakeForgejo`.
//! The secret values the Python fake's `StaticSecrets` gives (`s3cret-<relative>`, `field-<field>-of-<relative>`)
//! are written out as files of a secret directory, which `Secrets::get`/`get_field` read.
use crate::plan::Options;
use crate::secrets::Secrets;
use crate::tests::*;
use crate::tests_repos::{apply_with, pair};
use cidf::testing::FakeForgejo;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

/// The test declaration without the repository hooks and deploy keys (their slice has its own tests): these tests
/// look at one kind of object at a time.
fn plain_declaration() -> Value {
    let mut d = declaration();
    d["repositories"]["team/deploy"]["hooks"] = json!([]);
    d["repositories"]["team/deploy"]["deploy_keys"] = json!([]);
    d
}

fn team_decl(members: Option<Vec<&str>>, repositories: Vec<&str>) -> Value {
    let mut d = plain_declaration();
    let mut team = json!({"permission": "write", "repositories": repositories});
    if let Some(members) = members {
        team["members"] = json!(members);
    }
    d["organizations"]["team"]["teams"] = json!({"yard": team});
    d
}

fn secrets_options(directory: &Path, rotate: bool) -> Options {
    let mut options = Options::new(&[], None);
    options.secrets = Some(Arc::new(Secrets::new(
        Some(directory),
        Path::new("/nonexistent"),
        Path::new("/nonexistent"),
    )));
    options.rotate = rotate;
    options
}

/// The secret directory holding the two values the Python `StaticSecrets` would give.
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
    // `get_field("secrets/c.enc", "aws_access_key_id")` -> `field-aws_access_key_id-of-secrets/c.enc`
    std::fs::write(
        dir.path().join("secrets__c.enc"),
        "aws_access_key_id=field-aws_access_key_id-of-secrets/c.enc\n",
    )
    .unwrap();
    // `get("secrets/v.enc")` -> `s3cret-secrets/v.enc`
    std::fs::write(dir.path().join("secrets__v.enc"), "s3cret-secrets/v.enc\n").unwrap();
    dir
}

fn secret_decl() -> Value {
    let mut d = plain_declaration();
    d["org_actions_secrets"] = json!([
        {"name": "CACHE_ACCESS_KEY", "secret": "secrets/c.enc", "field": "aws_access_key_id", "organizations": "all"},
        {"name": "ONE_VALUE", "secret": "secrets/v.enc", "organizations": ["team"]}]);
    d
}

#[test]
fn a_team_is_created_limited_to_its_repository_then_nothing() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    fake.team_json(
        json!({"id": 1, "_org": "team", "name": "Owners", "permission": "owner",
        "includes_all_repositories": true, "description": "", "units_map": {},
        "_repos": ["public", "deploy"], "_members": ["alice"]}),
    );
    let (admin, editor) = pair(&fake);
    let decl = team_decl(Some(vec!["tester"]), vec!["deploy"]);
    let plan = apply_with(&decl, &admin, &editor, Options::new(&[], None));
    plan.result.as_ref().unwrap();
    let changes: BTreeSet<(String, Option<String>)> = plan
        .out
        .lines()
        .into_iter()
        .filter(|line| {
            line["change"]
                .as_str()
                .is_some_and(|c| c.starts_with("team"))
        })
        .map(|line| {
            (
                line["change"].as_str().unwrap().to_owned(),
                line["repository"]
                    .as_str()
                    .or(line["member"].as_str())
                    .map(str::to_owned),
            )
        })
        .collect();
    assert_eq!(
        changes,
        [
            ("team-create".into(), None),
            ("team-repository-add".into(), Some("team/deploy".into())),
            ("team-member-add".into(), Some("tester".into())),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
    );
    let yard = fake.stored_team("team", "yard").unwrap();
    assert_eq!(yard["permission"], json!("write"));
    assert_eq!(yard["includes_all_repositories"], json!(false));
    assert_eq!(yard["_repos"], json!(["deploy"]));
    assert_eq!(yard["_members"], json!(["tester"]));
    let permissions: BTreeSet<&str> = yard["units_map"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(permissions, ["write"].into_iter().collect());
    // Owners untouched
    assert_eq!(
        fake.stored_team("team", "Owners").unwrap()["_members"],
        json!(["alice"])
    );
    let before = fake.writes().len();
    apply_with(&decl, &admin, &editor, Options::new(&[], None))
        .result
        .unwrap();
    assert!(fake
        .writes()
        .iter()
        .skip(before)
        .all(|w| !w.path.contains("/teams")));
}

#[test]
fn an_extra_member_or_repository_is_removed_and_all_repositories_is_turned_off() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let units: serde_json::Map<String, Value> = crate::org_objects::TEAM_UNITS
        .iter()
        .map(|u| ((*u).to_owned(), json!("write")))
        .collect();
    fake.team_json(
        json!({"id": 5, "_org": "team", "name": "yard", "permission": "write",
        "includes_all_repositories": true, "description": "", "units_map": units,
        "_repos": ["deploy", "public"], "_members": ["tester", "stranger"]}),
    );
    let (admin, editor) = pair(&fake);
    apply_with(
        &team_decl(Some(vec!["tester"]), vec!["deploy"]),
        &admin,
        &editor,
        Options::new(&[], None),
    )
    .result
    .unwrap();
    let yard = fake.stored_team("team", "yard").unwrap();
    assert_eq!(yard["includes_all_repositories"], json!(false));
    let mut repos: Vec<&str> = yard["_repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    repos.sort();
    assert_eq!(repos, ["deploy"]);
    let mut members: Vec<&str> = yard["_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    members.sort();
    assert_eq!(members, ["tester"]);
}

#[test]
fn a_team_plan_writes_nothing() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let (admin, _) = pair(&fake);
    let plan = run(&team_decl(Some(vec!["tester"]), vec!["deploy"]), &admin);
    // a new team reports its creation and what it would be given (as the script does)
    let (changes, _) = plan.result.unwrap();
    assert_eq!(changes, 3);
    let team_lines: Vec<Value> = plan
        .out
        .lines()
        .into_iter()
        .filter(|l| l["change"].as_str().is_some_and(|c| c.starts_with("team")))
        .collect();
    assert_eq!(team_lines.len(), 3);
    assert_eq!(team_lines[0]["change"], json!("team-create"));
    assert_eq!(team_lines[1]["change"], json!("team-repository-add"));
    assert_eq!(team_lines[2]["change"], json!("team-member-add"));
    assert!(fake.writes().is_empty());
}

#[test]
fn without_members_the_members_are_left_alone() {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let units: serde_json::Map<String, Value> = crate::org_objects::TEAM_UNITS
        .iter()
        .map(|u| ((*u).to_owned(), json!("write")))
        .collect();
    fake.team_json(
        json!({"id": 5, "_org": "team", "name": "yard", "permission": "write",
        "includes_all_repositories": false, "description": "", "units_map": units,
        "_repos": ["deploy"], "_members": ["tester", "visitor"]}),
    );
    let (admin, editor) = pair(&fake);
    let decl = team_decl(None, vec!["deploy"]);
    apply_with(&decl, &admin, &editor, Options::new(&[], None))
        .result
        .unwrap();
    let yard = fake.stored_team("team", "yard").unwrap();
    let mut members: Vec<&str> = yard["_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    members.sort();
    assert_eq!(members, ["tester", "visitor"]);
    assert!(fake.writes().iter().all(|w| !w.path.contains("/members")));
}

#[test]
fn team_rules_are_refused_by_validate() {
    // Already covered by `team_rules` in tests.rs; here through the same declaration shape.
    valid(&team_decl(Some(vec!["tester"]), vec!["deploy"]));
    refused(
        &team_decl(Some(vec!["tester"]), vec!["nowhere"]),
        "Invalid team entry",
    );
    refused(
        &team_decl(Some(vec!["tester"]), vec![]),
        "Invalid team entry",
    );
    refused(
        &team_decl(Some(vec!["a b"]), vec!["deploy"]),
        "Invalid team entry",
    );
    let mut owners = plain_declaration();
    owners["organizations"]["team"]["teams"] =
        json!({"Owners": {"permission": "write", "repositories": ["deploy"]}});
    refused(&owners, "Invalid team entry");
}

#[test]
fn organization_secrets_are_created_once_then_nothing_and_rotation_is_explicit() {
    let dir = secret_dir();
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let decl = secret_decl();
    let (admin, editor) = pair(&fake);
    let plan = apply_with(&decl, &admin, &editor, secrets_options(dir.path(), false));
    plan.result.as_ref().unwrap();
    assert_eq!(
        fake.stored_org_secret("team", "CACHE_ACCESS_KEY")
            .as_deref(),
        Some("field-aws_access_key_id-of-secrets/c.enc")
    );
    assert_eq!(
        fake.stored_org_secret("team", "ONE_VALUE").as_deref(),
        Some("s3cret-secrets/v.enc")
    );
    let lines = plan.out.lines();
    let changes: BTreeSet<&str> = lines.iter().filter_map(|l| l["change"].as_str()).collect();
    assert!(changes.contains("actions-secret-create"), "{changes:?}");
    assert!(!plan.out.text().contains("field-aws"));
    let before = fake.writes().len();
    let again = apply_with(&decl, &admin, &editor, secrets_options(dir.path(), false));
    assert_eq!(again.result.unwrap().0, 0);
    assert_eq!(fake.writes().len(), before);
    // Present is converged (the forge cannot show a value), even when stale.
    fake.org_secret("team", "ONE_VALUE", "stale");
    let still = apply_with(&decl, &admin, &editor, secrets_options(dir.path(), false));
    assert_eq!(still.result.unwrap().0, 0);
    assert_eq!(
        fake.stored_org_secret("team", "ONE_VALUE").as_deref(),
        Some("stale")
    );
    let rotated = apply_with(&decl, &admin, &editor, secrets_options(dir.path(), true));
    assert_eq!(rotated.result.unwrap().0, 2);
    assert_eq!(
        fake.stored_org_secret("team", "ONE_VALUE").as_deref(),
        Some("s3cret-secrets/v.enc")
    );
}

#[test]
fn an_organization_secret_plan_writes_nothing_and_foreign_secrets_are_left_alone() {
    let dir = secret_dir();
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    fake.org_secret("team", "SOMETHING_ELSE", "mine");
    let decl = secret_decl();
    let (admin, editor) = pair(&fake);
    let plan = run_with(&decl, &admin, secrets_options(dir.path(), false));
    assert_eq!(plan.result.as_ref().unwrap().0, 2);
    assert!(fake.writes().is_empty());
    apply_with(&decl, &admin, &editor, secrets_options(dir.path(), false))
        .result
        .unwrap();
    assert_eq!(
        fake.stored_org_secret("team", "SOMETHING_ELSE").as_deref(),
        Some("mine")
    );
    assert!(fake
        .writes()
        .iter()
        .all(|w| w.method != cidf::http::Method::Delete));
}

#[test]
fn organization_secret_rules_are_refused_by_validate() {
    // Already covered by `organization_secret_rules` in tests.rs; here through the Python
    // class's own declaration (its secret paths differ).
    fn refused_secret(mutate: impl Fn(&mut Value), word: &str) {
        let mut d = secret_decl();
        mutate(&mut d);
        refused(&d, word);
    }
    refused_secret(
        |d| d["org_actions_secrets"][0]["name"] = json!("lower"),
        "Invalid organization Actions secret",
    );
    refused_secret(
        |d| d["org_actions_secrets"][0]["secret"] = json!("/etc/passwd"),
        "Invalid organization Actions secret",
    );
    refused_secret(
        |d| d["org_actions_secrets"][1]["organizations"] = json!(["nobody"]),
        "Invalid organization Actions secret",
    );
    refused_secret(
        |d| d["org_actions_secrets"][1]["value"] = json!("x"),
        "unknown field",
    );
    refused_secret(
        |d| d["org_actions_secrets"][1]["name"] = json!("CACHE_ACCESS_KEY"),
        "declared twice",
    );
    valid(&secret_decl());
}

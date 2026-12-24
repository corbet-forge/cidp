//! The tests of the script this program replaces (`scripts/forge-state.test.py`) for what is ported so far, against
//! `cidf::testing::FakeForgejo`: the refusals of `validate`, the forbidden list, and the plan of organizations and
//! repositories.
use crate::declaration::{Declaration, Placement};
use crate::plan::{Failure, Options, Planner};
use crate::report::Report;
use crate::validate::{forbidden_list, validate};
use cidf::testing::FakeForgejo;
use cidf::{administer, Admin, Forge, Kind};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex};

pub(crate) const HOOK_URL: &str = "http://relay.example/api/webhook";
pub(crate) const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBqz1u6AXjsfpZdSZLSUAFsTb92dWQNUosWjqOvpg+ht render push";

/// A change to a declaration, and the word the refusal of it must carry.
type Case = (Box<dyn Fn(&mut Value)>, &'static str);
/// A named change to a declaration.
type Named<'a> = (&'static str, Box<dyn Fn(&mut Value) + 'a>);

pub(crate) fn declaration() -> Value {
    json!({"schema": 1, "personal_namespaces": ["alice"],
        "organizations": {"team": {"id": 7, "visibility": "public"}},
        "repositories": {
            "team/public": {"visibility": "public", "settings": {"has_wiki": true}},
            "team/deploy": {"visibility": "private",
                "hooks": [{"type": "forgejo", "url": HOOK_URL, "content_type": "json", "events": ["push"],
                           "branch_filter": "main", "active": true, "secret": "secrets/example-webhook.enc"}],
                "deploy_keys": [{"title": "ci-render", "key": KEY, "read_only": false}]}}})
}

pub(crate) fn parse(value: &Value) -> Result<Declaration, String> {
    let mut value = value.clone();
    // the two lists every declaration must carry, where a case does not state them itself
    if let Some(object) = value.as_object_mut() {
        object
            .entry("personal_namespaces")
            .or_insert_with(|| json!(["alice"]));
        object
            .entry("reserved_identities")
            .or_insert_with(|| json!(["sso-alice"]));
    }
    Declaration::parse(&value.to_string())
}

/// The declaration is refused: by its types (a parse error) or by `validate`; `word` is in the message when given.
pub(crate) fn refused(value: &Value, word: &str) {
    match parse(value).and_then(|d| validate(&d, None)) {
        Ok(()) => panic!("accepted: {value}"),
        Err(message) => assert!(
            message.contains(word),
            "the refusal `{message}` lacks `{word}` for {value}"
        ),
    }
}

pub(crate) fn valid(value: &Value) {
    validate(&parse(value).unwrap(), None).unwrap();
}

// ---------------------------------------------------------------------------------------------------- validate

#[test]
fn the_test_declaration_is_valid_and_each_rule_refuses() {
    valid(&declaration());
    let cases: Vec<Case> = vec![
        (
            Box::new(|d| d["organizations"]["team"]["visibility"] = json!("private")),
            "hidden by its organization",
        ),
        (
            Box::new(|d| d["repositories"]["other/x"] = json!({"visibility": "public"})),
            "undeclared owner",
        ),
        (
            Box::new(|d| d["repositories"]["sso-alice/x"] = json!({"visibility": "public"})),
            "alice",
        ),
        (
            Box::new(|d| {
                d["organizations"]["sso-alice"] = json!({"id": 1, "visibility": "public"})
            }),
            "Personal",
        ),
        (
            Box::new(|d| d["repositories"]["team/p"] = json!({"visibility": "private"})),
            "Redundant",
        ),
        (
            Box::new(|d| d["repositories"]["team/public"]["settings"] = json!({"has_wiki": "yes"})),
            "setting",
        ),
        (
            Box::new(|d| d["repositories"]["team/public"]["settings"] = json!({"private": false})),
            "setting",
        ),
        (
            Box::new(|d| d["repositories"]["team/public"]["owner"] = json!("x")),
            "unknown field",
        ),
        (
            Box::new(|d| {
                d["repositories"]["alice/x"] = json!({"visibility": "public", "hooks": []})
            }),
            "cfrg serve",
        ),
        (
            Box::new(|d| {
                d["repositories"]["team/deploy"]["hooks"][0]["secret"] = json!("/etc/shadow")
            }),
            "hook",
        ),
        (
            Box::new(|d| {
                d["repositories"]["team/deploy"]["deploy_keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"title": "again", "key": format!("{KEY} x"), "read_only": true}));
            }),
            "twice",
        ),
        (Box::new(|d| d["schema"] = json!(2)), "schema"),
        (Box::new(|d| d["extra"] = json!(1)), "unknown field"),
        (
            Box::new(|d| d["repositories"]["team/Bad Name"] = json!({"visibility": "public"})),
            "Invalid repository name",
        ),
        (
            Box::new(|d| d["repositories"]["team/public"]["forbidden_commits"] = json!(["abc"])),
            "private-history",
        ),
        (
            Box::new(|d| d["repositories"]["team/public"]["visibility"] = json!("internal")),
            "unknown variant",
        ),
    ];
    for (mutate, word) in cases {
        let mut d = declaration();
        mutate(&mut d);
        refused(&d, word);
    }
}

#[test]
fn the_placement_must_state_what_the_declaration_states() {
    let d = parse(&declaration()).unwrap();
    let place = |repos: &[(&str, bool)]| {
        let list: Vec<Value> = repos
            .iter()
            .map(|(p, v)| json!({"path": p, "private": v, "destinations": []}))
            .collect();
        Placement::parse_native(&json!({"repositories": list}).to_string()).unwrap()
    };
    let message = validate(&d, Some(&place(&[("team/public", true)]))).unwrap_err();
    assert!(
        message.contains("placement.json `private` differs"),
        "{message}"
    );
    validate(
        &d,
        Some(&place(&[("team/public", false), ("team/gone", true)])),
    )
    .unwrap();
}

#[test]
fn creation_flags_and_owners() {
    let decl = |create: Value| {
        json!({"schema": 1, "personal_namespaces": ["alice"],
            "organizations": {"team": {"id": 7, "visibility": "public"}},
            "repositories": {"team/new": {"visibility": "private", "create": create, "settings": {"description": "new repo"}}}})
    };
    valid(&decl(json!(true)));
    // `false` is refused by the rule; a string, a number and an explicit null by the type
    refused(&decl(json!(false)), "Invalid create flag");
    for bad in [json!("yes"), json!(1), Value::Null] {
        refused(&decl(bad), "invalid type");
    }
    let mut d = decl(json!(true));
    d["repositories"]["alice/new"] =
        json!({"visibility": "private", "create": true, "settings": {"description": "personal"}});
    refused(&d, "declared organization");
    let mut d = decl(json!(true));
    d["organizations"].as_object_mut().unwrap().remove("team");
    refused(&d, "undeclared owner");
}

/// An optional field that is written must hold a value: `null` is refused wherever the declaration has an optional
/// field, as the script this program replaces refuses it (the typed parser must not read it as absent).
#[test]
fn an_explicit_null_is_refused_in_every_optional_field() {
    let hook = || json!({"type": "forgejo", "url": HOOK_URL, "events": ["push"], "secret": "secrets/example-webhook.enc"});
    let main = || json!({"rule_name": "main", "enable_push": true, "apply_to_admins": true});
    let mut cases: Vec<Named<'_>> = Vec::new();
    macro_rules! case {
        ($name:literal, |$d:ident| $e:expr) => {
            cases.push(($name, Box::new(|$d: &mut Value| $e)));
        };
    }
    case!("rule", |d| d["rule"] = Value::Null);
    case!("org description", |d| d["organizations"]["team"]
        ["description"] = Value::Null);
    case!("org ci", |d| d["organizations"]["team"]["ci"] = Value::Null);
    case!("org teams", |d| d["organizations"]["team"]["teams"] =
        Value::Null);
    case!(
        "team members",
        |d| d["organizations"]["team"]["teams"] =
            json!({"yard": {"permission": "write", "repositories": ["deploy"], "members": null}})
    );
    case!("team description", |d| d["organizations"]["team"]
        ["teams"] = json!({"yard": {"permission": "write", "repositories": ["deploy"], "description": null}}));
    case!("repo create", |d| d["repositories"]["team/public"]
        ["create"] = Value::Null);
    case!("repo forbidden_commits", |d| d["repositories"]
        ["team/public"]["forbidden_commits"] =
        Value::Null);
    case!("repo settings", |d| d["repositories"]["team/public"]
        ["settings"] = Value::Null);
    case!("repo topics", |d| d["repositories"]["team/public"]
        ["topics"] = Value::Null);
    case!("repo hooks", |d| d["repositories"]["team/deploy"]
        ["hooks"] = Value::Null);
    case!("repo deploy_keys", |d| d["repositories"]["team/deploy"]
        ["deploy_keys"] = Value::Null);
    case!("repo branch_protections", |d| d["repositories"]
        ["team/deploy"]["branch_protections"] =
        Value::Null);
    case!("hook content_type", |d| {
        let mut h = hook();
        h["content_type"] = Value::Null;
        d["repositories"]["team/deploy"]["hooks"] = json!([h]);
    });
    case!("hook branch_filter", |d| {
        let mut h = hook();
        h["branch_filter"] = Value::Null;
        d["repositories"]["team/deploy"]["hooks"] = json!([h]);
    });
    case!("hook active", |d| {
        let mut h = hook();
        h["active"] = Value::Null;
        d["repositories"]["team/deploy"]["hooks"] = json!([h]);
    });
    case!("system hook content_type", |d| {
        let mut h = hook();
        h["type"] = json!("forgejo");
        h["secret"] = json!("brain:a.yml:b");
        h["content_type"] = Value::Null;
        d["system_hooks"] = json!([h]);
    });
    for field in [
        "enable_push_whitelist",
        "push_whitelist_deploy_keys",
        "push_whitelist_usernames",
        "push_whitelist_teams",
        "enable_merge_whitelist",
        "merge_whitelist_usernames",
        "merge_whitelist_teams",
        "enable_status_check",
        "status_check_contexts",
        "protected_file_patterns",
    ] {
        cases.push((
            field,
            Box::new(move |d: &mut Value| {
                let mut rule = main();
                rule[field] = Value::Null;
                d["repositories"]["team/deploy"]["branch_protections"] = json!([rule]);
            }),
        ));
    }
    case!("org secret field", |d| d["org_actions_secrets"] = json!([
        {"name": "A_B", "secret": "secrets/x.enc", "field": null, "organizations": "all"}]));
    for (name, mutate) in cases {
        let mut d = declaration();
        mutate(&mut d);
        let message = parse(&d).and_then(|d| validate(&d, None)).unwrap_err();
        assert!(message.contains("null"), "{name}: `{message}`");
    }
}

/// A plan reads only: over a transport that refuses every write, it gives the very same lines and result as over the
/// bare fake (nothing it does is a write), and the write guard itself holds.
#[test]
fn a_plan_over_a_read_only_transport_is_the_same_plan() {
    use cidf::http::ReadOnly;
    let run_over = |wrap: bool| {
        let (fake, bare) = ci_forge();
        let admin = if wrap {
            administer(
                Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
                Arc::new(ReadOnly(fake.clone())),
                None,
            )
        } else {
            bare
        };
        let mut decl = ci_declaration(json!({
            "team/b": {"visibility": "public", "settings": {"description": "other"}, "topics": ["x"],
                       "forbidden_commits": ["a".repeat(40)]},
            "team/zzz": {"visibility": "private", "create": true, "settings": {"description": "new"}}}));
        decl["organizations"]["team"]["description"] = json!("The team");
        let plan = run_with(&decl, &admin, Options::new(&contributed(), None));
        assert!(fake.writes().is_empty());
        (plan.out.text(), plan.result.unwrap())
    };
    let (read_only, bare) = (run_over(true), run_over(false));
    assert_eq!(read_only, bare);
    assert!(read_only.0.lines().count() > 5, "{}", read_only.0);
}

#[test]
fn topics_are_validated() {
    let with = |topics: Value| {
        let mut d = declaration();
        d["repositories"]["team/public"]["topics"] = topics;
        d
    };
    valid(&with(json!(["rust", "library"])));
    for bad in [
        json!(["Rust"]),
        json!(["a b"]),
        json!(["x", "x"]),
        json!(["a".repeat(36)]),
        json!((0..21).map(|n| format!("t{n}")).collect::<Vec<_>>()),
    ] {
        refused(&with(bad), "Invalid topics");
    }
    refused(&with(json!("rust")), "invalid type");
}

#[test]
fn branch_protection_rules() {
    let main = json!({"rule_name": "main", "enable_push": true, "apply_to_admins": true});
    let with = |rules: Value| {
        let mut d = declaration();
        d["repositories"]["team/deploy"]["branch_protections"] = rules;
        d
    };
    valid(&with(json!([main.clone()])));
    let mut bad_type = main.clone();
    bad_type["enable_push"] = json!("yes");
    let mut extra = main.clone();
    extra["extra"] = json!(1);
    let mut spaced = main.clone();
    spaced["rule_name"] = json!("a b");
    for (bad, word) in [
        (
            json!([{"rule_name": "main", "enable_push": true}]),
            "missing field",
        ),
        (json!([bad_type]), "invalid type"),
        (json!([extra]), "unknown field"),
        (json!([main.clone(), main.clone()]), "declared twice"),
        (json!([spaced]), "Invalid branch protection"),
        (json!({"main": true}), "invalid type"),
    ] {
        refused(&with(bad), word);
    }
}

#[test]
fn organization_secret_rules() {
    let base = || {
        let mut d = declaration();
        d["org_actions_secrets"] = json!([
            {"name": "CACHE_ACCESS_KEY", "secret": "secrets/cache-ci.enc", "field": "aws_access_key_id", "organizations": "all"},
            {"name": "READ_KEY", "secret": "secrets/read-key.enc", "organizations": ["team"]}]);
        d
    };
    valid(&base());
    let cases: Vec<Case> = vec![
        (
            Box::new(|d| d["org_actions_secrets"][0]["name"] = json!("lower")),
            "Invalid organization Actions secret",
        ),
        (
            Box::new(|d| d["org_actions_secrets"][0]["secret"] = json!("/etc/passwd")),
            "Invalid organization Actions secret",
        ),
        (
            Box::new(|d| d["org_actions_secrets"][1]["organizations"] = json!(["nobody"])),
            "Invalid organization Actions secret",
        ),
        (
            Box::new(|d| d["org_actions_secrets"][1]["value"] = json!("x")),
            "unknown field",
        ),
        (
            Box::new(|d| d["org_actions_secrets"][1]["name"] = json!("CACHE_ACCESS_KEY")),
            "declared twice",
        ),
    ];
    for (mutate, word) in cases {
        let mut d = base();
        mutate(&mut d);
        refused(&d, word);
    }
}

#[test]
fn oauth_application_rules() {
    let app = json!({"name": "ckg", "redirect_uris": ["http://127.0.0.1/"], "confidential_client": false});
    let with = |patch: Value| {
        let mut a = app.clone();
        for (k, v) in patch.as_object().unwrap() {
            a[k] = v.clone();
        }
        let mut d = declaration();
        d["oauth2_applications"] = json!([a]);
        d
    };
    valid(&with(json!({})));
    for (bad, word) in [
        (json!({"redirect_uris": []}), "Invalid OAuth2 application"),
        (
            json!({"redirect_uris": ["ftp://x"]}),
            "Invalid OAuth2 application",
        ),
        (json!({"confidential_client": "no"}), "invalid type"),
        (json!({"name": "a/b"}), "Invalid OAuth2 application"),
    ] {
        refused(&with(bad), word);
    }
    let mut d = declaration();
    d["oauth2_applications"] = json!([app.clone(), app]);
    refused(&d, "declared twice");
}

#[test]
fn system_hook_rules() {
    let hook = json!({"type": "forgejo", "url": "http://192.0.2.7:9811/hooks/receiver", "content_type": "json",
        "events": ["action_run_success"], "branch_filter": "*", "active": true, "secret": "brain:hooks.yml:signing_key"});
    let with = |patch: Value| {
        let mut h = hook.clone();
        for (k, v) in patch.as_object().unwrap() {
            h[k] = v.clone();
        }
        let mut d = declaration();
        d["system_hooks"] = json!([h]);
        d
    };
    valid(&with(json!({})));
    for (patch, word) in [
        (json!({"type": "gitea"}), "Invalid system hook"),
        (
            json!({"secret": "secrets/example-webhook.enc"}),
            "Invalid system hook",
        ),
        (
            json!({"secret": "brain:../etc.yml:x"}),
            "Invalid system hook",
        ),
        (json!({"events": []}), "Invalid system hook"),
        (json!({"events": "action_run_success"}), ""),
        (json!({"url": "ftp://x"}), "Invalid system hook"),
        (json!({"content_type": "xml"}), "Invalid system hook"),
        (json!({"extra": 1}), "unknown field"),
    ] {
        refused(&with(patch), word);
    }
    let mut d = declaration();
    d["system_hooks"] = json!([hook.clone(), hook]);
    refused(&d, "one URL");
}

#[test]
fn team_rules() {
    let with = |members: Value, repositories: Value| {
        let mut d = declaration();
        d["organizations"]["team"]["teams"] = json!({"yard": {"permission": "write", "repositories": repositories, "members": members}});
        d
    };
    valid(&with(json!(["tester"]), json!(["deploy"])));
    refused(
        &with(json!(["tester"]), json!(["nowhere"])),
        "Invalid team entry",
    );
    refused(&with(json!(["tester"]), json!([])), "Invalid team entry");
    refused(
        &with(json!(["a b"]), json!(["deploy"])),
        "Invalid team entry",
    );
    let mut owners = with(json!(["tester"]), json!(["deploy"]));
    owners["organizations"]["team"]["teams"] =
        json!({"Owners": {"permission": "write", "repositories": ["deploy"]}});
    refused(&owners, "Invalid team entry");
}

#[test]
fn priority_orgs_are_declared_organizations() {
    let with = |value: Value| {
        let mut d = declaration();
        d["priority_orgs"] = value;
        d
    };
    valid(&declaration());
    valid(&with(json!([])));
    valid(&with(json!(["team"])));
    for bad in [
        json!(["nobody"]),
        json!("team"),
        json!(["team", "team"]),
        json!([7]),
        Value::Null,
    ] {
        refused(&with(bad), "priority_orgs");
    }
}

#[test]
fn the_ci_flag_of_an_organization_is_only_ever_false() {
    let mut d = declaration();
    d["organizations"]["team"]["ci"] = json!(false);
    valid(&d);
    d["organizations"]["team"]["ci"] = json!(true);
    refused(&d, "Invalid organization entry");
}

#[test]
fn refused_words_of_a_family_in_any_name_or_description() {
    let word = crate::validate::tests_word();
    let decl = |org_description: &str, repo: &str, repo_description: &str| {
        json!({"schema": 1, "personal_namespaces": ["alice"],
            "organizations": {"corbet-channels": {"id": 5, "visibility": "public", "description": org_description}},
            "repositories": {repo: {"visibility": "private", "settings": {"description": repo_description}}}})
    };
    refused(
        &decl(
            &format!("Outlets {}", word.to_uppercase()),
            "corbet-channels/chla",
            "apps",
        ),
        "refused",
    );
    refused(
        &decl(
            "Outlets",
            "corbet-channels/chla",
            &format!("apps for {word}"),
        ),
        "refused",
    );
    refused(
        &decl("Outlets", &format!("corbet-channels/{word}x"), "apps"),
        "refused",
    );
    valid(&decl("Outlets", "corbet-channels/chla", "apps"));
    // another family may carry the word
    valid(&json!({"schema": 1, "personal_namespaces": ["alice"],
        "organizations": {"team": {"id": 7, "visibility": "public", "description": word}}, "repositories": {}}));
}

#[test]
fn one_sorted_lower_case_line_per_forbidden_commit() {
    let mut d = declaration();
    let deploy = d["repositories"]
        .as_object_mut()
        .unwrap()
        .remove("team/deploy")
        .unwrap();
    d["repositories"]["team/Deploy"] = deploy;
    d["repositories"]["team/Deploy"]["forbidden_commits"] = json!(["b".repeat(40), "a".repeat(40)]);
    d["repositories"]["team/public"]["forbidden_commits"] = json!(["c".repeat(40)]);
    let text = forbidden_list(&parse(&d).unwrap());
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        lines,
        [
            format!("team/deploy {}", "a".repeat(40)),
            format!("team/deploy {}", "b".repeat(40)),
            format!("team/public {}", "c".repeat(40)),
        ]
    );
    assert!(text.starts_with("# GENERATED by infra scripts/forge-state.py forbidden-list from configs/forge/forge-state.json"));
}

#[test]
fn contributed_paths_come_from_the_placement() {
    let placement = Placement::parse_native(
        &json!({"repositories": [], "contributed": [{"forks": [
            "https://forge.corbet.ch/corbet-libre/arti", "https://github.com/x/arti", "https://git.corbet.ch/corbet-libre/arti"]}]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(placement.contributed_paths(), ["corbet-libre/arti"]);
}

/// The committed declaration of an infra checkout (`CIDP_INFRA` names its root) is valid and agrees with the placement.
/// Without the variable the test is skipped: the proof against the live files is the comparison with the script.
#[test]
fn the_committed_declaration_is_valid_and_agrees_with_the_placement() {
    let Ok(root) = std::env::var("CIDP_INFRA") else {
        eprintln!("CIDP_INFRA is not set: skipped");
        return;
    };
    let root = std::path::Path::new(&root);
    let decl = Declaration::parse(
        &std::fs::read_to_string(root.join(crate::declaration::DECLARATION)).unwrap(),
    )
    .unwrap();
    let placement = Placement::parse_file(
        &std::fs::read_to_string(root.join(crate::declaration::PLACEMENT)).unwrap(),
    )
    .unwrap();
    validate(&decl, Some(&placement)).unwrap();
}

// ------------------------------------------------------------------------------------------------------- plan

#[derive(Clone, Default)]
pub(crate) struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    pub(crate) fn lines(&self) -> Vec<Value> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

pub(crate) struct Plan {
    pub(crate) result: Result<(u32, Vec<crate::plan::Drift>), Failure>,
    pub(crate) out: Buf,
}

/// An organization with every field the forge writes.
pub(crate) fn org(fake: &FakeForgejo, name: &str, id: u64, visibility: &str) {
    fake.org_json(
        json!({"id": id, "name": name, "username": name, "visibility": visibility,
               "description": "", "full_name": "", "website": "", "location": ""}),
    );
}

pub(crate) fn forge() -> (Arc<FakeForgejo>, Admin) {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    let admin = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake.clone(),
        None,
    );
    (fake, admin)
}

pub(crate) fn repo(fake: &FakeForgejo, name: &str, private: bool, extra: Value) {
    let mut v =
        json!({"full_name": name, "private": private, "has_wiki": true, "has_issues": true});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    fake.repo(v);
}

/// The plan over `admin`: a declaration that declares hooks is read with a `Secrets` over a temp dir holding their
/// values (the brief's sanctioned fixture; `StaticSecrets` of the script this program replaces).
pub(crate) fn run_with(decl: &Value, admin: &Admin, options: Options) -> Plan {
    let out = Buf::default();
    let d = parse(decl).unwrap();
    validate(&d, None).unwrap();
    let result = Planner::new(&d, admin, Report::new(out.clone()), options).run();
    Plan { result, out }
}

/// Options with the test `Secrets`: a temp dir leaked for the run holding `s3cret-<name>` for every hook secret the
/// test declaration names, so an apply sends the value the script's `StaticSecrets` sends.
pub(crate) fn options_with_secrets(
    contributed: &[String],
    state_dir: Option<std::path::PathBuf>,
) -> Options {
    let mut options = Options::new(contributed, state_dir);
    options.secrets = Some(secret_dir());
    options
}

/// The `Secrets` of the object tests: `s3cret-<relative>` in a temp dir, the file names `Secrets` reads.
pub(crate) fn secret_dir() -> Arc<crate::secrets::Secrets> {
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
    let path = dir.path().to_owned();
    std::mem::forget(dir);
    Arc::new(crate::secrets::Secrets::new(
        Some(&path),
        std::path::Path::new("/nonexistent"),
        std::path::Path::new("/nonexistent"),
    ))
}

pub(crate) fn run(decl: &Value, admin: &Admin) -> Plan {
    run_with(decl, admin, options_with_secrets(&[], None))
}

#[test]
fn identity_and_absence() {
    let (fake, admin) = forge();
    repo(&fake, "team/deploy", true, json!({}));
    let plan = run(&declaration(), &admin);
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/public", "state": "absent"})));
    // identity changed
    let (fake2, admin2) = {
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 8, "public");
        let admin = administer(
            Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
            fake.clone(),
            None,
        );
        (fake, admin)
    };
    let failure = run(&declaration(), &admin2).result.unwrap_err();
    assert!(failure.0.contains("identity changed"), "{failure}");
    assert!(fake2.writes().is_empty());
    // missing
    let fake3 = Arc::new(FakeForgejo::new());
    let admin3 = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake3,
        None,
    );
    let failure = run(&declaration(), &admin3).result.unwrap_err();
    assert!(failure.0.contains("missing"), "{failure}");
}

pub(crate) fn create_declaration(create: bool, settings: Value) -> Value {
    let mut entry = json!({"visibility": "private", "settings": {"description": "new repo"}});
    for (k, v) in settings.as_object().unwrap() {
        entry["settings"][k] = v.clone();
    }
    if create {
        entry["create"] = json!(true);
    }
    json!({"schema": 1, "personal_namespaces": ["alice"],
        "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {"team/new": entry}})
}

#[test]
fn the_plan_reports_a_create_and_writes_nothing() {
    let (fake, admin) = forge();
    let plan = run(&create_declaration(true, json!({})), &admin);
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (1, 0));
    let lines = plan.out.lines();
    assert!(
        lines.contains(&json!({"action": "create", "repository": "team/new", "applied": false}))
    );
    assert!(lines.contains(&json!({"changes": 1, "drift": 0, "apply": false})));
    assert!(fake.writes().is_empty());
    assert!(fake.stored_repo("team/new").is_none());
}

#[test]
fn no_create_without_the_flag() {
    let (fake, admin) = forge();
    let plan = run(&create_declaration(false, json!({})), &admin);
    assert!(plan
        .out
        .lines()
        .contains(&json!({"repository": "team/new", "state": "absent"})));
    assert_eq!(plan.result.unwrap().0, 0);
    assert!(fake.writes().is_empty());
}

#[test]
fn a_declared_repository_that_exists_is_not_created_and_not_probed() {
    let (fake, admin) = forge();
    repo(
        &fake,
        "team/new",
        true,
        json!({"description": "other", "default_branch": "main"}),
    );
    let plan = run(&create_declaration(true, json!({})), &admin);
    let lines = plan.out.lines();
    // listed by the search: no probe and no create, its settings compared like any other's (CI is derived: Actions off)
    assert!(!fake.reads().contains(&"/repos/team/new".to_owned()));
    assert!(!lines.iter().any(|l| l["action"] == "create"));
    assert!(lines.contains(&json!({"repository": "team/new", "change": "settings", "to": {"description": "new repo", "has_actions": false}, "applied": false})));
}

#[test]
fn a_redirect_refuses_creation_and_counts_as_drift() {
    let (fake, admin) = forge();
    fake.moved("team/new", "/api/v1/repos/team/renamed");
    let plan = run(&create_declaration(true, json!({})), &admin);
    let (changes, drift) = plan.result.unwrap();
    assert_eq!((changes, drift.len()), (0, 1));
    let lines = plan.out.lines();
    assert!(lines.contains(&json!({"repository": "team/new", "state": "absent", "refused": "renamed to /api/v1/repos/team/renamed"})));
    assert!(lines.contains(&json!({"changes": 0, "drift": 1, "apply": false})));
    assert!(fake.writes().is_empty());
}

pub(crate) fn visibility_forge() -> (Arc<FakeForgejo>, Admin) {
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "private"); // declared public
    crate::tests::org(&fake, "other", 9, "public"); // undeclared: private
    repo(&fake, "team/public", true, json!({})); // declared public
    repo(&fake, "team/deploy", false, json!({})); // declared private
    repo(&fake, "team/new", false, json!({})); // undeclared: private
    repo(&fake, "someone/else", false, json!({})); // another user's: not judged
    let admin = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake.clone(),
        None,
    );
    (fake, admin)
}

#[test]
fn visibility_drift_is_reported_and_nothing_is_written() {
    let (fake, admin) = visibility_forge();
    let plan = run(&declaration(), &admin);
    let (_, drift) = plan.result.unwrap();
    let mut seen: Vec<(String, String, String)> = drift
        .iter()
        .map(|d| {
            let who = d
                .fields
                .get("organization")
                .or(d.fields.get("repository"))
                .unwrap();
            (
                who.as_str().unwrap().into(),
                d.fields["declared"].as_str().unwrap().into(),
                d.fields["live"].as_str().unwrap().into(),
            )
        })
        .collect();
    seen.sort();
    let t = |a: &str, b: &str, c: &str| (a.to_owned(), b.to_owned(), c.to_owned());
    assert_eq!(
        seen,
        [
            t("other", "private", "public"),
            t("team", "public", "private"),
            t("team/deploy", "private", "public"),
            t("team/new", "private", "public"),
            t("team/public", "public", "private")
        ]
    );
    assert!(plan.out.lines().contains(&json!({"drift": "visibility", "repository": "team/new", "declared": "private", "live": "public"})));
    assert!(fake.writes().is_empty());
}

#[test]
fn forbidden_history_is_reported_by_where_it_is() {
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({"has_wiki": true}));
    repo(&fake, "team/deploy", true, json!({}));
    fake.commit("team/public", &"a".repeat(40));
    let mut d = declaration();
    d["repositories"]["team/public"]["forbidden_commits"] = json!(["a".repeat(40), "b".repeat(40)]);
    let plan = run(&d, &admin);
    assert!(plan.out.lines().contains(&json!({"drift": "private-history", "repository": "team/public", "commits": ["a".repeat(40)]})));
    // in a private repository the same is forbidden history
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let oid = "a".repeat(40);
    let mut d = declaration();
    d["repositories"]["team/deploy"]["forbidden_commits"] = json!([oid]);
    let none = run(&d, &admin);
    assert!(!none.out.text().contains("forbidden-history"));
    fake.commit("team/deploy", &oid);
    let some = run(&d, &admin);
    assert!(some.out.lines().contains(
        &json!({"drift": "forbidden-history", "repository": "team/deploy", "commits": [oid]})
    ));
    assert!(fake.writes().is_empty());
}

#[test]
fn topics_are_compared_as_a_set() {
    let mut d = declaration();
    d["repositories"]["team/public"]["topics"] = json!(["rust", "library"]);
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({"topics": ["stale"]}));
    repo(&fake, "team/deploy", true, json!({}));
    let plan = run(&d, &admin);
    assert!(plan.out.lines().contains(&json!({"repository": "team/public", "change": "topics", "to": ["library", "rust"], "applied": false})));
    let (fake, admin) = forge();
    repo(
        &fake,
        "team/public",
        false,
        json!({"topics": ["library", "rust"]}),
    );
    repo(&fake, "team/deploy", true, json!({}));
    // the topics alone would be no change; the declared hook and key of team/deploy are (objects are reconciled now)
    assert_eq!(run(&d, &admin).result.unwrap().0, 2);
    // a listing without topics is asked for them
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({"topics": null}));
    repo(&fake, "team/deploy", true, json!({}));
    assert_eq!(run(&d, &admin).result.unwrap().0, 3);
    assert!(fake
        .reads()
        .contains(&"/repos/team/public/topics".to_owned()));
}

#[test]
fn settings_that_differ_are_reported_in_the_order_of_the_declaration() {
    let mut d = declaration();
    d["repositories"]["team/public"]["settings"] =
        json!({"has_wiki": false, "description": "d", "has_issues": true});
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({"description": "other"}));
    repo(&fake, "team/deploy", true, json!({}));
    let plan = run(&d, &admin);
    assert_eq!(
        plan.out
            .text()
            .lines()
            .find(|l| l.contains("\"settings\""))
            .unwrap(),
        r#"{"repository": "team/public", "change": "settings", "to": {"has_wiki": false, "description": "d"}, "applied": false}"#
    );
    assert!(fake.writes().is_empty());
}

#[test]
fn an_organization_description_is_compared() {
    let mut d = declaration();
    d["organizations"]["team"]["description"] = json!("The team");
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let plan = run(&d, &admin);
    assert!(plan.out.lines().contains(&json!({"organization": "team", "change": "description", "to": "The team", "applied": false})));
    assert!(fake.writes().is_empty());
}

#[test]
fn the_summary_line_and_the_exit_inputs() {
    let (fake, admin) = forge();
    repo(&fake, "team/public", false, json!({}));
    repo(&fake, "team/deploy", true, json!({}));
    let plan = run(&declaration(), &admin);
    // the declared hook and deploy key of team/deploy are the two changes; nothing else differs
    assert_eq!(plan.result.unwrap(), (2, vec![]));
    assert_eq!(
        plan.out.lines().last().unwrap(),
        &json!({"changes": 2, "drift": 0, "apply": false})
    );
    assert_eq!(
        plan.out.text().lines().last().unwrap(),
        r#"{"changes": 2, "drift": 0, "apply": false}"#
    );
    assert!(fake.writes().is_empty());
}

// The derived CI.

fn ci_forge() -> (Arc<FakeForgejo>, Admin) {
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
            "has_actions": false, "default_branch": "main", "id": n + 1, "updated_at": "t1",
            "fork": *name == "forked", "mirror": *name == "pulled", "archived": *name == "old", "empty": *name == "empty"}),
        );
    }
    // team/c has Actions on by hand and no ccid.toml
    let c = fake.stored_repo("team/c").unwrap();
    let _ = c; // the state is read back from the fake below through the plan
    for name in ["a", "contrib", "forked", "pulled", "old", "new", "empty"] {
        fake.file(&format!("team/{name}"), ".ci/ccid.toml");
    }
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    fake.file("team/old", ".forgejo/workflows/ci.yml");
    fake.file("team/b", "Cargo.toml"); // code and no ccid.toml: ci-missing
    fake.file("team/c", "README.md"); // no build manifest: not code
    let admin = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake.clone(),
        None,
    );
    (fake, admin)
}

pub(crate) fn ci_declaration(repositories: Value) -> Value {
    json!({"schema": 1, "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": repositories})
}

pub(crate) fn contributed() -> Vec<String> {
    vec!["Team/Contrib".to_owned()]
}

pub(crate) fn kinds(plan: &Plan, kind: &str) -> Vec<Value> {
    plan.out
        .lines()
        .into_iter()
        .filter(|l| l["drift"] == kind)
        .collect()
}

pub(crate) fn settings_lines(plan: &Plan) -> Vec<Value> {
    plan.out
        .lines()
        .into_iter()
        .filter(|l| l["change"] == "settings")
        .collect()
}

#[test]
fn actions_follow_ccid_toml_without_any_declaration() {
    let (fake, admin) = ci_forge();
    let plan = run_with(
        &ci_declaration(json!({})),
        &admin,
        Options::new(&contributed(), None),
    );
    plan.result.as_ref().unwrap();
    // a: ccid.toml and workflow, Actions off -> on; new: ccid.toml -> on; c is off and stays off (the fake has it off)
    let mut to: Vec<(String, Value)> = settings_lines(&plan)
        .into_iter()
        .map(|l| {
            (
                l["repository"].as_str().unwrap().to_owned(),
                l["to"].clone(),
            )
        })
        .collect();
    to.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        to,
        [
            ("team/a".to_owned(), json!({"has_actions": true})),
            ("team/new".to_owned(), json!({"has_actions": true}))
        ]
    );
    // `new` carries a ccid.toml but the workflow ccid renders from it was never committed: reported, not invented
    assert_eq!(
        kinds(&plan, "ci-workflow-missing"),
        [json!({"drift": "ci-workflow-missing", "repository": "team/new"})]
    );
    // `b` holds a build manifest and no ccid.toml: reported
    assert_eq!(
        kinds(&plan, "ci-missing"),
        [json!({"drift": "ci-missing", "repository": "team/b"})]
    );
    // contributed projects, forks, pull mirrors, archived and empty repositories are never probed
    let mut probed: Vec<String> = fake
        .reads()
        .iter()
        .filter(|p| p.contains("/contents"))
        .map(|p| p.split("/contents").next().unwrap().to_owned())
        .collect();
    probed.sort();
    probed.dedup();
    assert_eq!(
        probed,
        [
            "/repos/team/a",
            "/repos/team/b",
            "/repos/team/c",
            "/repos/team/new"
        ]
    );
    assert!(fake.writes().is_empty());
}

#[test]
fn a_declared_flag_is_an_exception_that_wins() {
    let (fake, admin) = ci_forge();
    let decl = ci_declaration(json!({
        "team/c": {"visibility": "private", "settings": {"has_actions": true}},
        "team/a": {"visibility": "private", "settings": {"has_actions": false}}}));
    let plan = run_with(&decl, &admin, Options::new(&contributed(), None));
    let mut to: Vec<(String, Value)> = settings_lines(&plan)
        .into_iter()
        .map(|l| {
            (
                l["repository"].as_str().unwrap().to_owned(),
                l["to"].clone(),
            )
        })
        .collect();
    to.sort_by(|a, b| a.0.cmp(&b.0));
    // a: declared off while ccid.toml says on -> the declared value, already off on the fake: no change; c: declared on
    assert_eq!(
        to,
        [
            ("team/c".to_owned(), json!({"has_actions": true})),
            ("team/new".to_owned(), json!({"has_actions": true}))
        ]
    );
    assert!(fake.writes().is_empty());
}

#[test]
fn ci_missing_is_reported_only_for_code_and_never_for_a_declared_exception() {
    let (_, admin) = ci_forge();
    let decl = ci_declaration(
        json!({"team/b": {"visibility": "private", "settings": {"has_actions": true}}}),
    );
    let plan = run_with(&decl, &admin, Options::new(&contributed(), None));
    assert!(kinds(&plan, "ci-missing").is_empty());
    for manifest in ["flake.nix", "pyproject.toml", "package.json", "go.mod"] {
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 7, "public");
        repo(
            &fake,
            "team/b",
            true,
            json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
        );
        fake.file("team/b", manifest);
        let admin = administer(
            Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
            fake.clone(),
            None,
        );
        let plan = run(&ci_declaration(json!({})), &admin);
        assert_eq!(kinds(&plan, "ci-missing").len(), 1, "{manifest}");
        assert!(fake.writes().is_empty());
    }
    // not at the root
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/b",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("team/b", "docs/Cargo.toml");
    let admin = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake,
        None,
    );
    assert!(kinds(&run(&ci_declaration(json!({})), &admin), "ci-missing").is_empty());
}

#[test]
fn an_organization_without_ci_runs_nothing_and_is_never_probed() {
    let (fake, admin) = ci_forge();
    let mut decl = ci_declaration(json!({}));
    decl["organizations"]["team"]["ci"] = json!(false);
    // the forge has Actions on for old and c
    let fake2 = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake2, "team", 7, "public");
    repo(
        &fake2,
        "team/old",
        true,
        json!({"has_actions": true, "archived": true, "default_branch": "main", "id": 1}),
    );
    repo(
        &fake2,
        "team/c",
        true,
        json!({"has_actions": true, "default_branch": "main", "id": 2}),
    );
    repo(
        &fake2,
        "team/off",
        true,
        json!({"has_actions": false, "default_branch": "main", "id": 3}),
    );
    let admin2 = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake2.clone(),
        None,
    );
    let plan = run_with(&decl, &admin2, Options::new(&[], None));
    let mut names: Vec<String> = settings_lines(&plan)
        .into_iter()
        .map(|l| l["repository"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["team/c", "team/old"]);
    assert!(fake2.reads().iter().all(|p| !p.contains("/contents")));
    let _ = (fake, admin);
}

#[test]
fn probes_are_cached_by_updated_at_and_limited_per_run() {
    let (fake, admin) = ci_forge();
    let dir = tempfile::tempdir().unwrap();
    let go = |admin: &Admin, now: f64, budget: Option<u32>| {
        let mut options = Options::new(&contributed(), Some(dir.path().to_owned()));
        options.now = Box::new(move || now);
        if let Some(b) = budget {
            options.budget = b;
        }
        run_with(&ci_declaration(json!({})), admin, options)
    };
    let contents = |fake: &FakeForgejo| {
        fake.reads()
            .iter()
            .filter(|p| p.contains("/contents"))
            .count()
    };
    go(&admin, 1000.0, None).result.unwrap();
    let first = contents(&fake);
    assert!(dir.path().join("ci-probes.json").is_file());
    go(&admin, 1010.0, None).result.unwrap();
    // a cached CI probe is not re-read; the would-be ci-dispatch existence check for a repository whose switch plan
    // would turn on (`a`, `new`) is made again, one read each, as it is in apply
    assert_eq!(
        contents(&fake),
        first + 2,
        "a second run reads no new probe"
    );
    // a push to b: its probe and the listing of its root
    let (fake2, admin2) = {
        // a new forge for the changed `updated_at`, with the same cache directory
        let fake = Arc::new(FakeForgejo::new());
        crate::tests::org(&fake, "team", 7, "public");
        repo(
            &fake,
            "team/b",
            true,
            json!({"has_actions": false, "default_branch": "main", "id": 2, "updated_at": "t2"}),
        );
        fake.file("team/b", "Cargo.toml");
        let admin = administer(
            Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
            fake.clone(),
            None,
        );
        (fake, admin)
    };
    go(&admin2, 1020.0, None).result.unwrap();
    assert_eq!(contents(&fake2), 2);
    // the cache expired
    go(&admin2, 1020.0 + 10_000_000.0, None).result.unwrap();
    assert_eq!(contents(&fake2), 4);
    // the budget: one repository with a ccid.toml (two requests) and no more
    let (fake3, admin3) = ci_forge();
    let plan = run_with(&ci_declaration(json!({})), &admin3, {
        let mut o = Options::new(&contributed(), None);
        o.budget = 2;
        // the derived protection reads files too: not counted here (the source's test sets its budget to 0)
        o.protection_budget = 0;
        o
    });
    plan.result.unwrap();
    assert!(contents(&fake3) <= 3);
}

#[test]
fn a_cache_entry_without_code_is_probed_again() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ci-probes.json"),
        r#"{"1": {"at": "t1", "time": 1000.0, "ccid": true, "workflows": true}}"#,
    )
    .unwrap();
    let fake = Arc::new(FakeForgejo::new());
    crate::tests::org(&fake, "team", 7, "public");
    repo(
        &fake,
        "team/a",
        true,
        json!({"has_actions": true, "default_branch": "main", "id": 1, "updated_at": "t1"}),
    );
    fake.file("team/a", ".ci/ccid.toml");
    fake.file("team/a", ".forgejo/workflows/ci.yml");
    let admin = administer(
        Forge::new(Kind::Forgejo, FakeForgejo::BASE).unwrap(),
        fake.clone(),
        None,
    );
    let mut options = Options::new(&[], Some(dir.path().to_owned()));
    options.now = Box::new(|| 1001.0);
    options.protection_budget = 0; // only the CI probe is counted here
    run_with(&ci_declaration(json!({})), &admin, options)
        .result
        .unwrap();
    assert_eq!(
        fake.reads()
            .iter()
            .filter(|p| p.contains("/contents"))
            .count(),
        2
    );
}

#[test]
fn a_failure_of_the_forge_is_an_error_not_a_plan() {
    let (fake, admin) = forge();
    fake.failing("/repos/search", 500);
    let failure = run(&declaration(), &admin).result.unwrap_err();
    assert!(failure.0.contains("500"), "{failure}");
}

/// A declaration that reserves `sso-alice`, with the personal account `alice`; `change` puts a name somewhere.
fn reserving(change: impl FnOnce(&mut Value)) -> Value {
    let mut d = json!({"schema": 1, "personal_namespaces": ["alice"], "reserved_identities": ["sso-alice"],
        "organizations": {"team": {"id": 7, "visibility": "public"}}, "repositories": {}});
    change(&mut d);
    d
}

#[test]
fn a_reserved_name_is_no_organization() {
    for name in ["sso-alice", "SSO-Alice"] {
        let d = reserving(|d| d["organizations"][name] = json!({"id": 8, "visibility": "public"}));
        refused(&d, "Personal namespaces");
    }
}

#[test]
fn a_reserved_name_is_no_personal_namespace() {
    let d = reserving(|d| d["personal_namespaces"] = json!(["alice", "sso-alice"]));
    refused(&d, "Personal namespaces");
}

#[test]
fn a_reserved_name_owns_no_repository() {
    let d = reserving(|d| d["repositories"]["sso-alice/x"] = json!({"visibility": "public"}));
    refused(&d, "personal repositories belong under alice");
}

#[test]
fn the_personal_account_is_no_organization() {
    let d = reserving(|d| d["organizations"]["alice"] = json!({"id": 8, "visibility": "public"}));
    refused(&d, "Personal namespaces");
}

#[test]
fn a_declaration_without_either_list_is_refused() {
    for field in ["personal_namespaces", "reserved_identities"] {
        for value in [None, Some(json!([]))] {
            let mut d = reserving(|_| ());
            match value {
                Some(empty) => d[field] = empty,
                None => {
                    d.as_object_mut().unwrap().remove(field);
                }
            }
            // read as `main` reads it, without the helper that adds the lists
            let read = Declaration::parse(&d.to_string()).unwrap();
            let message = validate(&read, None).unwrap_err();
            assert!(message.contains(field), "{field}: {message}");
        }
    }
    crate::validate::validate(&parse(&reserving(|_| ())).unwrap(), None).unwrap();
}

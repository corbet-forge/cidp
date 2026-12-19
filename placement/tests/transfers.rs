//! The cases of the former Python tool's own tests (`placement-apply-transfers.test.py`), same names, over synthetic
//! placements and reports (no network), plus the cases of "fail where the old one failed".
use placement::transfers::{apply, rows_of, run};
use serde_json::{json, Value};

fn dest(provider: &str, path: &str, repository_id: &str, namespace: &str) -> Value {
    json!({"provider": provider, "path": path, "namespace": namespace, "repository_id": repository_id})
}

fn document() -> Value {
    json!({
        "native": {
            "repositories": [
                {
                    "path": "example-archive/example.org",
                    "destinations": [
                        dest("bitbucket", "example-web/example.org", "{old}", "CORE"),
                        dest("gitlab", "example-web/example.org", "42", "7"),
                        dest("github", "example-web/example.org", "5", "example-web"),
                    ],
                },
                {"path": "other/x", "destinations": [dest("bitbucket", "other/x", "{other}", "CORE")]},
            ]
        }
    })
}

fn row(provider: &str, old: &str, new: &str) -> Value {
    json!({
        "source": "example-archive/example.org",
        "destination": "example-archive/example.org",
        "state": "transferred",
        "provider": provider,
        "old_repository_id": old,
        "detail": {"repository_id": new},
    })
}

fn d(doc: &Value, i: usize) -> &Value {
    &doc["native"]["repositories"][0]["destinations"][i]
}

#[test]
fn test_bitbucket_gets_the_new_uuid_and_path() {
    let mut doc = document();
    let (messages, errors) = apply(&mut doc, &[row("bitbucket", "{old}", "{new}")]).unwrap();
    assert!(errors.is_empty());
    let x = d(&doc, 0);
    assert_eq!(
        (&x["repository_id"], &x["path"], &x["namespace"]),
        (
            &json!("{new}"),
            &json!("example-archive/example.org"),
            &json!("CORE")
        )
    );
    assert_eq!(messages.len(), 1);
}

#[test]
fn test_it_is_idempotent() {
    let mut doc = document();
    apply(&mut doc, &[row("bitbucket", "{old}", "{new}")]).unwrap();
    let mut again = doc.clone();
    let (messages, errors) = apply(&mut again, &[row("bitbucket", "{old}", "{new}")]).unwrap();
    assert!(messages.is_empty() && errors.is_empty());
    assert_eq!(again, doc);
}

#[test]
fn test_github_names_its_new_owner_as_namespace() {
    let mut doc = document();
    apply(&mut doc, &[row("github", "5", "5")]).unwrap();
    let x = d(&doc, 2);
    assert_eq!(
        (&x["path"], &x["namespace"]),
        (
            &json!("example-archive/example.org"),
            &json!("example-archive")
        )
    );
}

#[test]
fn test_gitlab_keeps_its_id_and_asks_for_the_group_id_to_be_recorded() {
    let mut doc = document();
    let (messages, _) = apply(&mut doc, &[row("gitlab", "42", "42")]).unwrap();
    let x = d(&doc, 1);
    assert_eq!(
        (&x["repository_id"], &x["path"], &x["namespace"]),
        (
            &json!("42"),
            &json!("example-archive/example.org"),
            &json!("7")
        )
    );
    assert!(messages.iter().any(|m| m.contains("record-ids")));
}

#[test]
fn test_the_provider_decides_between_equal_ids() {
    let mut doc = document();
    doc["native"]["repositories"][0]["destinations"][2]["repository_id"] = json!("42");
    let (_, errors) = apply(&mut doc, &[row("gitlab", "42", "42")]).unwrap();
    assert!(errors.is_empty());
    assert_eq!(d(&doc, 2)["path"], json!("example-web/example.org"));
}

#[test]
fn test_no_match_and_incomplete_rows_are_errors() {
    let mut doc = document();
    let (_, errors) = apply(&mut doc, &[row("bitbucket", "{nobody}", "{new}")]).unwrap();
    assert_eq!(errors.len(), 1);
    let mut bad = row("bitbucket", "{old}", "{new}");
    bad.as_object_mut().unwrap().remove("provider");
    let (_, errors) = apply(&mut doc, &[bad]).unwrap();
    assert!(errors[0].contains("incomplete"));
}

#[test]
fn test_a_log_with_noise_and_both_report_shapes_are_read() {
    let r = row("bitbucket", "{old}", "{new}");
    let noise = format!(
        "warning: something\n{}\n{}\nnot json {{\n",
        json!({"event": "native-response"}),
        r
    );
    assert_eq!(rows_of(&noise), vec![r.clone()]);
    assert_eq!(
        rows_of(
            &json!({"complete": false, "repositories": [r.clone(), {"state": "configured"}]})
                .to_string()
        ),
        vec![r.clone()]
    );
    assert_eq!(rows_of(&json!([r.clone()]).to_string()), vec![r]);
    assert!(rows_of("nothing here").is_empty());
}

fn pretty(doc: &Value) -> String {
    serde_json::to_string_pretty(doc).unwrap() + "\n"
}

#[test]
fn test_check_writes_nothing_and_apply_writes_once() {
    let placement = pretty(&document());
    let report = json!({"repositories": [row("bitbucket", "{old}", "{new}")]}).to_string();
    let checked = run(&report, &placement, true).unwrap();
    assert_eq!((checked.code, checked.write), (1, None));
    let applied = run(&report, &placement, false).unwrap();
    assert_eq!(applied.code, 0);
    let written = applied.write.expect("a write");
    assert!(written.contains("{new}"));
    assert_eq!(run(&report, &written, true).unwrap().code, 0);
}

#[test]
fn test_an_unmatched_row_writes_nothing_and_exits_2() {
    let placement = pretty(&document());
    let report = json!([
        row("bitbucket", "{old}", "{new}"),
        row("bitbucket", "{ghost}", "{x}")
    ])
    .to_string();
    let outcome = run(&report, &placement, false).unwrap();
    assert_eq!((outcome.code, outcome.write), (2, None));
    assert_eq!(outcome.stderr.len(), 1);
}

#[test]
fn test_a_report_without_moves_leaves_the_placement_untouched() {
    let placement = pretty(&document());
    let report = json!({"repositories": [{"state": "configured"}]}).to_string();
    let outcome = run(&report, &placement, true).unwrap();
    assert_eq!((outcome.code, outcome.write), (0, None));
}

#[test]
fn a_document_the_old_tool_crashed_on_is_an_error_not_a_pass() {
    // a destination without `namespace` makes the old tool raise KeyError once a row matches it
    let mut doc = document();
    doc["native"]["repositories"][0]["destinations"][0]
        .as_object_mut()
        .unwrap()
        .remove("namespace");
    assert!(apply(&mut doc, &[row("bitbucket", "{old}", "{new}")]).is_err());
    // a github row whose destination is not text raises AttributeError
    let mut doc = document();
    let mut r = row("github", "5", "5");
    r["destination"] = json!(7);
    assert!(apply(&mut doc, &[r]).is_err());
    // a detail that is a non-empty text raises AttributeError; an empty one is `{}` (an incomplete row)
    let mut r = row("github", "5", "5");
    r["detail"] = json!("x");
    assert!(apply(&mut document(), &[r.clone()]).is_err());
    r["detail"] = json!("");
    assert_eq!(apply(&mut document(), &[r]).unwrap().1.len(), 1);
    // no rows: the placement is not even looked into (as before)
    assert!(apply(&mut json!({}), &[]).is_ok());
}

#[test]
fn numbers_and_text_ids_compare_as_python_str() {
    let mut doc = document();
    let mut r = row("gitlab", "42", "43");
    r["old_repository_id"] = json!(42);
    r["detail"] = json!({"repository_id": 43});
    let (messages, errors) = apply(&mut doc, &[r]).unwrap();
    assert!(errors.is_empty());
    assert_eq!(d(&doc, 1)["repository_id"], json!("43"));
    assert_eq!(
        messages[0],
        "gitlab example-web/example.org/42 -> example-archive/example.org/43"
    );
}

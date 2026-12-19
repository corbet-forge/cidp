//! `record-ids` against an in-memory forge pair (no network).
use cidf::http::{Http, Request, Response};
use placement::ids::{quote, record, Forges, BITBUCKET_BASE, GITLAB_BASE};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

fn rec(doc: &mut Value, fake: &Fake, forget: bool) -> placement::Result<(Vec<String>, usize)> {
    let mut lines = Vec::new();
    let changed = record(doc, &forges(fake), forget, &mut |l| {
        lines.push(l.to_owned())
    })?;
    Ok((lines, changed))
}

type Seen = Vec<(String, Vec<(String, String)>)>;

struct Fake {
    answers: HashMap<String, (u16, Value)>,
    seen: Mutex<Seen>,
}

impl Http for Fake {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        self.seen
            .lock()
            .unwrap()
            .push((request.url.clone(), request.headers.clone()));
        let (status, body) = self
            .answers
            .get(&request.url)
            .cloned()
            .unwrap_or((404, json!({})));
        Ok(Response {
            status,
            headers: vec![],
            body: body.to_string().into_bytes(),
            url: request.url.clone(),
        })
    }
}

fn dest(provider: &str, path: &str, repository_id: Value, namespace: &str) -> Value {
    json!({"provider": provider, "path": path, "namespace": namespace, "repository_id": repository_id})
}

fn document() -> Value {
    json!({"native": {"repositories": [
        {"path": "a/one", "destinations": [
            dest("gitlab", "grp/one", json!("1"), "10"),
            dest("bitbucket", "ws/one", json!("{u1}"), "OLD"),
            dest("github", "gh/one", json!("9"), "gh"),
        ]},
        {"path": "a/two", "destinations": [
            dest("gitlab", "grp/sub/two", json!("2"), "10"),
            dest("bitbucket", "ws/two", json!("{u2}"), "KEY"),
            {"provider": "bitbucket", "path": "ws/three", "namespace": "K", "repository_id": null, "absent": true},
        ]},
    ]}})
}

fn forges(fake: &Fake) -> Forges<'_> {
    Forges {
        http: fake,
        gitlab_base: GITLAB_BASE,
        bitbucket_base: BITBUCKET_BASE,
        gitlab_token: "gt",
        bitbucket_token: "bt",
    }
}

fn fake() -> Fake {
    let mut answers = HashMap::new();
    answers.insert(
        format!("{GITLAB_BASE}grp%2Fone"),
        (200, json!({"id": 11, "namespace": {"id": 12}})),
    );
    answers.insert(
        format!("{BITBUCKET_BASE}ws/one"),
        (200, json!({"uuid": "{n1}", "project": {"key": "NEW"}})),
    );
    answers.insert(
        format!("{BITBUCKET_BASE}ws/two"),
        (200, json!({"uuid": "{u2}"})),
    );
    Fake {
        answers,
        seen: Mutex::new(vec![]),
    }
}

#[test]
fn quote_is_pythons() {
    assert_eq!(quote("grp/sub/two"), "grp%2Fsub%2Ftwo");
    assert_eq!(quote("a-b_c.d~e"), "a-b_c.d~e");
    assert_eq!(quote("ä b"), "%C3%A4%20b");
}

#[test]
fn live_ids_are_written_and_a_missing_destination_is_left_alone() {
    let fake = fake();
    let mut doc = document();
    let (lines, changed) = rec(&mut doc, &fake, false).unwrap();
    assert_eq!(changed, 2);
    assert_eq!(
        lines,
        vec![
            "gitlab grp/one: 1/10 -> 11/12".to_owned(),
            "bitbucket ws/one: {u1}/OLD -> {n1}/NEW".to_owned(),
        ]
    );
    let d = &doc["native"]["repositories"][0]["destinations"];
    assert_eq!(
        (&d[0]["repository_id"], &d[0]["namespace"]),
        (&json!("11"), &json!("12"))
    );
    assert_eq!(
        (&d[1]["repository_id"], &d[1]["namespace"]),
        (&json!("{n1}"), &json!("NEW"))
    );
    // github and the absent destination are not asked; bitbucket without a project keeps its recorded key
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(seen
        .iter()
        .all(|(u, _)| !u.contains("gh") && !u.contains("three")));
    let headers: Vec<_> = seen.iter().map(|(_, h)| h[0].clone()).collect();
    assert_eq!(headers[0], ("PRIVATE-TOKEN".into(), "gt".into()));
    assert_eq!(headers[1], ("Authorization".into(), "Bearer bt".into()));
    assert_eq!(
        doc["native"]["repositories"][1]["destinations"][1]["namespace"],
        json!("KEY")
    );
}

#[test]
fn a_second_pass_changes_nothing() {
    let fake = fake();
    let mut doc = document();
    rec(&mut doc, &fake, false).unwrap();
    let (lines, changed) = rec(&mut doc, &fake, false).unwrap();
    assert_eq!((lines.len(), changed), (0, 0));
}

#[test]
fn forget_missing_nulls_a_bitbucket_id_only_when_asked() {
    let mut fake = fake();
    fake.answers.remove(&format!("{BITBUCKET_BASE}ws/two"));
    let mut doc = document();
    let (_, changed) = rec(&mut doc, &fake, false).unwrap();
    assert_eq!(changed, 2);
    assert_eq!(
        doc["native"]["repositories"][1]["destinations"][1]["repository_id"],
        json!("{u2}")
    );
    let mut doc = document();
    let (lines, changed) = rec(&mut doc, &fake, true).unwrap();
    assert_eq!(changed, 3);
    assert_eq!(lines[2], "bitbucket ws/two: {u2}/KEY -> None/KEY");
    assert_eq!(
        doc["native"]["repositories"][1]["destinations"][1]["repository_id"],
        Value::Null
    );
    // a second pass: the id is already null, nothing recorded, nothing to forget
    let (_, changed) = rec(&mut doc, &fake, true).unwrap();
    assert_eq!(changed, 0);
}

#[test]
fn another_status_than_404_is_an_error() {
    let mut fake = fake();
    fake.answers
        .insert(format!("{GITLAB_BASE}grp%2Fone"), (500, json!({})));
    assert!(rec(&mut document(), &fake, false).is_err());
}

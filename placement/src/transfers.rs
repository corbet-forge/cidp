//! `apply-transfers`: record the finished moves of `cfrg native --operation reconcile --apply` in the placement file.
//!
//! The bridge moves a destination into another namespace (GitLab group, GitHub owner, Bitbucket workspace) and reports a
//! `transferred` row carrying `provider`, `old_repository_id`, `destination` (the new path) and `detail.repository_id`
//! (the id now). Until the placement says the same, every pass reports the move again without writing.
//!
//! The report is a JSON document with a `repositories` (or `rows`) list, a JSON list of rows, or a daily run's log with one
//! JSON object per line (anything else in the log is ignored). For the destination that matches the row's provider and
//! `old_repository_id` in exactly one repository, `repository_id` and the recorded `path` are rewritten; a GitHub
//! destination also gets the owner as `namespace`. Idempotent: a destination already at the new id is left alone.
use crate::Result;
use pyjson::{py_str, splitlines, truthy};
use serde_json::{Map, Value};

/// Every `transferred` row in `text`, whatever shape the report has.
pub fn rows_of(text: &str) -> Vec<Value> {
    let mut found = Vec::new();
    match serde_json::from_str::<Value>(text) {
        Ok(value) => take(&value, &mut found),
        Err(_) => {
            for line in splitlines(text) {
                let line = line.trim();
                if line.starts_with('{') || line.starts_with('[') {
                    if let Ok(value) = serde_json::from_str::<Value>(line) {
                        take(&value, &mut found);
                    }
                }
            }
        }
    }
    found
}

fn take(value: &Value, found: &mut Vec<Value>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| take(item, found)),
        Value::Object(map) => {
            if map.get("state").and_then(Value::as_str) == Some("transferred") {
                found.push(value.clone());
            }
            for key in ["repositories", "rows"] {
                if let Some(inner) = map.get(key) {
                    take(inner, found);
                }
            }
        }
        _ => {}
    }
}

fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| truthy(v))
}

fn dict<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))
}

/// What the old tool's `apply` returns: `(messages, errors)`; the document is changed in place. An `Err` is a
/// document or row the old tool crashed on (a missing key, a value of the wrong kind): nothing is written then.
pub fn apply(document: &mut Value, rows: &[Value]) -> Result<(Vec<String>, Vec<String>)> {
    let mut messages = Vec::new();
    let mut errors = Vec::new();
    let empty = Map::new();
    for row in rows {
        let row = dict(row, "a transferred row")?;
        let provider = row.get("provider");
        let old = row.get("old_repository_id");
        let detail = match row.get("detail") {
            Some(d) if truthy(d) => dict(d, "detail")?,
            _ => &empty,
        };
        let new = detail.get("repository_id");
        let path = row.get("destination");
        let (Some(provider), Some(old), Some(new), Some(path)) =
            (present(provider), present(old), present(new), present(path))
        else {
            errors.push(format!(
                "incomplete transferred row for {}: needs provider, old_repository_id, destination, detail.repository_id",
                row.get("source").map(py_str).unwrap_or_else(|| "None".into())
            ));
            continue;
        };
        let (old_s, new_s) = (py_str(old), py_str(new));
        let mut matches: Vec<(usize, usize)> = Vec::new();
        let repositories = document
            .get("native")
            .and_then(|n| n.get("repositories"))
            .and_then(Value::as_array)
            .ok_or("the placement has no native.repositories list")?;
        for (ri, repo) in repositories.iter().enumerate() {
            let destinations = repo
                .get("destinations")
                .and_then(Value::as_array)
                .ok_or("a repository of the placement has no destinations list")?;
            for (di, dest) in destinations.iter().enumerate() {
                let dest = dict(dest, "a destination")?;
                let dest_provider = dest
                    .get("provider")
                    .ok_or("a destination has no provider")?;
                let id = dest
                    .get("repository_id")
                    .map(py_str)
                    .unwrap_or_else(|| "None".into());
                if dest_provider == provider && (id == old_s || id == new_s) {
                    matches.push((ri, di));
                }
            }
        }
        if matches.len() != 1 {
            errors.push(format!(
                "{} {}: {} destinations match repository_id {}",
                py_str(provider),
                py_str(path),
                matches.len(),
                old_s
            ));
            continue;
        }
        let (ri, di) = matches[0];
        let dest = document["native"]["repositories"][ri]["destinations"][di]
            .as_object_mut()
            .ok_or("a destination is not an object")?;
        let before = (
            dest.get("repository_id").cloned().unwrap_or(Value::Null),
            dest.get("path")
                .cloned()
                .ok_or("a destination has no path")?,
            dest.get("namespace")
                .cloned()
                .ok_or("a destination has no namespace")?,
        );
        let github = provider.as_str() == Some("github");
        let namespace = if github {
            let text = path
                .as_str()
                .ok_or("the destination of a github row is not text")?;
            Some(text.split('/').next().unwrap_or("").to_owned())
        } else {
            None
        };
        dest.insert("repository_id".into(), Value::String(new_s.clone()));
        dest.insert("path".into(), path.clone());
        if let Some(namespace) = namespace {
            dest.insert("namespace".into(), Value::String(namespace));
        }
        let after = (
            dest["repository_id"].clone(),
            dest["path"].clone(),
            dest["namespace"].clone(),
        );
        if before != after {
            messages.push(format!(
                "{} {}/{} -> {}/{}",
                py_str(provider),
                py_str(&before.1),
                py_str(&before.0),
                py_str(path),
                py_str(new)
            ));
            if provider.as_str() == Some("gitlab") {
                messages.push(format!(
                    "gitlab {}: the group id (namespace) is stale; run `cidp-placement record-ids`",
                    py_str(path)
                ));
            }
        }
    }
    Ok((messages, errors))
}

/// The result of one run: the lines for stdout and stderr and the exit code (0 current, 1 stale under `--check`, 2 errors).
pub struct Outcome {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    pub code: i32,
    /// The text to write to the placement file, when it changed.
    pub write: Option<String>,
}

/// One run over the text of a report and of the placement file.
pub fn run(report: &str, placement: &str, check: bool) -> Result<Outcome> {
    let mut document: Value =
        serde_json::from_str(placement).map_err(|e| format!("the placement file: {e}"))?;
    let (messages, errors) = apply(&mut document, &rows_of(report))?;
    if !errors.is_empty() {
        return Ok(Outcome {
            stdout: messages,
            stderr: errors,
            code: 2,
            write: None,
        });
    }
    let changed = messages.iter().any(|m| m.contains(" -> "));
    let code = if check && changed { 1 } else { 0 };
    let write = (changed && !check).then(|| pyjson::dumps(&document, 2) + "\n");
    Ok(Outcome {
        stdout: messages,
        stderr: errors,
        code,
        write,
    })
}

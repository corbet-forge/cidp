//! `record-ids`: record the live identity of every declared GitLab and Bitbucket destination in the placement file.
//!
//! The bridge moves an owned mirror to a renamed or moved destination only when the placement records the destination's
//! `repository_id` (GitLab project id, Bitbucket repository uuid) and its `namespace` (GitLab group id, Bitbucket project
//! key). This reads both from the forges (tokens in `CFRG_GITLAB_TOKEN` and `CFRG_BITBUCKET_TOKEN`) for every destination
//! that exists at its declared path and rewrites only those two fields. With `--forget-missing` a Bitbucket destination
//! whose recorded repository is gone from the declared path gets `repository_id` null, so that the bridge creates it.
use crate::Result;
use cidf::http::{Http, Method, Request};
use pyjson::{py_str, truthy};
use serde_json::{Map, Value};

pub const GITLAB_BASE: &str = "https://gitlab.com/api/v4/projects/";
pub const BITBUCKET_BASE: &str = "https://api.bitbucket.org/2.0/repositories/";

/// The two forges a destination can be read from.
pub struct Forges<'a> {
    pub http: &'a dyn Http,
    /// Where a GitLab project is read: this text followed by the percent-encoded path.
    pub gitlab_base: &'a str,
    /// Where a Bitbucket repository is read: this text followed by the path.
    pub bitbucket_base: &'a str,
    pub gitlab_token: &'a str,
    pub bitbucket_token: &'a str,
}

/// Python's `urllib.parse.quote(text, safe="")`: everything but letters, digits and `_.-~` is percent-encoded.
pub fn quote(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// One GET: the JSON answer, `None` for 404; any other status or a transport failure is an error (the old tool crashed).
fn get(http: &dyn Http, url: &str, header: (&str, String)) -> Result<Option<Value>> {
    let request = Request::new(Method::Get, url).header(header.0, header.1);
    let response = http.send(&request).map_err(|e| format!("GET {url}: {e}"))?;
    match response.status {
        404 => Ok(None),
        200..=299 => response
            .json()
            .map(Some)
            .map_err(|e| format!("GET {url}: {e}")),
        status => Err(format!("GET {url}: HTTP Error {status}")),
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| format!("the answer has no `{key}`"))
}

/// Hands each line to print to `emit` as soon as its destination is recorded (the lines before a failure are printed, as
/// before) and returns how many destinations changed; the document is changed in place.
pub fn record(
    document: &mut Value,
    forges: &Forges,
    forget_missing: bool,
    emit: &mut dyn FnMut(&str),
) -> Result<usize> {
    let mut changed = 0;
    let repositories = document
        .get_mut("native")
        .and_then(|n| n.get_mut("repositories"))
        .and_then(Value::as_array_mut)
        .ok_or("the placement has no native.repositories list")?;
    for repo in repositories {
        let destinations = repo
            .get_mut("destinations")
            .and_then(Value::as_array_mut)
            .ok_or("a repository of the placement has no destinations list")?;
        for dest in destinations {
            let dest = dest
                .as_object_mut()
                .ok_or("a destination is not an object")?;
            if dest.get("absent").is_some_and(truthy) {
                continue;
            }
            let provider = dest
                .get("provider")
                .ok_or("a destination has no provider")?
                .clone();
            let provider = match provider.as_str() {
                Some(p @ ("gitlab" | "bitbucket")) => p.to_owned(),
                _ => continue,
            };
            let path = dest
                .get("path")
                .and_then(Value::as_str)
                .ok_or("a destination has no text path")?
                .to_owned();
            let wanted = if provider == "gitlab" {
                let url = format!("{}{}", forges.gitlab_base, quote(&path));
                let Some(live) = get(
                    forges.http,
                    &url,
                    ("PRIVATE-TOKEN", forges.gitlab_token.to_owned()),
                )?
                else {
                    continue;
                };
                let mut wanted = Map::new();
                wanted.insert(
                    "repository_id".into(),
                    Value::String(py_str(field(&live, "id")?)),
                );
                wanted.insert(
                    "namespace".into(),
                    Value::String(py_str(field(field(&live, "namespace")?, "id")?)),
                );
                wanted
            } else {
                let url = format!("{}{}", forges.bitbucket_base, path);
                let live = get(
                    forges.http,
                    &url,
                    (
                        "Authorization",
                        format!("Bearer {}", forges.bitbucket_token),
                    ),
                )?;
                // `dest["namespace"]` is read as the default of `.get("key", ...)`, so a missing one is an error either way
                let recorded = dest.get("namespace").cloned();
                let mut wanted = Map::new();
                match live {
                    None => {
                        let recorded_id = dest.get("repository_id").is_some_and(truthy);
                        if forget_missing && recorded_id {
                            wanted.insert("repository_id".into(), Value::Null);
                            wanted.insert(
                                "namespace".into(),
                                recorded.ok_or("a destination has no namespace")?,
                            );
                        } else {
                            continue;
                        }
                    }
                    Some(live) => {
                        let recorded = recorded.ok_or("a destination has no namespace")?;
                        let key = match live.get("project") {
                            Some(p) if truthy(p) => p
                                .as_object()
                                .ok_or("the answer's project is not an object")?
                                .get("key")
                                .cloned()
                                .unwrap_or(recorded),
                            _ => recorded,
                        };
                        wanted.insert("repository_id".into(), field(&live, "uuid")?.clone());
                        wanted.insert("namespace".into(), key);
                    }
                }
                wanted
            };
            let differs = wanted
                .iter()
                .any(|(k, v)| dest.get(k).unwrap_or(&Value::Null) != v);
            if differs {
                emit(&format!(
                    "{} {}: {}/{} -> {}/{}",
                    provider,
                    path,
                    dest.get("repository_id")
                        .map(py_str)
                        .unwrap_or_else(|| "None".into()),
                    dest.get("namespace")
                        .map(py_str)
                        .unwrap_or_else(|| "None".into()),
                    py_str(&wanted["repository_id"]),
                    py_str(&wanted["namespace"]),
                ));
                for (k, v) in wanted {
                    dest.insert(k, v);
                }
                changed += 1;
            }
        }
    }
    Ok(changed)
}

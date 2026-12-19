//! The digest and the digests state file (`--digests`): a repository is
//! selected for the per-repository reads when its digest differs from the
//! stored one, when it has none, or when the stored entry is older than
//! the CI probe TTL. The digest is the SHA-256 of one canonical JSON text
//! (keys sorted recursively) of `{source, global, declared, flags,
//! observed}`.

use cidf::RepositoryView;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// The program's own source revision, hashed at build time by `build.rs`.
pub(crate) fn source() -> String {
    env!("CIDP_SOURCE").to_owned()
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Canonical JSON: object keys sorted recursively, no whitespace.
pub fn canonical(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::new();
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for key in keys {
                    out.insert(key.clone(), sorted(&map[key]));
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sorted(value)).unwrap_or_default()
}

/// One projection of a repository view: the listing view and the read-back
/// view (`GET /repos/{owner}/{name}`) go through this same function.
pub fn project(view: &RepositoryView) -> Value {
    let flag = |v: Option<bool>| v.map_or(Value::Null, Value::Bool);
    let text = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
    let mut topics = view.topics.clone();
    if let Some(t) = &mut topics {
        t.sort();
    }
    let mut map = Map::new();
    map.insert("id".into(), view.id.map_or(Value::Null, Value::from));
    map.insert("full_name".into(), Value::String(view.full_name.clone()));
    map.insert("private".into(), Value::Bool(view.private));
    map.insert("archived".into(), Value::Bool(view.archived));
    map.insert("fork".into(), Value::Bool(view.fork));
    map.insert("mirror".into(), Value::Bool(view.mirror));
    map.insert("empty".into(), Value::Bool(view.empty));
    map.insert(
        "default_branch".into(),
        Value::String(view.default_branch.clone()),
    );
    map.insert("updated_at".into(), text(&view.updated_at));
    map.insert(
        "topics".into(),
        topics.map_or(Value::Null, |t| {
            Value::Array(t.into_iter().map(Value::String).collect())
        }),
    );
    map.insert("description".into(), text(&view.description));
    map.insert("website".into(), text(&view.website));
    map.insert("has_wiki".into(), flag(view.has_wiki));
    map.insert("has_issues".into(), flag(view.has_issues));
    map.insert("has_pull_requests".into(), flag(view.has_pull_requests));
    map.insert("has_projects".into(), flag(view.has_projects));
    map.insert("has_releases".into(), flag(view.has_releases));
    map.insert("has_packages".into(), flag(view.has_packages));
    map.insert("has_actions".into(), flag(view.has_actions));
    Value::Object(map)
}

/// The digest of one repository for the given parts. `source` is a
/// parameter so a test can pass another one.
pub fn digest(
    source: &str,
    global: &Value,
    declared: &Value,
    personal_namespace: bool,
    contributed: bool,
    view: &RepositoryView,
) -> String {
    let mut flags = Map::new();
    flags.insert("personal_namespace".into(), Value::Bool(personal_namespace));
    flags.insert("contributed".into(), Value::Bool(contributed));
    let mut payload = Map::new();
    payload.insert("source".into(), Value::String(source.to_owned()));
    payload.insert("global".into(), global.clone());
    payload.insert("declared".into(), declared.clone());
    payload.insert("flags".into(), Value::Object(flags));
    payload.insert("observed".into(), project(view));
    sha256_hex(canonical(&Value::Object(payload)).as_bytes())
}

/// The declaration file as a raw value, parsed once more from the same text
/// `main` read (the typed declaration stays without `Serialize`).
pub fn declaration_value(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

/// `global`: the declaration without its `repositories` key, plus the
/// placement file's bytes (hashed).
pub fn global_value(declaration: Option<&Value>, placement_bytes: &[u8]) -> Value {
    let mut without_repositories = declaration.cloned().unwrap_or(Value::Null);
    if let Value::Object(map) = &mut without_repositories {
        map.shift_remove("repositories");
    }
    let mut map = Map::new();
    map.insert("declaration".into(), without_repositories);
    map.insert(
        "placement".into(),
        Value::String(sha256_hex(placement_bytes)),
    );
    Value::Object(map)
}

/// `declared`: the repository's own entry as a value (`null` if undeclared).
pub fn declared_value(declaration: Option<&Value>, name: &str) -> Value {
    declaration
        .and_then(|d| d.get("repositories"))
        .and_then(|r| r.get(name))
        .cloned()
        .unwrap_or(Value::Null)
}

/// One stored digest entry.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEntry {
    pub digest: String,
    pub at: f64,
}

/// The digests state file: `{"format":1,"entries":{...}}`. Unreadable,
/// missing or another format means no state (a full walk).
pub fn load_digests(path: &Path) -> BTreeMap<String, StoredEntry> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return BTreeMap::new();
    };
    if value.get("format").and_then(Value::as_i64) != Some(1) {
        return BTreeMap::new();
    }
    let Some(entries) = value.get("entries").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (name, entry) in entries {
        let (Some(digest), Some(at)) = (
            entry.get("digest").and_then(Value::as_str),
            entry.get("at").and_then(Value::as_f64),
        ) else {
            continue;
        };
        out.insert(
            name.clone(),
            StoredEntry {
                digest: digest.to_owned(),
                at,
            },
        );
    }
    out
}

/// Write the state file atomically (a temporary file in the same directory,
/// then a rename). On error the previous file is left alone.
pub fn save_digests(path: &Path, entries: &BTreeMap<String, StoredEntry>) -> std::io::Result<()> {
    let mut map = Map::new();
    for (name, entry) in entries {
        let mut item = Map::new();
        item.insert("digest".into(), Value::String(entry.digest.clone()));
        item.insert(
            "at".into(),
            serde_json::Number::from_f64(entry.at).map_or(Value::Null, Value::Number),
        );
        map.insert(name.clone(), Value::Object(item));
    }
    let mut root = Map::new();
    root.insert("format".into(), Value::from(1));
    root.insert("entries".into(), Value::Object(map));
    let text = serde_json::to_string(&Value::Object(root)).unwrap_or_default();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let temporary = path.with_extension("digests.tmp");
    std::fs::write(&temporary, format!("{text}\n"))?;
    std::fs::rename(&temporary, path)
}

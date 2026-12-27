//! The `check` mode: the visibility-parity gate (M15).
//!
//! The gate reads the ccid policy selections (`--settings`), agrees them with the declaration before any live read
//! ([`policy_entries`]: the primary migration is ready, the policy's visibility and sensitivity are what the
//! declaration states, and every forge and endpoint is a reviewed one), and then reads the live visibility of every
//! location: Forgejo through [`cidf::Admin`], GitLab and Bitbucket through the plain HTTP client of `cidf` — GitLab
//! anonymously and by `git ls-remote` over the repository key when `--ssh-dir` is given, otherwise through its API
//! with a token; Bitbucket through its API with the repository token (`bitbucket-<owner>-<repo>` of `--token-dir`,
//! else `bitbucket`), a 404 there meaning the copy does not exist yet and is reported absent. One JSON line is printed:
//! `{"verified_locations": N, "absent_locations": [...], "state": "visibility-parity"}`. Any refusal is an error and
//! exit 1 (in `main`).
//!
//! The process call (`git ls-remote`) and the token lookup sit behind small traits ([`LsRemote`], [`Tokens`]) so tests
//! inject fakes, as the script's `ssh_visibility` took an `opener` and a `run`.

use crate::declaration::{Declaration, Visibility};
use cidf::http::{Http, Method, Request};
use cidf::url::encode;
use cidf::Admin;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The failure of the gate: the text is the refusal, printed by `main` with exit 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub String);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure(message.into()))
}

/// The tokens of the other forges: one value per forge, for Bitbucket one per repository location
/// (`bitbucket-<owner>-<repo>` of `--token-dir`, else `bitbucket`). Production reads them through
/// [`crate::secrets::token`]; tests inject values.
pub trait Tokens: Send + Sync {
    fn token(&self, forge: &str, repository: Option<&str>) -> Result<String, Failure>;
}

/// The production [`Tokens`]: the files of `--token-dir` or the brain's sops store, one value at a time
/// ([`crate::secrets::token`]), with the Bitbucket file of `owner/repo` preferred when it is there.
pub struct FileTokens {
    secrets: PathBuf,
    token_dir: Option<PathBuf>,
}

impl FileTokens {
    pub fn new(secrets: &Path, token_dir: Option<&Path>) -> Self {
        Self {
            secrets: secrets.to_path_buf(),
            token_dir: token_dir.map(Path::to_path_buf),
        }
    }

    /// The token `name` of `--token-dir` (or of sops): one value, never printed.
    fn one(&self, _forge: &str, name: &str) -> Result<String, Failure> {
        crate::secrets::token(&self.secrets, self.token_dir.as_deref(), name)
            .map(|t| t.expose().to_owned())
            .map_err(Failure)
    }
}

impl Tokens for FileTokens {
    fn token(&self, forge: &str, repository: Option<&str>) -> Result<String, Failure> {
        let name = match (forge, repository, &self.token_dir) {
            ("bitbucket", Some(repo), Some(dir)) => {
                let candidate = format!("bitbucket-{}", repo.replace('/', "-"));
                if dir.join(&candidate).is_file() {
                    candidate
                } else {
                    forge.to_owned()
                }
            }
            _ => forge.to_owned(),
        };
        self.one(&name, &name)
    }
}

/// `git ls-remote` over the repository key of `ssh_dir`: whether it reaches the repository. Production shells out
/// ([`GitLsRemote`]); tests inject the exit code.
pub trait LsRemote: Send + Sync {
    fn reaches(&self, kind: &str, path: &str, ssh_dir: &Path) -> bool;
}

/// The production [`LsRemote`]: `git ls-remote` with `GIT_SSH_COMMAND` pointing at `<ssh-dir>/<kind>` and
/// `<ssh-dir>/known_hosts`, no terminal prompt, stdin closed, a 90 second limit.
pub struct GitLsRemote;

/// One shell word: single-quoted, a `'` inside written `'\''` (close, escape, reopen), so a path with spaces or
/// quotes stays one word when the shell parses `GIT_SSH_COMMAND`.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// The `GIT_SSH_COMMAND` of the production `git ls-remote`: the key of the kind in the directory, identities only,
/// no prompt, strict host checking against the directory's `known_hosts`. The key path and the known-hosts path are
/// single-quoted, as git parses this command with a shell.
fn ssh_command(kind: &str, ssh_dir: &Path) -> String {
    [
        "ssh".to_owned(),
        "-i".to_owned(),
        shell_quote(&ssh_dir.join(kind).display().to_string()),
        "-o".to_owned(),
        "IdentitiesOnly=yes".to_owned(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        "-o".to_owned(),
        format!(
            "UserKnownHostsFile={}",
            shell_quote(&ssh_dir.join("known_hosts").display().to_string())
        ),
        // ssh itself ends a dead connection (the values of cfrgp::native::SSH_KEEPALIVE, a crate this one does not need)
        "-o".to_owned(),
        "ServerAliveInterval=30".to_owned(),
        "-o".to_owned(),
        "ServerAliveCountMax=4".to_owned(),
    ]
    .join(" ")
}

impl LsRemote for GitLsRemote {
    fn reaches(&self, kind: &str, path: &str, ssh_dir: &Path) -> bool {
        let remote = ssh_remote(kind, path);
        let ssh = ssh_command(kind, ssh_dir);
        let environment: Vec<(String, String)> = std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .chain([
                ("GIT_SSH_COMMAND".to_owned(), ssh),
                ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
            ])
            .collect();
        let mut command = Command::new("git");
        command
            .args(["ls-remote", &remote])
            .env_clear()
            .envs(environment)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match command.spawn() {
            Err(_) => false,
            Ok(mut child) => {
                // 90 seconds, as the script's subprocess timeout.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => return status.success(),
                        Ok(None) => {
                            if std::time::Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                return false;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                        Err(_) => return false,
                    }
                }
            }
        }
    }
}

/// The SSH remote of a location, as the script names it.
fn ssh_remote(kind: &str, path: &str) -> String {
    match kind {
        "bitbucket" => format!("git@ssh.bitbucket.org:{path}.git"),
        _ => format!("git@gitlab.com:{path}.git"),
    }
}

/// The anonymous API base of a forge kind's visibility read (the script's `ANONYMOUS_API`).
fn anonymous_api(kind: &str) -> &'static str {
    match kind {
        "bitbucket" => "https://api.bitbucket.org/2.0/repositories/",
        _ => "https://gitlab.com/api/v4/projects/",
    }
}

/// One selection of `--settings`: a policy file and the repositories of it to check.
#[derive(Debug, Clone, Deserialize)]
pub struct Selection {
    pub policy: PathBuf,
    pub repositories: Vec<String>,
}

/// The ccid policy (`ccid.toml` as JSON): the forges, the CI derivations and the repositories with their locations.
#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub forges: std::collections::BTreeMap<String, PolicyForge>,
    pub ci: std::collections::BTreeMap<String, PolicyCi>,
    pub repositories: std::collections::BTreeMap<String, PolicyRepository>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyForge {
    pub kind: String,
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyCi {
    pub forge: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyRepository {
    pub ci: String,
    pub visibility: String,
    pub sensitive: bool,
    pub locations: indexmap::IndexMap<String, String>,
}

/// A location to verify: the kind of its forge, its path there, and the visibility the declaration states for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: String,
    pub path: String,
    pub expected: Visibility,
}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (
            self.kind.as_str(),
            self.path.as_str(),
            self.expected.as_str(),
        )
            .cmp(&(
                other.kind.as_str(),
                other.path.as_str(),
                other.expected.as_str(),
            ))
    }
}

/// The reviewed endpoints of each forge kind (the script's table in `policy_entries`).
fn expected_urls(kind: &str) -> &'static [&'static str] {
    match kind {
        "forgejo" => &["https://forge.corbet.ch", "https://git.corbet.ch"],
        "gitlab" => &["https://gitlab.com"],
        _ => &["https://bitbucket.org"],
    }
}

/// Check the ccid policy against the declaration before any network traffic: the primary migration is ready, the
/// policy's visibility and sensitivity are the declaration's, and every forge in a location is reviewed (kind and
/// endpoint). Returns one entry per location, in the order the policy lists them.
pub fn policy_entries(
    declaration: &Declaration,
    policy: &Policy,
    selected: &[String],
) -> Result<Vec<Entry>, Failure> {
    let mut result = Vec::new();
    for name in selected {
        let Some(repo) = policy.repositories.get(name) else {
            return fail(format!("The policy does not know the repository: {name}"));
        };
        let Some(ci) = policy.ci.get(&repo.ci) else {
            return fail(format!(
                "The policy does not know the CI of the repository: {name}"
            ));
        };
        let Some(primary) = policy.forges.get(&ci.forge) else {
            return fail(format!(
                "The policy does not know the primary forge of the repository: {name}"
            ));
        };
        if primary.kind != "forgejo" {
            return Err(Failure(format!("Primary migration not ready: {name}")));
        }
        let Some(identity) = repo.locations.get(&ci.forge) else {
            return fail(format!(
                "The policy has no primary location for the repository: {name}"
            ));
        };
        let declared = declaration
            .repositories
            .get(identity)
            .map(|r| r.visibility)
            .unwrap_or(Visibility::Private);
        let policy_visibility = match repo.visibility.as_str() {
            "private" => Visibility::Private,
            "public" => Visibility::Public,
            other => {
                return Err(Failure(format!(
                    "Sync policy differs from the declaration: {name} ({other} is not a visibility)"
                )))
            }
        };
        if policy_visibility != declared || repo.sensitive != (declared == Visibility::Private) {
            return Err(Failure(format!(
                "Sync policy differs from the declaration: {name}"
            )));
        }
        for (forge, path) in &repo.locations {
            let Some(policy_forge) = policy.forges.get(forge) else {
                return fail(format!("The policy does not know the forge: {forge}"));
            };
            let kind = policy_forge.kind.as_str();
            if !matches!(kind, "forgejo" | "gitlab" | "bitbucket") {
                return Err(Failure(format!(
                    "Unreviewed/frozen forge in write policy: {forge}"
                )));
            }
            if !expected_urls(kind).contains(&policy_forge.url.trim_end_matches('/')) {
                return Err(Failure(format!("Unreviewed forge endpoint: {forge}")));
            }
            result.push(Entry {
                kind: kind.to_owned(),
                path: path.clone(),
                expected: declared,
            });
        }
    }
    Ok(result)
}

/// The live visibility of a GitLab or Bitbucket location with no expiring credential: the anonymous API read (public
/// answers 200 and names itself public; anything else answers 401/403/404), then — for a location that is not
/// public — `git ls-remote` over the repository key must reach it, else the refusal. Any other status is an error,
/// never read as private.
pub fn ssh_visibility(
    kind: &str,
    path: &str,
    ssh_dir: &Path,
    http: &dyn Http,
    ls_remote: &dyn LsRemote,
) -> Result<Visibility, Failure> {
    let quoted = if kind == "gitlab" {
        encode(path)
    } else {
        path.to_owned()
    };
    let url = format!("{}{quoted}", anonymous_api(kind));
    let request = Request::new(Method::Get, url)
        .header("Accept", "application/json")
        .header("User-Agent", "corbet-forge-state/1");
    let answer = http
        .send(&request)
        .map_err(|e| Failure(format!("{kind}/{path}: {e}")))?;
    match answer.status {
        401 | 403 | 404 => {}
        200..=299 => {
            let body = answer
                .json()
                .map_err(|e| Failure(format!("{kind}/{path}: {e}")))?;
            // An answer that does not say is no answer: never read as "not public", or the key alone would pass it.
            let public = if kind == "gitlab" {
                body.get("visibility")
                    .and_then(serde_json::Value::as_str)
                    .map(|v| v == "public")
                    .ok_or("visibility")
            } else {
                body.get("is_private")
                    .and_then(serde_json::Value::as_bool)
                    .map(|private| !private)
                    .ok_or("is_private")
            }
            .map_err(|field| Failure(format!("{kind}/{path}: no {field} in the answer")))?;
            if public {
                return Ok(Visibility::Public);
            }
        }
        status => {
            return Err(Failure(format!(
                "{kind}/{path}: the forge answered {status}: {}",
                answer.excerpt()
            )))
        }
    }
    if ls_remote.reaches(kind, path, ssh_dir) {
        Ok(Visibility::Private)
    } else {
        Err(Failure(format!(
            "Not public and not reachable with the repository key: {kind}/{path}"
        )))
    }
}

/// Read the live visibility of one non-Forgejo location through its API with a token: GitLab by `visibility`,
/// Bitbucket by `is_private`. A Bitbucket 404 is `Ok(None)`: the copy does not exist yet. Any other status is an
/// error carrying the forge's answer.
fn api_visibility(
    kind: &str,
    path: &str,
    http: &dyn Http,
    tokens: &dyn Tokens,
) -> Result<Option<Visibility>, Failure> {
    let (url, forge_name) = match kind {
        "gitlab" => (
            format!("https://gitlab.com/api/v4/projects/{}", encode(path)),
            "gitlab",
        ),
        _ => (
            format!("https://api.bitbucket.org/2.0/repositories/{path}"),
            "bitbucket",
        ),
    };
    let token = tokens.token(forge_name, Some(path))?;
    let request = if kind == "gitlab" {
        Request::new(Method::Get, url)
            .header("Accept", "application/json")
            .header("User-Agent", "corbet-forge-state/1")
            .header("PRIVATE-TOKEN", token)
    } else {
        Request::new(Method::Get, url)
            .header("Accept", "application/json")
            .header("User-Agent", "corbet-forge-state/1")
            .header("Authorization", format!("Bearer {token}"))
    };
    let answer = http
        .send(&request)
        .map_err(|e| Failure(format!("{kind}/{path}: {e}")))?;
    match answer.status {
        200..=299 => {
            let body = answer
                .json()
                .map_err(|e| Failure(format!("{kind}/{path}: {e}")))?;
            let actual = if kind == "gitlab" {
                match body.get("visibility").and_then(serde_json::Value::as_str) {
                    Some("public") => Visibility::Public,
                    Some("private") => Visibility::Private,
                    Some(other) => {
                        return Err(Failure(format!(
                            "{kind}/{path}: a visibility that is not private or public: {other}"
                        )))
                    }
                    None => {
                        return Err(Failure(format!(
                            "{kind}/{path}: no visibility in the answer"
                        )))
                    }
                }
            } else {
                match body.get("is_private").and_then(serde_json::Value::as_bool) {
                    Some(true) => Visibility::Private,
                    Some(false) => Visibility::Public,
                    None => {
                        return Err(Failure(format!(
                            "{kind}/{path}: no is_private in the answer"
                        )))
                    }
                }
            };
            Ok(Some(actual))
        }
        404 if kind == "bitbucket" => Ok(None),
        status => Err(Failure(format!(
            "{kind}/{path}: the forge answered {status}: {}",
            answer.excerpt()
        ))),
    }
}

/// The gate: agree every selection with the declaration, then read every location live and compare. Returns the
/// number of verified locations and the absent ones (`kind/path`, sorted); the caller prints the one line. The check
/// does not use the walk: one read per location, in sorted order.
pub fn check(
    declaration: &Declaration,
    admin: &Admin,
    http: &dyn Http,
    tokens: &dyn Tokens,
    ls_remote: &dyn LsRemote,
    selections: &[Selection],
    ssh_dir: Option<&Path>,
) -> Result<(usize, Vec<String>), Failure> {
    let mut entries: BTreeSet<Entry> = BTreeSet::new();
    for selection in selections {
        let text = std::fs::read_to_string(&selection.policy).map_err(|e| {
            Failure(format!(
                "The policy {} cannot be read: {e}",
                selection.policy.display()
            ))
        })?;
        let policy: Policy = serde_json::from_str(&text).map_err(|e| {
            Failure(format!(
                "The policy {} cannot be read: {e}",
                selection.policy.display()
            ))
        })?;
        for entry in policy_entries(declaration, &policy, &selection.repositories)? {
            entries.insert(entry);
        }
    }
    let mut absent: Vec<String> = Vec::new();
    for entry in &entries {
        let actual = match entry.kind.as_str() {
            "forgejo" => {
                let id = crate::plan::repo_id_pub(&entry.path).map_err(|e| Failure(e.0.clone()))?;
                let Some(view) = admin
                    .repository_view(&id)
                    .map_err(|e| Failure(format!("forgejo/{}: {e}", entry.path)))?
                else {
                    return Err(Failure(format!("Not found on Forgejo: {}", entry.path)));
                };
                let actual = if view.private {
                    Visibility::Private
                } else {
                    Visibility::Public
                };
                // Private archival history in a public identity, and a public source hidden by its organization:
                // refused before the parity comparison, as the script refuses them.
                let forbidden = declaration
                    .repositories
                    .get(&entry.path)
                    .map(|r| r.forbidden())
                    .unwrap_or_default();
                for oid in forbidden {
                    if admin
                        .commit_exists(&id, oid)
                        .map_err(|e| Failure(format!("forgejo/{}: {e}", entry.path)))?
                    {
                        return Err(Failure(format!(
                            "Private archival history found in public identity: {}",
                            entry.path
                        )));
                    }
                }
                let owner = entry.path.split('/').next().unwrap_or_default();
                if actual == Visibility::Public && declaration.organizations.contains_key(owner) {
                    let org = admin
                        .organization(owner)
                        .map_err(|e| Failure(format!("forgejo/{}: {e}", entry.path)))?
                        .ok_or_else(|| {
                            Failure(format!(
                                "Public source hidden by organization: {}",
                                entry.path
                            ))
                        })?;
                    if org.visibility != "public" {
                        return Err(Failure(format!(
                            "Public source hidden by organization: {}",
                            entry.path
                        )));
                    }
                }
                actual
            }
            "gitlab" => {
                if let Some(dir) = ssh_dir {
                    ssh_visibility("gitlab", &entry.path, dir, http, ls_remote)?
                } else {
                    api_visibility("gitlab", &entry.path, http, tokens)?
                        .ok_or_else(|| Failure(format!("Not found on GitLab: {}", entry.path)))?
                }
            }
            _ => match api_visibility("bitbucket", &entry.path, http, tokens)? {
                Some(actual) => actual,
                None => {
                    absent.push(format!("bitbucket/{}", entry.path));
                    continue;
                }
            },
        };
        if actual != entry.expected {
            return Err(Failure(format!(
                "Live visibility differs from the declaration: {}/{}",
                entry.kind, entry.path
            )));
        }
    }
    absent.sort();
    Ok((entries.len() - absent.len(), absent))
}

/// The one line of a successful gate, in the script's field order.
pub fn line(verified: usize, absent: &[String]) -> String {
    crate::report::dumps(&serde_json::Value::Object(crate::obj! {
        "verified_locations" => verified,
        "absent_locations" => absent,
        "state" => "visibility-parity"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declaration::Declaration;
    use crate::tests::{declaration as policy_declaration, forge, parse, repo};
    use cidf::http::{Method, Request, Response};
    use cidf::testing::FakeForgejo;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    fn policy_value() -> Value {
        json!({"forges": {"primary": {"kind": "forgejo", "url": "https://forge.corbet.ch"},
                          "secondary": {"kind": "gitlab", "url": "https://gitlab.com"}},
               "ci": {"crow": {"forge": "primary"}},
               "repositories": {"example": {"ci": "crow", "visibility": "public", "sensitive": false,
                   "locations": {"primary": "team/public", "secondary": "team/public"}}}})
    }

    fn policy_of(value: &Value) -> Policy {
        serde_json::from_value(value.clone()).unwrap()
    }

    fn decl(value: &Value) -> Declaration {
        parse(value).unwrap()
    }

    // ------------------------------------------------------------------------------------------------ Gate

    #[test]
    fn gate_policy_must_match_the_declaration() {
        let d = decl(&policy_declaration());
        let entries = policy_entries(&d, &policy_of(&policy_value()), &["example".into()]).unwrap();
        assert_eq!(
            entries,
            [
                Entry {
                    kind: "forgejo".into(),
                    path: "team/public".into(),
                    expected: Visibility::Public
                },
                Entry {
                    kind: "gitlab".into(),
                    path: "team/public".into(),
                    expected: Visibility::Public
                },
            ]
        );
        for change in [
            json!({"visibility": "private", "sensitive": true}),
            json!({"sensitive": true}),
        ] {
            let mut policy = policy_value();
            for (k, v) in change.as_object().unwrap() {
                policy["repositories"]["example"][k] = v.clone();
            }
            let message = policy_entries(&d, &policy_of(&policy), &["example".into()]).unwrap_err();
            assert!(message.0.contains("differs"), "{message}");
        }
        let mut policy = policy_value();
        policy["repositories"]["example"]["locations"]["primary"] = json!("team/undeclared");
        let message = policy_entries(&d, &policy_of(&policy), &["example".into()]).unwrap_err();
        assert!(
            message.0.contains("differs"),
            "undeclared is private: {message}"
        );
        for (field, value) in [("kind", "github"), ("url", "https://gitlab.com.evil")] {
            let mut policy = policy_value();
            policy["forges"]["secondary"][field] = json!(value);
            assert!(
                policy_entries(&d, &policy_of(&policy), &["example".into()]).is_err(),
                "{field}"
            );
        }
        // the exact refusals, in the script's words
        let mut policy = policy_value();
        policy["forges"]["secondary"]["kind"] = json!("github");
        assert_eq!(
            policy_entries(&d, &policy_of(&policy), &["example".into()])
                .unwrap_err()
                .0,
            "Unreviewed/frozen forge in write policy: secondary"
        );
        let mut policy = policy_value();
        policy["forges"]["secondary"]["url"] = json!("https://gitlab.com.evil");
        assert_eq!(
            policy_entries(&d, &policy_of(&policy), &["example".into()])
                .unwrap_err()
                .0,
            "Unreviewed forge endpoint: secondary"
        );
        let mut policy = policy_value();
        policy["forges"]["primary"]["kind"] = json!("gitlab");
        assert_eq!(
            policy_entries(&d, &policy_of(&policy), &["example".into()])
                .unwrap_err()
                .0,
            "Primary migration not ready: example"
        );
    }

    /// The HTTP of the gate tests: GitLab answers its visibility, Bitbucket its `is_private`, everything through the
    /// fake's recorder (a request to an unknown URL is a transport error, never a pass by accident).
    struct GateHttp {
        gitlab: Result<Value, u16>,
        bitbucket: Result<Value, u16>,
        seen: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl GateHttp {
        fn new(gitlab: Value, bitbucket: Value) -> Self {
            Self {
                gitlab: Ok(gitlab),
                bitbucket: Ok(bitbucket),
                seen: Arc::new(Mutex::new(Vec::new())),
            }
        }
        #[allow(dead_code)]
        fn failing(code: u16) -> Self {
            Self {
                gitlab: Ok(json!({"visibility": "public"})),
                bitbucket: Err(code),
                seen: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Http for GateHttp {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            self.seen
                .lock()
                .unwrap()
                .push((request.method.as_str().to_owned(), request.url.clone()));
            let route = |result: &Result<Value, u16>| match result {
                Ok(body) => Response {
                    status: 200,
                    headers: vec![],
                    body: body.to_string().into_bytes(),
                    url: request.url.clone(),
                },
                Err(status) => Response {
                    status: *status,
                    headers: vec![],
                    body: b"{}".to_vec(),
                    url: request.url.clone(),
                },
            };
            if request.url.contains("gitlab") {
                Ok(route(&self.gitlab))
            } else {
                Ok(route(&self.bitbucket))
            }
        }
    }

    type TokenCalls = Arc<Mutex<Vec<(String, Option<String>)>>>;
    type SeenRequests = Arc<Mutex<Vec<(String, String)>>>;
    type GateResult = Result<(usize, Vec<String>), Failure>;

    struct FakeTokens {
        calls: TokenCalls,
        values: std::collections::BTreeMap<String, String>,
    }

    impl FakeTokens {
        fn one(value: &str) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                values: [
                    ("gitlab".into(), value.into()),
                    ("bitbucket".into(), value.into()),
                ]
                .into_iter()
                .collect(),
            }
        }
    }

    impl Tokens for FakeTokens {
        fn token(&self, forge: &str, repository: Option<&str>) -> Result<String, Failure> {
            self.calls
                .lock()
                .unwrap()
                .push((forge.to_owned(), repository.map(str::to_owned)));
            let key = match (forge, repository) {
                ("bitbucket", Some(repo)) => format!("bitbucket-{}", repo.replace('/', "-")),
                _ => forge.to_owned(),
            };
            let value = self
                .values
                .get(&key)
                .or_else(|| self.values.get(forge))
                .cloned()
                .ok_or_else(|| Failure(format!("The {forge} token cannot be read: absent")))?;
            Ok(value)
        }
    }

    struct NoLsRemote;

    impl LsRemote for NoLsRemote {
        fn reaches(&self, _kind: &str, _path: &str, _ssh_dir: &Path) -> bool {
            false
        }
    }

    fn gate_harness(
        decl_value: &Value,
        mutate: impl Fn(&mut Value),
        gitlab: Value,
        bitbucket: Value,
    ) -> (GateResult, Arc<FakeForgejo>, SeenRequests) {
        let (fake, admin) = forge();
        // the gate reads the declaration's public repo as public on Forgejo and the org public (as in forge())
        repo(&fake, "team/public", false, json!({}));
        repo(&fake, "team/deploy", true, json!({}));
        let mut d = decl_value.clone();
        mutate(&mut d);
        let d = decl(&d);
        let http = Arc::new(GateHttp::new(gitlab, bitbucket));
        let seen = http.seen.clone();
        let tokens = FakeTokens::one("token-for-the-test");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, policy_value().to_string()).unwrap();
        let selections = vec![Selection {
            policy: path.clone(),
            repositories: vec!["example".into()],
        }];
        let result = check(
            &d,
            &admin,
            http.as_ref(),
            &tokens,
            &NoLsRemote,
            &selections,
            None,
        );
        std::mem::forget(dir);
        (result, fake, seen)
    }

    #[test]
    fn gate_live_parity_and_private_history_are_checked_on_every_location() {
        // live visibility differs: GitLab says private (the API read), the declaration says public
        let (result, _, _) = gate_harness(
            &policy_declaration(),
            |_| {},
            json!({"visibility": "private"}),
            json!({"is_private": false}),
        );
        let e = result.unwrap_err();
        assert!(e.0.contains("Live visibility differs"), "{e}");

        // hidden by organization: the Forgejo org is private while the repository is public
        let (fake, admin) = {
            let fake = Arc::new(FakeForgejo::new());
            fake.org("team", 7, "private");
            repo(&fake, "team/public", false, json!({}));
            let admin = cidf::administer(
                cidf::Forge::new(cidf::Kind::Forgejo, FakeForgejo::BASE).unwrap(),
                fake.clone(),
                None,
            );
            (fake, admin)
        };
        let d = decl(&policy_declaration());
        let http = GateHttp::new(
            json!({"visibility": "public"}),
            json!({"is_private": false}),
        );
        let tokens = FakeTokens::one("t");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, policy_value().to_string()).unwrap();
        let e = check(
            &d,
            &admin,
            &http,
            &tokens,
            &NoLsRemote,
            &[Selection {
                policy: path.clone(),
                repositories: vec!["example".into()],
            }],
            None,
        )
        .unwrap_err();
        assert!(
            e.0.contains("hidden by organization"),
            "{e} ({:?})",
            fake.reads()
        );
        let _ = fake;

        // private archival history: a forbidden commit present in the public identity
        let mut decl_value = policy_declaration();
        decl_value["repositories"]["team/public"]["forbidden_commits"] = json!(["a".repeat(40)]);
        let (fake, admin) = forge();
        repo(&fake, "team/public", false, json!({}));
        repo(&fake, "team/deploy", true, json!({}));
        fake.commit("team/public", &"a".repeat(40));
        let d = decl(&decl_value);
        let http = GateHttp::new(
            json!({"visibility": "public"}),
            json!({"is_private": false}),
        );
        let tokens = FakeTokens::one("t");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, policy_value().to_string()).unwrap();
        let e = check(
            &d,
            &admin,
            &http,
            &tokens,
            &NoLsRemote,
            &[Selection {
                policy: path.clone(),
                repositories: vec!["example".into()],
            }],
            None,
        )
        .unwrap_err();
        assert!(e.0.contains("Private archival history"), "{e}");
        assert_eq!(
            e.0,
            "Private archival history found in public identity: team/public"
        );
    }

    #[test]
    fn gate_bitbucket_is_checked_through_its_api_with_the_repository_token() {
        let mut policy = policy_value();
        policy["forges"]["mirror"] = json!({"kind": "bitbucket", "url": "https://bitbucket.org"});
        policy["repositories"]["example"]["locations"]["mirror"] = json!("team/public");
        // a token file named for the repository is asked for, and its value is the Bearer credential
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, policy.to_string()).unwrap();
        let (fake, admin) = forge();
        repo(&fake, "team/public", false, json!({}));
        repo(&fake, "team/deploy", true, json!({}));
        let d = decl(&policy_declaration());
        let http = Arc::new(GateHttp::new(
            json!({"visibility": "public"}),
            json!({"is_private": false}),
        ));
        let seen = http.seen.clone();
        let tokens = FakeTokens {
            calls: Arc::new(Mutex::new(Vec::new())),
            values: [
                ("bitbucket-team-public".into(), "repo-token".into()),
                ("gitlab".into(), "gitlab-token".into()),
                ("bitbucket".into(), "workspace-token".into()),
            ]
            .into_iter()
            .collect(),
        };
        let calls = tokens.calls.clone();
        // record the credential header through a wrapping Http
        let recording = Arc::new(Recording(http.clone(), Arc::new(Mutex::new(Vec::new()))));
        let (verified, absent) = check(
            &d,
            &admin,
            recording.as_ref(),
            &tokens,
            &NoLsRemote,
            &[Selection {
                policy: path.clone(),
                repositories: vec!["example".into()],
            }],
            None,
        )
        .unwrap();
        assert_eq!((verified, absent), (3, vec![]));
        // the order in the gate is sorted by (kind, path): bitbucket before gitlab
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            [
                ("bitbucket".to_owned(), Some("team/public".to_owned())),
                ("gitlab".to_owned(), Some("team/public".to_owned())),
            ]
        );
        let headers = recording.1.lock().unwrap().clone();
        assert!(
            headers.iter().any(|(_, h)| h.contains("Bearer repo-token")),
            "{headers:?}"
        );
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(_, u)| u.contains("api.bitbucket.org/2.0/repositories/team/public")),
            "{:?}",
            seen.lock().unwrap()
        );
        assert!(fake.writes().is_empty());
        let _ = dir;
    }

    struct Recording(Arc<GateHttp>, Arc<Mutex<Vec<(String, String)>>>);

    impl Http for Recording {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            self.1.lock().unwrap().push((
                request.method.as_str().to_owned(),
                request
                    .headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
            self.0.send(request)
        }
    }

    #[test]
    fn gate_a_bitbucket_copy_that_does_not_exist_yet_is_absent_not_a_parity_failure() {
        let mut policy = policy_value();
        policy["forges"]["mirror"] = json!({"kind": "bitbucket", "url": "https://bitbucket.org"});
        policy["repositories"]["example"]["locations"]["mirror"] = json!("team/public");
        let run = |bitbucket: Result<Value, u16>| {
            let (fake, admin) = forge();
            repo(&fake, "team/public", false, json!({}));
            repo(&fake, "team/deploy", true, json!({}));
            let d = decl(&policy_declaration());
            let http = GateHttp {
                gitlab: Ok(json!({"visibility": "public"})),
                bitbucket,
                seen: Arc::new(Mutex::new(Vec::new())),
            };
            let tokens = FakeTokens::one("t");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("policy.json");
            std::fs::write(&path, policy.to_string()).unwrap();
            let result = check(
                &d,
                &admin,
                &http,
                &tokens,
                &NoLsRemote,
                &[Selection {
                    policy: path.clone(),
                    repositories: vec!["example".into()],
                }],
                None,
            );
            let _ = fake;
            result
        };
        let (verified, absent) = run(Err(404)).unwrap();
        assert_eq!(absent, ["bitbucket/team/public"]);
        assert_eq!(verified, 2);
        let e = run(Err(403)).unwrap_err();
        assert!(e.0.contains("403"), "{e}");
        let e = run(Ok(json!({"is_private": true}))).unwrap_err();
        assert!(e.0.contains("Live visibility differs"), "{e}");
        assert_eq!(
            line(2, &["bitbucket/team/public".into()]),
            r#"{"verified_locations": 2, "absent_locations": ["bitbucket/team/public"], "state": "visibility-parity"}"#
        );
    }

    // ------------------------------------------------------------------------------------------------ SshVisibility

    /// The anonymous request's answer, as the script's `Opener` gives it: a status, or a JSON body.
    struct Opener(Result<Value, u16>);

    impl Http for Opener {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            assert_eq!(request.method, Method::Get);
            match &self.0 {
                Ok(body) => Ok(Response {
                    status: 200,
                    headers: vec![],
                    body: body.to_string().into_bytes(),
                    url: request.url.clone(),
                }),
                Err(status) => Ok(Response {
                    status: *status,
                    headers: vec![],
                    body: vec![],
                    url: request.url.clone(),
                }),
            }
        }
    }

    struct FakeLsRemote {
        code: i32,
        calls: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    impl FakeLsRemote {
        fn new(code: i32) -> Self {
            Self {
                code,
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl LsRemote for FakeLsRemote {
        fn reaches(&self, kind: &str, path: &str, ssh_dir: &Path) -> bool {
            self.calls.lock().unwrap().push((
                kind.to_owned(),
                path.to_owned(),
                ssh_remote(kind, path),
            ));
            let _ = ssh_dir;
            self.code == 0
        }
    }

    #[test]
    fn ssh_visibility_public_needs_no_key() {
        let ls = FakeLsRemote::new(0);
        assert_eq!(
            ssh_visibility(
                "gitlab",
                "a/b",
                Path::new("/k"),
                &Opener(Ok(json!({"visibility": "public"}))),
                &ls
            )
            .unwrap(),
            Visibility::Public
        );
        assert_eq!(
            ssh_visibility(
                "bitbucket",
                "a/b",
                Path::new("/k"),
                &Opener(Ok(json!({"is_private": false}))),
                &ls
            )
            .unwrap(),
            Visibility::Public
        );
        assert!(
            ls.calls.lock().unwrap().is_empty(),
            "a public location needs no key"
        );
    }

    #[test]
    fn ssh_visibility_denied_is_private_only_when_the_key_reaches_the_repository() {
        let ls = FakeLsRemote::new(0);
        for (kind, answer) in [
            ("gitlab", Err(404)),
            ("bitbucket", Err(403)),
            ("gitlab", Ok(json!({"visibility": "private"}))),
        ] {
            assert_eq!(
                ssh_visibility(kind, "a/b", Path::new("/k"), &Opener(answer), &ls).unwrap(),
                Visibility::Private,
                "{kind}"
            );
        }
        assert_eq!(
            ssh_remote("bitbucket", "a/b"),
            "git@ssh.bitbucket.org:a/b.git"
        );
        assert_eq!(ssh_remote("gitlab", "a/b"), "git@gitlab.com:a/b.git");
        assert_eq!(
            ls.calls.lock().unwrap()[0].2,
            "git@gitlab.com:a/b.git",
            "the first denied read reached for the gitlab remote"
        );
        // the production command's shape: the key of the kind, strict host checking, the known_hosts of the directory
        assert_eq!(
            ssh_command("gitlab", Path::new("/k")),
            "ssh -i '/k/gitlab' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile='/k/known_hosts' -o ServerAliveInterval=30 -o ServerAliveCountMax=4"
        );
        let denied = FakeLsRemote::new(128);
        let e = ssh_visibility("gitlab", "a/b", Path::new("/k"), &Opener(Err(404)), &denied)
            .unwrap_err();
        assert!(e.0.contains("not reachable"), "{e}");
        assert_eq!(
            e.0,
            "Not public and not reachable with the repository key: gitlab/a/b"
        );
    }

    #[test]
    fn the_production_ssh_command_quotes_the_key_and_known_hosts_paths() {
        // a directory with a space and a single quote in its name: git parses `GIT_SSH_COMMAND` with a shell, so
        // both paths stay one word each (a `'` written `'\\''`); the options are unchanged.
        assert_eq!(
            ssh_command("gitlab", Path::new("/tmp/my keys' dir")),
            r"ssh -i '/tmp/my keys'\'' dir/gitlab' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile='/tmp/my keys'\'' dir/known_hosts' -o ServerAliveInterval=30 -o ServerAliveCountMax=4"
        );
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }

    #[test]
    fn ssh_visibility_other_errors_are_not_read_as_private() {
        let ls = FakeLsRemote::new(0);
        let e =
            ssh_visibility("gitlab", "a/b", Path::new("/k"), &Opener(Err(500)), &ls).unwrap_err();
        assert!(e.0.contains("500"), "{e}");
        assert!(
            ls.calls.lock().unwrap().is_empty(),
            "no key is offered on a forge error"
        );
    }

    #[test]
    fn an_anonymous_answer_that_does_not_say_is_a_failure() {
        let ls = FakeLsRemote::new(0);
        for kind in ["gitlab", "bitbucket"] {
            for body in [json!({}), json!([]), json!({"message": "x"})] {
                let e =
                    ssh_visibility(kind, "a/b", Path::new("/k"), &Opener(Ok(body.clone())), &ls)
                        .unwrap_err();
                assert!(e.0.contains("in the answer"), "{kind} {body}: {e}");
            }
        }
        assert!(
            ls.calls.lock().unwrap().is_empty(),
            "half an answer never reaches the key"
        );
    }

    #[test]
    fn file_tokens_prefer_the_repository_file_of_bitbucket() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("bitbucket-team-public"),
            "repository-token\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("bitbucket"), "workspace-token\n").unwrap();
        std::fs::write(dir.path().join("gitlab"), "gitlab-token\n").unwrap();
        let tokens = FileTokens::new(Path::new("/nonexistent"), Some(dir.path()));
        assert_eq!(
            tokens.token("bitbucket", Some("team/public")).unwrap(),
            "repository-token"
        );
        assert_eq!(tokens.token("bitbucket", None).unwrap(), "workspace-token");
        assert_eq!(tokens.token("gitlab", None).unwrap(), "gitlab-token");
        // without the per-repository file the workspace token is the fallback
        std::fs::write(dir.path().join("bitbucket-team-other"), "other\n").unwrap();
        assert_eq!(
            tokens.token("bitbucket", Some("team/absent")).unwrap(),
            "workspace-token"
        );
    }
}

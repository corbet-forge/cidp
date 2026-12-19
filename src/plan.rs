//! The plan: what a run would change and what differs from the declaration and is only reported (drift), for the
//! organizations and the repositories, read from the forge with GET requests only. Every report line is the one the
//! script this program replaces writes (`scripts/forge-state.py` `Reconciler.repositories`), in the same order.
//!
//! One branch-protection step is here: the derived correction of an EXISTING rule's required status checks.
//!
//! Not yet here (later slices): the repositories' hooks, deploy keys and declared branch protections, the teams, the
//! organization Actions secrets, the system hooks and the OAuth2 applications.
use crate::declaration::{Declaration, Visibility};
use crate::derive::rendered_pr_contexts;
use crate::obj;
use crate::report::Report;
use cidf::{
    Admin, Contents, Editor, EntryKind, NewRepository, OrganizationEdit, PageRequest, Probe,
    RepoId, RepositoryEdit, RepositoryView, StatusChecksEdit,
};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// A failure of a run: the forge's answer, or a declaration the forge no longer matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub String);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Failure {
    /// A write the forge answered and then did not show when read back.
    fn not_converged(what: &str, name: &str) -> Self {
        Failure(format!("{what} did not converge: {name}"))
    }
}

impl From<cidf::Error> for Failure {
    fn from(error: cidf::Error) -> Self {
        Failure(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

/// Requests the derivation of CI may make in one run (two per repository, paced: a unit's limit is 600 s).
pub const CI_PROBE_BUDGET: u32 = 160;
/// How long a cached answer is trusted even if the repository's `updated_at` did not move.
pub const CI_PROBE_TTL: f64 = 6.0 * 3600.0;
/// Requests per run for reading the rendered workflows of the repositories whose protection is derived (one listing and
/// one read per workflow file, cached like the CI probe).
pub const PROTECTION_PROBE_BUDGET: u32 = 400;
/// A repository "holds code" when its root carries one of these build manifests; one without a `.ci/ccid.toml` runs no
/// build job (`ci-missing`).
const CODE_MANIFESTS: [&str; 5] = [
    "Cargo.toml",
    "flake.nix",
    "pyproject.toml",
    "package.json",
    "go.mod",
];

/// One difference that is reported and never corrected.
#[derive(Debug, Clone, PartialEq)]
pub struct Drift {
    pub kind: String,
    pub fields: Map<String, Value>,
}

/// What the derivation of one repository's CI found: `.ci/ccid.toml`, the rendered workflow, the requests it took, and
/// whether the repository holds code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CiState {
    ccid: bool,
    workflows: bool,
    requests: u32,
    code: bool,
}

/// The cached answer for one repository (`ci-probes.json` of the state directory).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cached {
    at: Option<String>,
    time: f64,
    ccid: bool,
    workflows: bool,
    /// Absent in an entry written before it existed: probed again.
    #[serde(default)]
    code: Option<bool>,
}

/// The cached contexts of one repository's rendered workflows (`pr:<id>` in `ci-probes.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedContexts {
    at: Option<String>,
    time: f64,
    contexts: Vec<String>,
    notes: Vec<String>,
}

/// An entry of the probe cache: the file holds both kinds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Probed {
    Contexts(CachedContexts),
    Ci(Cached),
}

pub struct Options {
    /// `owner/repo`, lower case: someone else's projects on this forge (their Actions switch is not ours).
    pub contributed: Vec<String>,
    pub state_dir: Option<PathBuf>,
    /// Seconds since the Unix epoch.
    pub now: Box<dyn Fn() -> f64 + Send>,
    pub budget: u32,
    /// Requests for reading rendered workflows in one run.
    pub protection_budget: u32,
}

impl Options {
    pub fn new(contributed: &[String], state_dir: Option<PathBuf>) -> Self {
        Self {
            contributed: contributed.to_vec(),
            state_dir,
            now: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0.0, |d| d.as_secs_f64())
            }),
            budget: CI_PROBE_BUDGET,
            protection_budget: PROTECTION_PROBE_BUDGET,
        }
    }
}

/// The plan of a declaration, or its application. A planner built with [`Planner::new`] holds no [`Editor`]: it has
/// nothing to write with. One built with [`Planner::with_editor`] (apply mode, built on purpose) writes what the plan
/// reports, each write read back.
pub struct Planner<'a> {
    declaration: &'a Declaration,
    admin: &'a Admin,
    editor: Option<&'a Editor>,
    report: Report,
    contributed: HashSet<String>,
    state_dir: Option<PathBuf>,
    now: Box<dyn Fn() -> f64 + Send>,
    budget: u32,
    protection_budget: u32,
    probes: BTreeMap<String, Probed>,
    /// True exactly when an editor is held; the report lines carry it.
    apply: bool,
    pub changes: u32,
    pub drift: Vec<Drift>,
}

fn all<T>(mut fetch: impl FnMut(PageRequest) -> cidf::Result<cidf::Page<T>>) -> Result<Vec<T>> {
    let mut items = Vec::new();
    let mut asked = Some(PageRequest::first(50));
    while let Some(page) = asked {
        let got = fetch(page)?;
        items.extend(got.items);
        asked = got.next;
    }
    Ok(items)
}

fn repo_id(name: &str) -> Result<RepoId> {
    RepoId::parse(name).map_err(|e| Failure(e.to_string()))
}

/// What the forge states for a setting the declaration may name; `None` when it states nothing.
fn live_setting(view: &RepositoryView, key: &str) -> Option<Value> {
    let flag = |v: Option<bool>| v.map(Value::Bool);
    let text = |v: &Option<String>| v.clone().map(Value::String);
    match key {
        "has_wiki" => flag(view.has_wiki),
        "has_issues" => flag(view.has_issues),
        "has_pull_requests" => flag(view.has_pull_requests),
        "has_projects" => flag(view.has_projects),
        "has_releases" => flag(view.has_releases),
        "has_packages" => flag(view.has_packages),
        "has_actions" => flag(view.has_actions),
        "archived" => flag(Some(view.archived)),
        "default_branch" => {
            (!view.default_branch.is_empty()).then(|| Value::String(view.default_branch.clone()))
        }
        "description" => text(&view.description),
        "website" => text(&view.website),
        _ => None,
    }
}

impl<'a> Planner<'a> {
    pub fn new(
        declaration: &'a Declaration,
        admin: &'a Admin,
        report: Report,
        options: Options,
    ) -> Self {
        let mut planner = Self {
            declaration,
            admin,
            editor: None,
            report,
            contributed: options
                .contributed
                .iter()
                .map(|c| c.to_lowercase())
                .collect(),
            state_dir: options.state_dir,
            now: options.now,
            budget: options.budget,
            protection_budget: options.protection_budget,
            probes: BTreeMap::new(),
            apply: false,
            changes: 0,
            drift: Vec::new(),
        };
        planner.probes = planner.load_probes();
        planner
    }

    /// A planner that applies: every change is written through `editor` and read back.
    pub fn with_editor(
        declaration: &'a Declaration,
        admin: &'a Admin,
        editor: &'a Editor,
        report: Report,
        options: Options,
    ) -> Self {
        let mut planner = Self::new(declaration, admin, report, options);
        planner.editor = Some(editor);
        planner.apply = true;
        planner
    }

    fn change(&mut self, mut fields: Map<String, Value>) {
        self.changes += 1;
        fields.insert("applied".into(), json!(self.apply));
        self.report.line(&fields);
    }

    /// Drift: reported, never corrected (that is the operator's decision, not this tool's).
    fn found(&mut self, kind: &str, fields: Map<String, Value>) {
        self.drift.push(Drift {
            kind: kind.to_owned(),
            fields: fields.clone(),
        });
        let mut line = Map::new();
        line.insert("drift".into(), json!(kind));
        line.extend(fields);
        self.report.line(&line);
    }

    /// An absent declared repository whose old name redirects: not created, and counted as drift.
    fn absent_renamed(&mut self, name: &str, target: &str) {
        let refused = format!("renamed to {target}");
        self.drift.push(Drift {
            kind: "renamed".into(),
            fields: obj! {"repository" => name, "refused" => refused},
        });
        self.report
            .line(&obj! {"repository" => name, "state" => "absent", "refused" => refused});
    }

    fn load_probes(&self) -> BTreeMap<String, Probed> {
        self.state_dir
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("ci-probes.json")).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save_probes(&self) {
        let Some(directory) = &self.state_dir else {
            return;
        };
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(directory)?;
            let temporary = directory.join(".ci-probes.json.tmp");
            let text = serde_json::to_string(&self.probes).map_err(std::io::Error::other)?;
            std::fs::write(&temporary, format!("{text}\n"))?;
            std::fs::rename(&temporary, directory.join("ci-probes.json"))
        };
        if let Err(error) = write() {
            eprintln!("cidp: the probe cache could not be saved: {error}");
        }
    }

    /// A repository whose CI is ours to derive: a non-empty, unarchived original of one of our owners (not a fork, a
    /// pull mirror or a contributed project). A listing entry without a default branch is never probed.
    fn first_party(&self, name: &str, repo: &RepositoryView, owners: &HashSet<&str>) -> bool {
        owners.contains(name.split('/').next().unwrap_or_default())
            && !repo.default_branch.is_empty()
            && !repo.empty
            && !repo.archived
            && !repo.fork
            && !repo.mirror
            && !self.contributed.contains(&name.to_lowercase())
    }

    /// `.ci/ccid.toml`, the workflow and the code of the default branch, or `None` when the probe budget of this run is
    /// used up (the repository is looked at by the next run). `holds code` is read only where there is no `ccid.toml`:
    /// one listing of the repository root for a build manifest. Cached by repository id and `updated_at` (a push
    /// changes it) for [`CI_PROBE_TTL`]; an entry written before `code` existed is probed again.
    fn ci_state(
        &mut self,
        name: &str,
        repo: &RepositoryView,
        budget: u32,
    ) -> Result<Option<CiState>> {
        let key = repo.id.map_or_else(|| name.to_owned(), |id| id.to_string());
        if let Some(Probed::Ci(seen)) = self.probes.get(&key) {
            if let Some(code) = seen.code {
                if seen.at == repo.updated_at && (self.now)() - seen.time < CI_PROBE_TTL {
                    return Ok(Some(CiState {
                        ccid: seen.ccid,
                        workflows: seen.workflows,
                        requests: 0,
                        code,
                    }));
                }
            }
        }
        if budget < 2 {
            return Ok(None);
        }
        let id = repo_id(name)?;
        let branch = &repo.default_branch;
        let ccid = self.admin.contents(&id, ".ci/ccid.toml", branch)?.is_some();
        let workflows = ccid
            && self
                .admin
                .contents(&id, ".forgejo/workflows", branch)?
                .is_some_and(|c| !c.is_empty());
        let code = if ccid {
            false
        } else {
            match self.admin.contents(&id, "", branch)? {
                Some(Contents::Dir(entries)) => entries.iter().any(|e| {
                    CODE_MANIFESTS.contains(&e.name.as_str()) && e.kind == EntryKind::File
                }),
                Some(Contents::One(_)) => false,
                None => {
                    return Err(Failure(format!(
                        "the forge answered 404 for the root of {name}"
                    )))
                }
            }
        };
        self.probes.insert(
            key,
            Probed::Ci(Cached {
                at: repo.updated_at.clone(),
                time: (self.now)(),
                ccid,
                workflows,
                code: Some(code),
            }),
        );
        Ok(Some(CiState {
            ccid,
            workflows,
            requests: 2,
            code,
        }))
    }

    /// The forbidden commits that the repository contains (an authenticated 404 is the only proof of absence).
    fn history_present(&self, name: &str, oids: &[String]) -> Result<Vec<String>> {
        let id = repo_id(name)?;
        let mut present = Vec::new();
        for oid in oids {
            if self.admin.commit_exists(&id, oid)? {
                present.push(oid.clone());
            }
        }
        Ok(present)
    }

    /// The plan for the organizations and the repositories. Returns the number of changes and the drift.
    pub fn run(&mut self) -> Result<(u32, Vec<Drift>)> {
        let declaration = self.declaration;
        let (declared_orgs, declared_repos) =
            (&declaration.organizations, &declaration.repositories);
        let personal: HashSet<&str> = declaration
            .personal_namespaces
            .iter()
            .map(String::as_str)
            .collect();
        let live_orgs: BTreeMap<String, cidf::Organization> =
            all(|page| self.admin.organizations(page))?
                .into_iter()
                .map(|o| (o.name.clone(), o))
                .collect();
        let mut repos: BTreeMap<String, RepositoryView> =
            all(|page| self.admin.search_repositories(page))?
                .into_iter()
                .map(|r| (r.full_name.clone(), r))
                .collect();
        for (name, entry) in declared_orgs {
            let Some(live) = live_orgs.get(name) else {
                return Err(Failure(format!(
                    "Declared organization missing on Forgejo: {name}"
                )));
            };
            if i64::try_from(live.id).ok() != Some(entry.id) {
                return Err(Failure(format!("Organization identity changed: {name}")));
            }
        }
        // The description of a declared organization that states one: reconciled. One without it in the declaration is
        // left as it is.
        let mut sorted_orgs: Vec<_> = declared_orgs.iter().collect();
        sorted_orgs.sort_by(|a, b| a.0.cmp(b.0));
        for (name, entry) in sorted_orgs {
            if let Some(description) = &entry.description {
                if live_orgs[name].description != *description {
                    if let Some(editor) = self.editor {
                        self.edit_organization(editor, name, description)?;
                    }
                    self.change(obj! {"organization" => name, "change" => "description", "to" => description});
                }
            }
        }
        for (name, entry) in declared_repos {
            if repos.contains_key(name) {
                continue;
            }
            if entry.create != Some(true) {
                self.report
                    .line(&obj! {"repository" => name, "state" => "absent"});
                continue;
            }
            match self.admin.probe_repository(&repo_id(name)?)? {
                Probe::Absent => {
                    if let Some(editor) = self.editor {
                        let id = repo_id(name)?;
                        let private = entry.visibility == Visibility::Private;
                        let description = entry
                            .setting("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        editor.create_repository(
                            &id.owner,
                            &NewRepository::new(id.name.as_str(), private, description),
                        )?;
                        let made = self.admin.repository_view(&id)?.ok_or_else(|| {
                            Failure(format!(
                                "the repository {name} is not there after its creation"
                            ))
                        })?;
                        repos.insert(name.clone(), made);
                    }
                    self.change(obj! {"action" => "create", "repository" => name});
                }
                Probe::Moved(location) => {
                    self.absent_renamed(name, &location.unwrap_or_default());
                }
                Probe::Found(existing) => {
                    repos.insert(name.clone(), *existing);
                }
            }
        }

        // Visibility: compared and reported. Undeclared organizations and repositories are declared private.
        for (name, org) in &live_orgs {
            let declared = declared_orgs
                .get(name)
                .map_or("private", |o| o.visibility.as_str());
            if org.visibility != declared {
                self.found(
                    "visibility",
                    obj! {"organization" => name, "declared" => declared, "live" => org.visibility},
                );
            }
        }
        for (name, repo) in &repos {
            let owner = name.split('/').next().unwrap_or_default();
            if !live_orgs.contains_key(owner) && !personal.contains(owner) {
                continue; // other users' repositories are not ours to judge
            }
            let declared = declared_repos
                .get(name)
                .map_or("private", |r| r.visibility.as_str());
            let live = if repo.private {
                Visibility::Private.as_str()
            } else {
                Visibility::Public.as_str()
            };
            if live != declared {
                self.found(
                    "visibility",
                    obj! {"repository" => name, "declared" => declared, "live" => live},
                );
            }
            // Forbidden commits: in a public repository private history; in any repository the commits a history
            // rewrite removed, which must never come back through an old clone. Reported as drift on every run.
            let oids = declared_repos.get(name).map_or(&[][..], |r| r.forbidden());
            if !oids.is_empty() {
                let present = self.history_present(name, oids)?;
                if !present.is_empty() {
                    let kind = if live == "public" {
                        "private-history"
                    } else {
                        "forbidden-history"
                    };
                    self.found(kind, obj! {"repository" => name, "commits" => present});
                }
            }
        }

        // CI is derived, not declared: Actions are on exactly where the default branch carries `.ci/ccid.toml`, and the
        // workflow ccid renders from it must be there too. A `settings.has_actions` in the declaration is an exception
        // that wins. An organization declared `"ci": false` (the archive: kept whole, fed into nothing) runs nothing:
        // its repositories are not probed and get Actions off.
        let owners: HashSet<&str> = live_orgs
            .keys()
            .map(String::as_str)
            .chain(personal.iter().copied())
            .collect();
        let mut budget = self.budget;
        let mut derived: BTreeMap<String, CiState> = BTreeMap::new();
        for (name, repo) in &repos {
            // archived ones too: the forge takes the setting on an archived repository, and nothing may run there
            let owner = name.split('/').next().unwrap_or_default();
            if declared_orgs.get(owner).and_then(|o| o.ci) == Some(false) && !repo.mirror {
                derived.insert(
                    name.clone(),
                    CiState {
                        ccid: false,
                        workflows: true,
                        requests: 0,
                        code: false,
                    },
                );
                continue;
            }
            if !self.first_party(name, repo, &owners) {
                continue;
            }
            let Some(state) = self.ci_state(name, repo, budget)? else {
                continue;
            };
            budget -= state.requests;
            derived.insert(name.clone(), state);
        }
        self.save_probes();
        for (name, state) in &derived {
            let entry = declared_repos.get(name);
            let wanted = entry
                .and_then(|r| r.setting("has_actions"))
                .and_then(Value::as_bool)
                .unwrap_or(state.ccid);
            if wanted && state.ccid && !state.workflows {
                self.found("ci-workflow-missing", obj! {"repository" => name});
            }
            // Code and no ccid.toml: nothing builds or tests it. Reported only (the switch is derived, never set by
            // hand); a declared `has_actions` is a stated exception (a hand-written workflow, an archive) and is not
            // reported.
            if state.code && !state.ccid && entry.and_then(|r| r.setting("has_actions")).is_none() {
                self.found("ci-missing", obj! {"repository" => name});
            }
            if entry.is_none() {
                let mut wanted = IndexMap::new();
                wanted.insert("has_actions".to_owned(), Value::Bool(state.ccid));
                self.settings(name, &wanted, &repos[name])?;
            }
        }

        // Settings and topics of the declared repositories that exist.
        let mut sorted_repos: Vec<_> = declared_repos.iter().collect();
        sorted_repos.sort_by(|a, b| a.0.cmp(b.0));
        for (name, entry) in sorted_repos {
            let Some(live) = repos.get(name) else {
                continue;
            };
            let mut wanted: IndexMap<String, Value> = entry.settings.clone().unwrap_or_default();
            if let Some(state) = derived.get(name) {
                wanted
                    .entry("has_actions".to_owned())
                    .or_insert(Value::Bool(state.ccid));
            }
            // `archived`: a repository declared archived is made read-only LAST (after its topics — and, once ported,
            // its hooks, deploy keys and branch protections — are right), and once it is archived on the forge its
            // other state is left alone: Forgejo answers HTTP 423 to every write on an archived repository, so a
            // reconcile that kept writing would fail on it every run. Declared `archived: false` lifts the archive
            // FIRST, so the rest can be written again. The final `{archived: true}` step is compared with the live
            // view of the search listing, stale on purpose, like the script this program replaces.
            let archived = wanted.shift_remove("archived").and_then(|v| v.as_bool());
            if archived == Some(false) {
                let lift: IndexMap<String, Value> =
                    IndexMap::from([("archived".to_owned(), Value::Bool(false))]);
                self.settings(name, &lift, live)?;
            }
            let frozen = archived == Some(true) && live.archived;
            self.settings(name, &wanted, live)?;
            if !frozen {
                if let Some(topics) = &entry.topics {
                    self.topics(name, topics, live)?;
                }
                // hooks, deploy keys and declared branch protections are not ported yet: they go here, between the
                // topics and the archive, once they are.
            }
            if archived == Some(true) {
                let archive: IndexMap<String, Value> =
                    IndexMap::from([("archived".to_owned(), Value::Bool(true))]);
                self.settings(name, &archive, live)?;
            }
        }
        self.derived_protections(&repos, &derived)?;
        self.save_probes();
        self.report.line(
            &obj! {"changes" => self.changes, "drift" => self.drift.len(), "apply" => self.apply},
        );
        Ok((self.changes, self.drift.clone()))
    }

    /// `(contexts, notes)` of the default branch's rendered workflows, or `None` when this run's budget is used up (the
    /// next run reads it). Cached by repository id and `updated_at`.
    fn pr_contexts(
        &mut self,
        name: &str,
        repo: &RepositoryView,
    ) -> Result<Option<(Vec<String>, Vec<String>)>> {
        let key = format!(
            "pr:{}",
            repo.id.map_or_else(|| name.to_owned(), |id| id.to_string())
        );
        if let Some(Probed::Contexts(seen)) = self.probes.get(&key) {
            if seen.at == repo.updated_at && (self.now)() - seen.time < CI_PROBE_TTL {
                return Ok(Some((seen.contexts.clone(), seen.notes.clone())));
            }
        }
        if self.protection_budget < 2 {
            return Ok(None);
        }
        let id = repo_id(name)?;
        let branch = &repo.default_branch;
        let files: Vec<String> = match self.admin.contents(&id, ".forgejo/workflows", branch)? {
            Some(Contents::Dir(entries)) => entries
                .into_iter()
                .map(|e| e.name)
                .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
                .collect(),
            _ => Vec::new(),
        };
        self.protection_budget -= 1;
        if (self.protection_budget as usize) < files.len() {
            return Ok(None);
        }
        self.protection_budget -= u32::try_from(files.len()).unwrap_or(u32::MAX);
        let mut workflows = Vec::new();
        for file in files {
            let path = format!(".forgejo/workflows/{file}");
            let text = self
                .admin
                .file_text(&id, &path, branch)?
                .ok_or_else(|| Failure(format!("the forge answered 404 for {path} of {name}")))?;
            workflows.push((file, text));
        }
        let (contexts, notes) = rendered_pr_contexts(&workflows);
        self.probes.insert(
            key,
            Probed::Contexts(CachedContexts {
                at: repo.updated_at.clone(),
                time: (self.now)(),
                contexts: contexts.clone(),
                notes: notes.clone(),
            }),
        );
        Ok(Some((contexts, notes)))
    }

    /// Derived correction of an EXISTING branch protection: where a first-party repository whose CI is ccid-rendered
    /// already has a rule on its default branch, the rule's required status contexts are brought to exactly the jobs
    /// that always report on a pull request. CORRECTIONS only: no rule is created (a protection would end force pushes
    /// and deletion of main, which nobody gave up) and none is removed; the push fields are never written (the live
    /// `enable_push` is sent back unchanged); a rule that is a declared gate (a merge or push whitelist, protected
    /// files) is left alone; a repository that declares `branch_protections` (its complete list wins) or
    /// `derived_protection: false` is skipped.
    fn derived_protections(
        &mut self,
        repos: &BTreeMap<String, RepositoryView>,
        derived: &BTreeMap<String, CiState>,
    ) -> Result<()> {
        let declared = &self.declaration.repositories;
        for (name, state) in derived {
            let entry = declared.get(name);
            // A repository declared archived is archived by the end of the run's writes, and the forge answers 423 to a
            // protection write on an archived repository: it is left out even while it is not archived yet.
            let skipped = entry.is_some_and(|e| {
                e.branch_protections.is_some()
                    || e.derived_protection == Some(Value::Bool(false))
                    || e.setting("archived") == Some(&Value::Bool(true))
            });
            if !(state.ccid && state.workflows) || skipped {
                continue;
            }
            let Some(repo) = repos.get(name) else {
                continue;
            };
            let Some((contexts, _)) = self.pr_contexts(name, repo)? else {
                continue;
            };
            if contexts.is_empty() {
                continue;
            }
            let id = repo_id(name)?;
            let branch = repo.default_branch.clone();
            // no protection is ever CREATED here: a protected branch refuses force pushes and deletion, and nobody gave
            // that up (the run enforces the jobs itself where there is none)
            let Some(rule) = self
                .admin
                .branch_protections(&id)?
                .into_iter()
                .find(|p| p.rule_name == branch)
            else {
                continue;
            };
            if rule.enable_merge_whitelist
                || rule.enable_push_whitelist
                || !rule.protected_file_patterns.is_empty()
            {
                continue;
            }
            let wanted: std::collections::BTreeSet<&String> = contexts.iter().collect();
            let live: std::collections::BTreeSet<&String> =
                rule.status_check_contexts.iter().collect();
            if rule.enable_status_check == Some(true) && live == wanted {
                continue;
            }
            if let Some(editor) = self.editor {
                // enable_push carries its LIVE value (the forge ignores some fields of a PATCH without it): the push
                // setting is sent back unchanged, never changed.
                editor.edit_status_checks(
                    &id,
                    &branch,
                    &StatusChecksEdit {
                        enable_push: rule.enable_push,
                        enable_status_check: true,
                        status_check_contexts: contexts.clone(),
                    },
                )?;
            }
            let mut was = rule.status_check_contexts.clone();
            was.sort();
            self.change(obj! {
                "repository" => name, "change" => "branch-protection-derived-update", "rule" => branch,
                "push" => "untouched",
                "was" => obj! {"enable_status_check" => rule.enable_status_check, "status_check_contexts" => was},
                "to" => obj! {"enable_status_check" => true, "status_check_contexts" => contexts}
            });
        }
        Ok(())
    }

    /// The edit of the organization's description: its live fields are read and sent back (the forge sets them from the
    /// request whether they are sent or not), and the result is read back.
    fn edit_organization(&self, editor: &Editor, name: &str, description: &str) -> Result<()> {
        let missing = || Failure(format!("Declared organization missing on Forgejo: {name}"));
        let live = self.admin.organization(name)?.ok_or_else(missing)?;
        editor.edit_organization(
            name,
            &OrganizationEdit {
                full_name: live.full_name.clone(),
                website: live.website.clone(),
                location: live.location.clone(),
                description: description.to_owned(),
            },
        )?;
        let actual = self.admin.organization(name)?.ok_or_else(missing)?;
        if actual.description != description
            || actual.full_name != live.full_name
            || actual.website != live.website
            || actual.location != live.location
        {
            return Err(Failure::not_converged("Organization description", name));
        }
        Ok(())
    }

    fn settings(
        &mut self,
        name: &str,
        wanted: &IndexMap<String, Value>,
        live: &RepositoryView,
    ) -> Result<()> {
        let diff: Map<String, Value> = wanted
            .iter()
            .filter(|(key, value)| live_setting(live, key).as_ref() != Some(*value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if diff.is_empty() {
            return Ok(());
        }
        if let Some(editor) = self.editor {
            let id = repo_id(name)?;
            let mut edit = RepositoryEdit::default();
            for (key, value) in &diff {
                edit.set(key, value)?;
            }
            editor.edit_repository(&id, &edit)?;
            let actual = self
                .admin
                .repository_view(&id)?
                .ok_or_else(|| Failure::not_converged("Repository settings", name))?;
            if diff
                .iter()
                .any(|(key, value)| live_setting(&actual, key).as_ref() != Some(value))
            {
                return Err(Failure::not_converged("Repository settings", name));
            }
        }
        self.change(
            obj! {"repository" => name, "change" => "settings", "to" => Value::Object(diff)},
        );
        Ok(())
    }

    /// The repository's COMPLETE topic set (Forgejo replaces it as a whole; order is not significant).
    fn topics(&mut self, name: &str, wanted: &[String], live: &RepositoryView) -> Result<()> {
        let mut current = match &live.topics {
            Some(topics) => topics.clone(),
            None => self.admin.topics(&repo_id(name)?)?,
        };
        let mut wanted = wanted.to_vec();
        current.sort();
        wanted.sort();
        if current == wanted {
            return Ok(());
        }
        if let Some(editor) = self.editor {
            let id = repo_id(name)?;
            editor.set_topics(&id, &wanted)?;
            let mut actual = self.admin.topics(&id)?;
            actual.sort();
            if actual != wanted {
                return Err(Failure::not_converged("Topics", name));
            }
        }
        self.change(obj! {"repository" => name, "change" => "topics", "to" => wanted});
        Ok(())
    }
}

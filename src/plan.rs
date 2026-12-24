//! The plan: what a run would change and what differs from the declaration and is only reported (drift), for the
//! organizations and the repositories, read from the forge with GET requests only. Every report line is the one the
//! script this program replaces writes (`scripts/forge-state.py` `Reconciler.repositories`), in the same order.
//!
//! One branch-protection step is here: the derived correction of an EXISTING rule's required status checks. The
//! declared set of a repository's branch protections is reconciled by `objects.rs`, after its topics.
//! The teams and the organization Actions secrets are `org_objects.rs`; the system hooks and the OAuth2 applications are
//! `global_objects.rs`, run before the repositories.
use crate::declaration::{Declaration, Visibility};
use crate::obj;
use crate::report::Report;
use cidf::{
    Admin, Editor, NewDispatch, NewRepository, OrganizationEdit, PageRequest, Probe, RepoId,
    RepositoryEdit, RepositoryView, StatusChecksEdit,
};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

/// The inputs of one repository's observation (see `observe.rs`): the
/// repository's view, the forbidden commits declared for it, whether its
/// derived protection is skipped by the declaration, the budgets it may
/// spend, the run's clock, and a read-only snapshot of the probe cache.
#[derive(Debug, Clone)]
pub(crate) struct ObservationInputs {
    pub(crate) name: String,
    pub(crate) repo: RepositoryView,
    pub(crate) forbidden: Vec<String>,
    pub(crate) protection_skipped: bool,
    /// Take the CI probe (a first-party repository, as in `run`).
    pub(crate) probe_ci: bool,
    /// The repository's organization is declared `"ci": false` (and it is
    /// not a mirror): the synthetic off state, no reads.
    pub(crate) ci_off_org: bool,
    /// The repository is declared `settings.archived: true` (and it is not
    /// a mirror): the synthetic off state, no reads.
    pub(crate) ci_off_archived: bool,
    pub(crate) ci_budget: u32,
    pub(crate) now: f64,
    pub(crate) probes_snapshot: BTreeMap<String, Probed>,
}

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
    pub(crate) fn not_converged(what: &str, name: &str) -> Self {
        Failure(format!("{what} did not converge: {name}"))
    }
}

impl From<cidf::Error> for Failure {
    fn from(error: cidf::Error) -> Self {
        Failure(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

/// Requests the derivation of CI may make in one run (two per repository).
pub const CI_PROBE_BUDGET: u32 = 160;
/// How long a cached answer is trusted even if the repository's `updated_at` did not move.
pub const CI_PROBE_TTL: f64 = 6.0 * 3600.0;
/// Requests per run for reading the rendered workflows of the repositories whose protection is derived (one listing and
/// one read per workflow file, cached like the CI probe).
pub const PROTECTION_PROBE_BUDGET: u32 = 400;
/// A repository "holds code" when its root carries one of these build manifests; one without a `.ci/ccid.toml` runs no
/// build job (`ci-missing`).
pub(crate) const CODE_MANIFESTS: [&str; 5] = [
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
pub(crate) struct CiState {
    pub(crate) ccid: bool,
    pub(crate) workflows: bool,
    pub(crate) requests: u32,
    pub(crate) code: bool,
}

/// The cached answer for one repository (`ci-probes.json` of the state directory).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Cached {
    pub(crate) at: Option<String>,
    pub(crate) time: f64,
    pub(crate) ccid: bool,
    pub(crate) workflows: bool,
    /// Absent in an entry written before it existed: probed again.
    #[serde(default)]
    pub(crate) code: Option<bool>,
}

/// The cached contexts of one repository's rendered workflows (`pr:<id>` in `ci-probes.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedContexts {
    pub(crate) at: Option<String>,
    pub(crate) time: f64,
    pub(crate) contexts: Vec<String>,
    pub(crate) notes: Vec<String>,
    /// `(file name, reason)` of each rendered workflow that cannot be read. Absent in an entry written before it
    /// existed: read again.
    #[serde(default)]
    pub(crate) unreadable: Option<Vec<(String, String)>>,
}

/// An entry of the probe cache: the file holds both kinds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Probed {
    Contexts(CachedContexts),
    Ci(Cached),
}

/// `--only` name: `owner/repo`, each component like a declaration's name.
///
/// The shape of `validate`'s "Invalid repository name" rule, reused for the
/// command line.
pub fn only_name_ok(text: &str) -> bool {
    fn name_ok(text: &str) -> bool {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    }
    let mut parts = text.splitn(2, '/');
    match (parts.next(), parts.next()) {
        (Some(owner), Some(repo)) => parts.next().is_none() && name_ok(owner) && name_ok(repo),
        _ => false,
    }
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
    /// The digests state file (`--digests`); `None` is a full walk, byte-identical to no walk.
    pub digests_path: Option<PathBuf>,
    /// `--full`: ignore the stored digests (new ones are still written).
    pub full_walk: bool,
    /// The hook and Actions-secret values (`--secret-dir`, sops) and whether a rotation sends them again.
    pub secrets: Option<std::sync::Arc<crate::secrets::Secrets>>,
    pub rotate: bool,
    /// The declaration file's text and the placement file's bytes, for the
    /// digest's `global` and `declared` parts (parsed once more in
    /// `walk.rs` from the same texts `main` read).
    pub declaration_text: Option<String>,
    pub placement_text: Option<String>,
    /// The source value of the digest; `env!("CIDP_SOURCE")` in production,
    /// a parameter a test can pass another one to.
    pub source: Option<String>,
    /// The concurrent observer: when set, the per-repository reads of the
    /// selected repositories run through `observe_all` over this gate;
    /// when unset the serial path reads them (the walk-off behaviour).
    pub observe_concurrently: bool,
    /// `--only`: reconcile only these `owner/repo` (matched by name, any case),
    /// in the order given; `None` is a full run. With it set, the organization
    /// steps, the probe cache and the digests are neither consulted nor written.
    pub only: Option<Vec<String>>,
    /// The repositories the run has not finished yet, readable while it runs: what a run that is cut off did not
    /// reach. A run that ends leaves in it what its budgets did not reach.
    pub unreached: Unreached,
    pub judged: Judged,
}

/// The names of the repositories a run did not reach.
pub type Unreached = Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>;

/// What a run could not judge, shared with the verdict.
#[derive(Clone, Default)]
pub struct Judged {
    /// Repositories the CI probe budget did not reach: their Actions switches were not looked at.
    pub unprobed: Arc<std::sync::atomic::AtomicU32>,
    /// Repositories whose work failed, in the order it did. The others were still done.
    pub failed: Arc<std::sync::Mutex<Vec<String>>>,
}

pub(crate) fn lock<T>(shared: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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
            digests_path: None,
            full_walk: false,
            secrets: None,
            rotate: false,
            declaration_text: None,
            placement_text: None,
            source: None,
            observe_concurrently: false,
            only: None,
            unreached: Unreached::default(),
            judged: Judged::default(),
        }
    }
}

/// The workflow dispatcher of apply: cidf's `Api::dispatch_workflow` over the same guarded transport as the editor.
pub(crate) type Dispatcher<'a> =
    Box<dyn Fn(&RepoId, &NewDispatch) -> std::result::Result<(), cidf::Error> + Send + Sync + 'a>;

/// The plan of a declaration, or its application. A planner built with [`Planner::new`] holds no [`Editor`]: it has
/// nothing to write with. One built with [`Planner::with_editor`] (apply mode, built on purpose) writes what the plan
/// reports, each write read back.
pub struct Planner<'a> {
    pub(crate) declaration: &'a Declaration,
    pub(crate) admin: &'a Admin,
    pub(crate) editor: Option<&'a Editor>,
    /// The workflow dispatcher of apply: the script's `POST .../actions/workflows/ci.yml/dispatches` (cidf's
    /// `Api::dispatch_workflow` over the same guarded transport). A planner built by [`Planner::new`] holds none and
    /// records the would-be dispatch instead, calling nothing.
    pub(crate) dispatcher: Option<Dispatcher<'a>>,
    pub(crate) report: Report,
    contributed: HashSet<String>,
    state_dir: Option<PathBuf>,
    now: Box<dyn Fn() -> f64 + Send>,
    budget: u32,
    protection_budget: u32,
    digests_path: Option<PathBuf>,
    full_walk: bool,
    declaration_text: Option<String>,
    placement_text: Option<String>,
    source: String,
    /// The declaration as JSON and the global part of every digest, built once per run.
    walk_inputs: std::sync::OnceLock<(Option<Value>, Value)>,
    observe_concurrently: bool,
    probes: BTreeMap<String, Probed>,
    /// The observations of this run's selected repositories (filled by the
    /// concurrent observer, or left empty on the serial path).
    observed: BTreeMap<String, crate::observe::Observed>,
    /// Repositories this run wrote to (apply), for the read-back digests.
    pub(crate) written: HashSet<String>,
    /// Repositories this run already dispatched `ci.yml` for (the switch-on event fires at most one dispatch).
    ci_dispatched: HashSet<String>,
    /// Repositories a change line was reported for in this run.
    changed_repos: HashSet<String>,
    /// Repositories this run's budgets did not reach: not recorded.
    budget_stopped: HashSet<String>,
    /// See [`Options::unreached`].
    unreached: Unreached,
    /// See [`Options::judged`].
    judged: Judged,
    /// The first failure of a repository's work: the run fails with it at its end.
    failure: Option<Failure>,
    /// The repositories whose work failed: nothing more is derived for them in this run.
    failed_names: HashSet<String>,
    /// `--only`: the named repositories (lower case), for membership; `None` is a full run.
    only: Option<HashSet<String>>,
    /// `--only`: the named repositories as given, each once, in command-line order,
    /// duplicates removed; absent names are reported in this order.
    only_order: Vec<String>,
    /// The adaptive gate of this run's transport, when the run was built
    /// on one (used by the concurrent observer's dispatcher).
    gate: Option<Arc<crate::adaptive::Adaptive<Arc<dyn cidf::http::Http>>>>,
    /// Builds an `Admin` over the same transport, for the observer's
    /// workers (each worker reads through one).
    admin_maker: Option<Arc<dyn Fn() -> Admin + Send + Sync>>,
    /// True exactly when an editor is held; the report lines carry it.
    pub(crate) apply: bool,
    /// The hook and Actions-secret values, when the run carries them.
    pub(crate) secrets: Option<Arc<crate::secrets::Secrets>>,
    /// Whether a secret that already exists is written again (`--rotate-hook-secrets`).
    pub(crate) rotate: bool,
    pub changes: u32,
    pub drift: Vec<Drift>,
}

pub(crate) fn all_pages<T>(
    mut fetch: impl FnMut(PageRequest) -> cidf::Result<cidf::Page<T>>,
) -> Result<Vec<T>> {
    all(&mut fetch)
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

pub(crate) fn repo_id(name: &str) -> Result<RepoId> {
    RepoId::parse(name).map_err(|e| Failure(e.to_string()))
}

/// The same parse for the observer (`observe.rs`).
pub(crate) fn repo_id_pub(name: &str) -> Result<RepoId> {
    repo_id(name)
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
        let only_order: Vec<String> = options.only.as_deref().map_or_else(Vec::new, |names| {
            let mut seen: HashSet<String> = HashSet::new();
            names
                .iter()
                .filter(|n| seen.insert(n.to_lowercase()))
                .cloned()
                .collect()
        });
        let only: Option<HashSet<String>> = options
            .only
            .as_ref()
            .map(|_| only_order.iter().map(|n| n.to_lowercase()).collect());
        let mut planner = Self {
            declaration,
            admin,
            editor: None,
            dispatcher: None,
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
            digests_path: options.digests_path,
            full_walk: options.full_walk,
            declaration_text: options.declaration_text,
            placement_text: options.placement_text,
            source: options.source.unwrap_or_else(crate::walk::source),
            walk_inputs: std::sync::OnceLock::new(),
            observe_concurrently: options.observe_concurrently,
            only,
            only_order,
            probes: BTreeMap::new(),
            observed: BTreeMap::new(),
            written: HashSet::new(),
            ci_dispatched: HashSet::new(),
            changed_repos: HashSet::new(),
            budget_stopped: HashSet::new(),
            unreached: options.unreached,
            judged: options.judged,
            failure: None,
            failed_names: HashSet::new(),
            gate: None,
            admin_maker: None,
            apply: false,
            secrets: options.secrets.clone(),
            rotate: options.rotate,
            changes: 0,
            drift: Vec::new(),
        };
        planner.probes = planner.load_probes();
        planner
    }

    /// Run the observation of the selected repositories over `gate`
    /// (the adaptive transport of this run), building each worker's
    /// `Admin` through `admin_maker`. Used by `main` in apply/plan when
    /// the walk is on; without it the serial reads of `run` are used.
    pub fn with_gate(
        mut self,
        gate: Arc<crate::adaptive::Adaptive<Arc<dyn cidf::http::Http>>>,
        admin_maker: Arc<dyn Fn() -> Admin + Send + Sync>,
    ) -> Self {
        self.gate = Some(gate);
        self.admin_maker = Some(admin_maker);
        self.observe_concurrently = true;
        self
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

    /// Give this apply planner its workflow dispatcher (built over the same guarded transport as `editor`).
    pub fn with_dispatcher(mut self, dispatcher: Dispatcher<'a>) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }

    pub(crate) fn change(&mut self, mut fields: Map<String, Value>) {
        self.changes += 1;
        if let Some(repo) = fields.get("repository").and_then(Value::as_str) {
            self.changed_repos.insert(repo.to_owned());
        }
        fields.insert("applied".into(), json!(self.apply));
        self.report.line(&fields);
    }

    /// One change line of the global steps, already carrying `applied` (they count it themselves).
    fn record_global(&mut self, fields: Map<String, Value>) {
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

    /// One repository's work: its failure is reported and kept, and does not stop the others.
    pub(crate) fn isolated(&mut self, name: &str, work: impl FnOnce(&mut Self) -> Result<()>) {
        if let Err(error) = work(self) {
            self.repository_failed(name, error);
        }
    }

    fn repository_failed(&mut self, name: &str, error: Failure) {
        let text: String = error.0.chars().take(300).collect();
        self.report
            .line(&obj! {"repository" => name, "failed" => text});
        if self.failed_names.insert(name.to_owned()) {
            lock(&self.judged.failed).push(name.to_owned());
        }
        self.failure.get_or_insert(error);
    }

    fn not_probed(&self) {
        self.judged
            .unprobed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// `--only`: is `name` one of the named repositories (any case)?
    fn only_named(&self, name: &str) -> bool {
        match &self.only {
            None => true,
            Some(set) => set.contains(&name.to_lowercase()),
        }
    }

    /// The walk is on when a digests file is named. Without it (or with
    /// `--full` and no file) the run is today's full walk. With `--only`
    /// no digests are read or written, so the walk is off.
    pub(crate) fn walk_on(&self) -> bool {
        self.only.is_none() && self.digests_path.is_some()
    }

    /// `--only`: is `owner` the owner of a named repository? A named
    /// repository's owner counts as ours for the CI derivation, so the
    /// fresh probe runs.
    fn only_owner(&self, owner: &str) -> bool {
        match &self.only {
            None => false,
            Some(set) => self
                .declaration
                .repositories
                .keys()
                .filter(|n| set.contains(&n.to_lowercase()))
                .any(|n| n.split('/').next().unwrap_or_default() == owner),
        }
    }

    fn digest_of(&self, name: &str, view: &RepositoryView) -> String {
        let (declaration, global) = self.walk_inputs.get_or_init(|| {
            let declaration = self
                .declaration_text
                .as_deref()
                .and_then(crate::walk::declaration_value);
            let global = crate::walk::global_value(
                declaration.as_ref(),
                self.placement_text
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            (declaration, global)
        });
        let declared = crate::walk::declared_value(declaration.as_ref(), name);
        let owner = name.split('/').next().unwrap_or_default();
        let personal_namespace = self
            .declaration
            .personal_namespaces
            .iter()
            .any(|n| n == owner);
        let contributed = self.contributed.contains(&name.to_lowercase());
        crate::walk::digest(
            &self.source,
            global,
            &declared,
            personal_namespace,
            contributed,
            view,
        )
    }

    /// Selection: which repositories get the per-repository reads. Returns
    /// the selected set and the stored entries (empty when the walk is off
    /// or `--full`). Phase 1 has already run for every repository.
    fn select(
        &mut self,
        repos: &BTreeMap<String, RepositoryView>,
    ) -> Result<(HashSet<String>, BTreeMap<String, crate::walk::StoredEntry>)> {
        if !self.walk_on() {
            let selected: HashSet<String> = repos
                .keys()
                .filter(|n| self.only_named(n))
                .cloned()
                .collect();
            return Ok((selected, BTreeMap::new()));
        }
        let stored = if self.full_walk {
            BTreeMap::new()
        } else {
            crate::walk::load_digests(self.digests_path.as_deref().unwrap())
        };
        let now = (self.now)();
        let mut selected = HashSet::new();
        for (name, view) in repos {
            match stored.get(name) {
                None => {
                    selected.insert(name.clone());
                }
                Some(entry) => {
                    if now - entry.at >= CI_PROBE_TTL || entry.digest != self.digest_of(name, view)
                    {
                        selected.insert(name.clone());
                    }
                }
            }
        }
        Ok((selected, stored))
    }

    /// Whether the declaration skips the derived protection of `name`
    /// (its complete list wins, the opt-out, or declared archived).
    fn protection_skipped(&self, name: &str) -> bool {
        let Some(entry) = self.declaration.repositories.get(name) else {
            return false;
        };
        entry.branch_protections.is_some()
            || entry.derived_protection == Some(Value::Bool(false))
            || entry.setting("archived") == Some(&Value::Bool(true))
    }

    /// Observe the selected repositories through `observe_all` over the
    /// adaptive gate of this run's transport. The planner's `Admin` is
    /// rebuilt over the same shared transport the gate wraps (see
    /// `Options::observe_concurrently` and `main::client`): the gate is
    /// the transport itself when the run was built on it, so the
    /// dispatcher waits for a free slot of the same gate reads take.
    fn observe_selected(
        &mut self,
        repos: &BTreeMap<String, RepositoryView>,
        selected: &[String],
        live_orgs: &BTreeMap<String, cidf::Organization>,
    ) -> Result<()> {
        let Some(gate) = self.gate.clone() else {
            return Ok(());
        };
        let Some(admin_maker) = self.admin_maker.clone() else {
            return Ok(());
        };
        // The owners first-party needs are the live organizations plus the
        // personal namespaces, exactly the set the serial reconcile below
        // counts (`run_repositories`): a named repository of a live but
        // undeclared organization is probed here as there.
        let owners: HashSet<&str> = live_orgs
            .keys()
            .map(String::as_str)
            .chain(
                self.declaration
                    .personal_namespaces
                    .iter()
                    .map(String::as_str),
            )
            .collect();
        let mut items = Vec::new();
        let mut ci_left = if self.only.is_some() {
            u32::MAX
        } else {
            self.budget
        };
        for name in selected {
            let repo = &repos[name];
            let owner = name.split('/').next().unwrap_or_default();
            let ci_off_org = self.declaration.organizations.get(owner).and_then(|o| o.ci)
                == Some(false)
                && !repo.mirror;
            let ci_off_archived = self
                .declaration
                .repositories
                .get(name)
                .and_then(|r| r.setting("archived"))
                == Some(&Value::Bool(true))
                && !repo.mirror;
            let probe_ci = !ci_off_org && !ci_off_archived && self.first_party(name, repo, &owners);
            let forbidden = self
                .declaration
                .repositories
                .get(name)
                .map_or_else(Vec::new, |r| r.forbidden().to_vec());
            // Budgets in the given order: once spent, no further repository is
            // admitted (it is not observed, not reconciled for what needed
            // the reads, and not recorded).
            let key = repo.id.map_or_else(|| name.clone(), |id| id.to_string());
            let cached = self.only.is_none()
                && matches!(self.probes.get(&key), Some(Probed::Ci(seen)) if seen.code.is_some() && seen.at == repo.updated_at && (self.now)() - seen.time < CI_PROBE_TTL);
            if probe_ci && !cached && self.only.is_none() && ci_left < 2 {
                self.budget_stopped.insert(name.clone());
                continue;
            }
            if probe_ci && !cached && self.only.is_none() {
                ci_left -= 2;
            }
            items.push(crate::plan::ObservationInputs {
                name: name.clone(),
                repo: repo.clone(),
                forbidden,
                protection_skipped: self.protection_skipped(name),
                probe_ci,
                ci_off_org,
                ci_off_archived,
                ci_budget: if self.only.is_some() {
                    u32::MAX
                } else {
                    self.budget
                },
                now: (self.now)(),
                probes_snapshot: if self.only.is_some() {
                    BTreeMap::new()
                } else {
                    self.probes.clone()
                },
            });
        }
        // The protection budget is offered in the order of the items: as the serial path offers it, which in a plan
        // is by name (see `run_repositories`).
        if !self.apply {
            items.sort_by(|a, b| a.name.cmp(&b.name));
        }
        let mut protection_left = if self.only.is_some() {
            u32::MAX
        } else {
            self.protection_budget
        };
        let (observed, failed) = crate::observe::observe_all(
            &gate,
            &move || (admin_maker)(),
            items,
            if self.only.is_some() {
                u32::MAX
            } else {
                self.budget
            },
            &mut protection_left,
        )?;
        if self.only.is_none() {
            self.protection_budget = protection_left;
        }
        // Merge probe entries serially, before save_probes.
        for obs in observed.values() {
            for (key, value) in &obs.entries {
                self.probes.insert(key.clone(), value.clone());
            }
        }
        let ci_spent: u32 = observed
            .values()
            .map(|o| o.ci.map_or(0, |c| c.requests))
            .sum();
        self.budget -= ci_spent.min(self.budget);
        // A selected repository that was not observed (its CI budget was
        // spent inside the observer) is budget-stopped, unrecorded; so is
        // one whose protection read stopped at the protection budget.
        for (name, error) in failed {
            self.repository_failed(&name, error);
        }
        for name in selected {
            if !observed.contains_key(name) && !self.failed_names.contains(name) {
                self.budget_stopped.insert(name.clone());
            }
        }
        for (name, obs) in &observed {
            if obs.contexts.is_none()
                && obs.protection_error.is_none()
                && crate::observe::protection_gated(obs.ci, self.protection_skipped(name)).is_some()
            {
                self.budget_stopped.insert(name.clone());
            }
        }
        self.observed.extend(observed);
        Ok(())
    }

    /// After a successful run: record the digests of the repositories this
    /// run finished clean (fully observed, no drift line, and in plan no
    /// change line; in apply written repositories are read back once
    /// after all writes). Entries of repositories no longer listed are
    /// dropped. Written only when the run succeeded (the caller invokes
    /// this on the success path, so a failed run leaves the file alone).
    fn record_digests(
        &mut self,
        repos: &BTreeMap<String, RepositoryView>,
        selected: &HashSet<String>,
        stored: &BTreeMap<String, crate::walk::StoredEntry>,
        _derived: &BTreeMap<String, CiState>,
    ) -> Result<()> {
        if self.only.is_some() {
            return Ok(());
        }
        let Some(path) = self.digests_path.clone() else {
            return Ok(());
        };
        let now = (self.now)();
        let mut out: BTreeMap<String, crate::walk::StoredEntry> = BTreeMap::new();
        // Repositories with a drift line are never recorded.
        let drifted: HashSet<String> = self
            .drift
            .iter()
            .filter_map(|d| {
                d.fields
                    .get("repository")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        // Unrecorded tallies: a repository whose observation stopped at a
        // budget is left unrecorded (it stays selected next run).
        for (name, view) in repos {
            if drifted.contains(name) || self.budget_stopped.contains(name) {
                continue;
            }
            if self.written.contains(name) {
                // Apply: read back once more, after ALL writes of the run.
                if self.apply {
                    // A read-back that fails leaves the repository unrecorded (it is selected again next run); the
                    // writes it follows were done and verified one by one already.
                    let id = repo_id(name)?;
                    if let Ok(Some(back)) = self.admin.repository_view(&id) {
                        out.insert(
                            name.clone(),
                            crate::walk::StoredEntry {
                                digest: self.digest_of(name, &back),
                                at: now,
                            },
                        );
                        continue;
                    }
                }
                continue;
            }
            if !selected.contains(name) {
                // Not selected and not written: keep its stored entry.
                if let Some(entry) = stored.get(name) {
                    out.insert(name.clone(), entry.clone());
                }
                continue;
            }
            // Plan: a change line for this repository means not clean.
            // (Change lines are aggregated in `self.changes`; per-repo
            // tracking is in `changed_repos`.)
            if self.changed_repos.contains(name) {
                continue;
            }
            // Fully observed? On the concurrent path the observation must
            // be present; on the serial path it was read in `run`.
            if self.observe_concurrently && !self.observed.contains_key(name) {
                continue;
            }
            out.insert(
                name.clone(),
                crate::walk::StoredEntry {
                    digest: self.digest_of(name, view),
                    at: now,
                },
            );
        }
        crate::walk::save_digests(&path, &out)
            .map_err(|e| Failure(format!("the digests could not be saved: {e}")))?;
        Ok(())
    }

    fn load_probes(&self) -> BTreeMap<String, Probed> {
        if self.only.is_some() {
            return BTreeMap::new();
        }
        self.state_dir
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("ci-probes.json")).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save_probes(&self) {
        if self.only.is_some() {
            return;
        }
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
        let owner = name.split('/').next().unwrap_or_default();
        (owners.contains(owner) || self.only_owner(owner))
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
        let (state, entries, _) =
            crate::observe::observe_ci(self.admin, name, repo, &self.probes, (self.now)(), budget)?;
        for (key, value) in entries {
            self.probes.insert(key, value);
        }
        Ok(state)
    }

    /// The forbidden commits that the repository contains (an authenticated 404 is the only proof of absence).
    fn history_present(&self, name: &str, oids: &[String]) -> Result<Vec<String>> {
        crate::observe::observe_history(self.admin, name, oids)
    }

    /// The run: the system hooks and the OAuth2 applications first and on their own (they depend on no organization
    /// or repository, so a stale declaration elsewhere must not keep them from existing, and a missing secret must
    /// not stop the repositories); whichever of the three steps fails, the repositories' failure is the one raised
    /// and a global failure is then reported as `system_hook_error`.
    pub fn run(&mut self) -> Result<(u32, Vec<Drift>)> {
        let mut hook_failure: Option<Failure> = None;
        let mut pending: Vec<Map<String, Value>> = Vec::new();
        // The forge-wide kinds (system hooks, OAuth2 applications) belong to no repository: a run restricted by
        // `--only` leaves them alone, as it leaves the organizations.
        if self.only.is_none() {
            {
                let hooks = self.declaration.system_hooks.clone();
                let mut globals = crate::global_objects::Globals {
                    admin: self.admin,
                    editor: self.editor,
                    apply: self.apply,
                    secrets: self.secrets.clone(),
                    rotate: self.rotate,
                    changes: self.changes,
                    lines: Vec::new(),
                };
                let result = crate::global_objects::system_hooks(&mut globals, &hooks);
                self.changes = globals.changes;
                pending.extend(globals.lines);
                for line in pending.drain(..) {
                    self.record_global(line);
                }
                if let Err(error) = result {
                    hook_failure = Some(error);
                }
            }
            {
                let apps = self.declaration.oauth2_applications.clone();
                let mut globals = crate::global_objects::Globals {
                    admin: self.admin,
                    editor: self.editor,
                    apply: self.apply,
                    secrets: self.secrets.clone(),
                    rotate: self.rotate,
                    changes: self.changes,
                    lines: Vec::new(),
                };
                let result = crate::global_objects::oauth2_applications(&mut globals, &apps);
                self.changes = globals.changes;
                pending.extend(globals.lines);
                for line in pending.drain(..) {
                    self.record_global(line);
                }
                if let Err(error) = result {
                    if hook_failure.is_none() {
                        hook_failure = Some(error);
                    }
                }
            }
        }
        match self.run_repositories() {
            Ok(result) => match hook_failure {
                Some(failure) => Err(failure),
                None => Ok(result),
            },
            Err(error) => {
                if let Some(failure) = &hook_failure {
                    let line = obj! {"system_hook_error" => format!("Failure: {failure}")};
                    self.report.line(&line);
                }
                Err(error)
            }
        }
    }

    /// The repositories whose state moved since the run that last probed them: `updated_at` is not the one of a cached
    /// probe, or a repository we probe has none. Without any cached probe nothing is known to have changed.
    fn changed_since_probed(
        &self,
        repos: &BTreeMap<String, RepositoryView>,
        owners: &HashSet<&str>,
    ) -> HashSet<String> {
        if self.probes.is_empty() {
            return HashSet::new();
        }
        repos
            .iter()
            .filter(|(name, repo)| {
                if !self.probes_ci(name, repo, owners) {
                    return false;
                }
                let key = repo
                    .id
                    .map_or_else(|| (*name).clone(), |id| id.to_string());
                let ci_stale = !matches!(self.probes.get(&key), Some(Probed::Ci(seen)) if seen.at == repo.updated_at);
                let contexts_stale = matches!(self.probes.get(&format!("pr:{key}")), Some(Probed::Contexts(seen)) if seen.at != repo.updated_at);
                ci_stale || contexts_stale
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Whether an apply reads this repository's CI files: first-party, and neither its organization nor its own entry
    /// turns CI off.
    fn probes_ci(&self, name: &str, repo: &RepositoryView, owners: &HashSet<&str>) -> bool {
        let owner = name.split('/').next().unwrap_or_default();
        let ci_off = !repo.mirror
            && (self.declaration.organizations.get(owner).and_then(|o| o.ci) == Some(false)
                || self
                    .declaration
                    .repositories
                    .get(name)
                    .and_then(|r| r.setting("archived"))
                    == Some(&Value::Bool(true)));
        !ci_off && self.first_party(name, repo, owners)
    }

    /// The order in which the probe budget is spent: never probed or pushed since first, then the oldest answer. By name,
    /// the same early repositories would take the budget in every run that comes after the cache expired, and the late
    /// ones would never be probed. Name order within equals.
    fn oldest_probe_first(&self, names: &mut [String], repos: &BTreeMap<String, RepositoryView>) {
        let key = |name: &String| {
            let repo = &repos[name];
            let id = repo.id.map_or_else(|| name.clone(), |id| id.to_string());
            match self.probes.get(&id) {
                Some(Probed::Ci(seen)) => (u8::from(seen.at == repo.updated_at), seen.time),
                _ => (0u8, 0.0),
            }
        };
        names.sort_by(|a, b| {
            let (a_key, b_key) = (key(a), key(b));
            a_key
                .0
                .cmp(&b_key.0)
                .then_with(|| a_key.1.total_cmp(&b_key.1))
                .then_with(|| a.cmp(b))
        });
    }

    /// The live objects of the `--only` repositories. One that is not there (absent, or redirecting after a rename) is
    /// left out: the loop of the declared repositories then reports it absent or creates it, as in a full run.
    fn named_repositories(&self) -> Result<BTreeMap<String, RepositoryView>> {
        let mut repos = BTreeMap::new();
        for name in &self.only_order {
            if let Probe::Found(repo) = self.admin.probe_repository(&repo_id(name)?)? {
                repos.insert(repo.full_name.clone(), *repo);
            }
        }
        Ok(repos)
    }

    /// The plan for the organizations and the repositories. Returns the number of changes and the drift.
    fn run_repositories(&mut self) -> Result<(u32, Vec<Drift>)> {
        let declaration = self.declaration;
        let (declared_orgs, declared_repos) =
            (&declaration.organizations, &declaration.repositories);
        let personal: HashSet<&str> = declaration
            .personal_namespaces
            .iter()
            .map(String::as_str)
            .collect();
        let live_orgs: BTreeMap<String, cidf::Organization> =
            all_pages(|page| self.admin.organizations(page))?
                .into_iter()
                .map(|o| (o.name.clone(), o))
                .collect();
        // `--only` reads the named repositories by name, so that an entry elsewhere that cannot be read does not fail
        // the run.
        let mut repos: BTreeMap<String, RepositoryView> = if self.only.is_some() {
            self.named_repositories()?
        } else {
            all_pages(|page| self.admin.search_repositories(page))?
                .into_iter()
                .map(|r| (r.full_name.clone(), r))
                .collect()
        };
        if self.only.is_none() {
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
        }
        // The description of a declared organization that states one: reconciled. One without it in the declaration is
        // left as it is.
        let mut sorted_orgs: Vec<_> = declared_orgs.iter().collect();
        sorted_orgs.sort_by(|a, b| a.0.cmp(b.0));
        for (name, entry) in sorted_orgs {
            if self.only.is_some() {
                continue;
            }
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
            if self.only.is_some() && !self.only_named(name) {
                continue;
            }
            if repos.contains_key(name) {
                continue;
            }
            if entry.create != Some(true) {
                // With `--only` the absent line is held back: every absent named
                // repository is reported in command-line order, declared and
                // undeclared alike, in the block after `select` below.
                if self.only.is_none() {
                    self.report
                        .line(&obj! {"repository" => name, "state" => "absent"});
                }
                continue;
            }
            self.isolated(name, |this| {
                match this.admin.probe_repository(&repo_id(name)?)? {
                    Probe::Absent => {
                        if let Some(editor) = this.editor {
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
                            let made = this.admin.repository_view(&id)?.ok_or_else(|| {
                                Failure(format!(
                                    "the repository {name} is not there after its creation"
                                ))
                            })?;
                            repos.insert(name.clone(), made);
                        }
                        this.change(obj! {"action" => "create", "repository" => name});
                    }
                    Probe::Moved(location) => {
                        this.absent_renamed(name, &location.unwrap_or_default());
                    }
                    Probe::Found(existing) => {
                        repos.insert(name.clone(), *existing);
                    }
                }
                Ok(())
            });
        }

        // Visibility: compared and reported. Undeclared organizations and repositories are declared private.
        for (name, org) in &live_orgs {
            if self.only.is_some() {
                continue;
            }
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
        // Selection reads nothing: a repository is selected when the walk is off (all), when it is new or changed, or
        // when its stored entry is older than the probe TTL. The concurrent observation (when on) runs now, before the
        // serial reconcile below, so that the per-repository lines keep the order of the script: visibility first, then
        // the history of the same repository.
        let (selected, stored_digests) = self.select(&repos)?;
        // Absent `--only` names, in command-line order, once: a declared one not
        // created was held back above, an undeclared one is found here (a created
        // or renamed one is in `repos` or already reported, with its refusal).
        if self.only.is_some() {
            let renamed: HashSet<&str> = self
                .drift
                .iter()
                .filter(|d| d.kind == "renamed")
                .filter_map(|d| d.fields.get("repository").and_then(Value::as_str))
                .collect();
            for name in &self.only_order {
                let same = |other: &str| other.to_lowercase() == name.to_lowercase();
                if !renamed.iter().any(|r| same(r))
                    && !repos.keys().any(|r| same(r))
                    && !self.failed_names.iter().any(|r| same(r))
                {
                    self.report
                        .line(&obj! {"repository" => name, "state" => "absent"});
                }
            }
        }
        let owners: HashSet<&str> = live_orgs
            .keys()
            .map(String::as_str)
            .chain(personal.iter().copied())
            .collect();
        // An apply takes the repositories that changed since they were last probed first, each pass with its reads and
        // corrections, so that a budget or the time limit cuts only what did not change. A plan keeps name order.
        let changed = if self.apply && self.only.is_none() {
            self.changed_since_probed(&repos, &owners)
        } else {
            HashSet::new()
        };
        let (first, rest): (HashSet<String>, HashSet<String>) = repos
            .keys()
            .cloned()
            .partition(|name| changed.contains(name));
        *lock(&self.unreached) = repos
            .keys()
            .filter(|name| {
                let owner = name.split('/').next().unwrap_or_default();
                selected.contains(*name) && (owners.contains(owner) || self.only_owner(owner))
            })
            .cloned()
            .collect();
        let mut derived: BTreeMap<String, CiState> = BTreeMap::new();
        for pass in [first, rest] {
            if pass.is_empty() {
                continue;
            }
            // The budgets are spent in this order.
            let mut order: Vec<String> = pass.iter().cloned().collect();
            order.sort();
            if self.only.is_none() {
                self.oldest_probe_first(&mut order, &repos);
            }
            // The concurrent observation (when on) runs before the serial reconcile of the pass, so that the
            // per-repository lines keep the order of the script; the serial path reads where it reconciles.
            if self.observe_concurrently {
                let wanted: Vec<String> = order
                    .iter()
                    .filter(|name| selected.contains(*name))
                    .cloned()
                    .collect();
                self.observe_selected(&repos, &wanted, &live_orgs)?;
            }
            for (name, repo) in &repos {
                if !pass.contains(name) || (self.only.is_some() && !self.only_named(name)) {
                    continue;
                }
                let owner = name.split('/').next().unwrap_or_default();
                if !live_orgs.contains_key(owner)
                    && !personal.contains(owner)
                    && !self.only_owner(owner)
                {
                    continue; // other users' repositories are not ours to judge
                }
                // Visibility: compared for every repository, selected or not (it costs no request).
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
                // rewrite removed, which must never come back through an old clone. Reported as drift on every run for
                // a selected repository (its observation carries them when the reads ran concurrently).
                if !selected.contains(name) || self.failed_names.contains(name) {
                    continue;
                }
                self.isolated(name, |this| {
                    let present = if let Some(obs) = this.observed.get(name) {
                        if let Some(error) = &obs.history_error {
                            return Err(error.clone());
                        }
                        obs.history.clone()
                    } else {
                        let oids = declared_repos.get(name).map_or(&[][..], |r| r.forbidden());
                        if oids.is_empty() {
                            Vec::new()
                        } else {
                            this.history_present(name, oids)?
                        }
                    };
                    if !present.is_empty() {
                        let kind = if live == "public" {
                            "private-history"
                        } else {
                            "forbidden-history"
                        };
                        this.found(kind, obj! {"repository" => name, "commits" => present});
                    }
                    Ok(())
                });
            }

            // CI is derived, not declared: Actions are on exactly where the default branch carries `.ci/ccid.toml`, and the
            // workflow ccid renders from it must be there too. A `settings.has_actions` in the declaration is an exception
            // that wins. An organization declared `"ci": false` (the archive: kept whole, fed into nothing) runs nothing:
            // its repositories are not probed and get Actions off. A repository declared `settings.archived: true` likewise
            // derives Actions off whatever its ccid.toml says (archived means nothing runs there, and the forge takes the
            // setting), without a probe; an explicit `has_actions` still wins over that derived off.
            let mut budget = if self.only.is_some() {
                u32::MAX
            } else {
                self.budget
            };
            let mut pass_derived: IndexMap<String, CiState> = IndexMap::new();
            for name in &order {
                let repo = &repos[name];
                if self.only.is_some() && !self.only_named(name) {
                    continue;
                }
                if self.walk_on() && !selected.contains(name) {
                    continue;
                }
                if declared_repos.get(name).and_then(|r| r.setting("archived"))
                    == Some(&Value::Bool(true))
                    && !repo.mirror
                {
                    pass_derived.insert(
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
                // archived ones too: the forge takes the setting on an archived repository, and nothing may run there
                let owner = name.split('/').next().unwrap_or_default();
                if declared_orgs.get(owner).and_then(|o| o.ci) == Some(false) && !repo.mirror {
                    pass_derived.insert(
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
                if let Some(obs) = self.observed.get(name) {
                    if let Some(error) = obs.ci_error.clone() {
                        self.repository_failed(name, error);
                    } else if let Some(state) = obs.ci {
                        // the observer's requests were charged to the run's budget when it finished
                        pass_derived.insert(name.clone(), state);
                    } else {
                        self.not_probed();
                    }
                    continue;
                }
                let state = match self.ci_state(name, repo, budget) {
                    Ok(Some(state)) => state,
                    Ok(None) => {
                        self.budget_stopped.insert(name.clone());
                        self.not_probed();
                        continue;
                    }
                    Err(error) => {
                        self.repository_failed(name, error);
                        continue;
                    }
                };
                if self.only.is_none() {
                    budget -= state.requests;
                }
                pass_derived.insert(name.clone(), state);
            }
            if self.only.is_none() {
                self.budget = budget;
            }
            self.save_probes();
            for (name, state) in &pass_derived {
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
                if state.code
                    && !state.ccid
                    && entry.and_then(|r| r.setting("has_actions")).is_none()
                {
                    self.found("ci-missing", obj! {"repository" => name});
                }
                if entry.is_none() {
                    let mut wanted = IndexMap::new();
                    wanted.insert("has_actions".to_owned(), Value::Bool(state.ccid));
                    self.isolated(name, |this| this.settings(name, &wanted, &repos[name]));
                }
            }

            // Settings and topics of the declared repositories that exist.
            let mut sorted_repos: Vec<_> = declared_repos.iter().collect();
            sorted_repos.sort_by(|a, b| a.0.cmp(b.0));
            for (name, entry) in sorted_repos {
                if !pass.contains(name) || (self.only.is_some() && !self.only_named(name)) {
                    continue;
                }
                if self.walk_on() && !selected.contains(name) {
                    continue;
                }
                let Some(live) = repos.get(name) else {
                    continue;
                };
                self.isolated(name, |this| {
                    let mut wanted: IndexMap<String, Value> =
                        entry.settings.clone().unwrap_or_default();
                    if let Some(state) = pass_derived.get(name) {
                        wanted
                            .entry("has_actions".to_owned())
                            .or_insert(Value::Bool(state.ccid));
                    }
                    // `archived`: a repository declared archived is made read-only LAST (after its topics, hooks, deploy keys
                    // and branch protections are right), and once it is archived on the forge its
                    // other state is left alone: Forgejo answers HTTP 423 to every write on an archived repository, so a
                    // reconcile that kept writing would fail on it every run. Declared `archived: false` lifts the archive
                    // FIRST, so the rest can be written again. The final `{archived: true}` step is compared with the live
                    // view of the search listing, stale on purpose, like the script this program replaces.
                    let archived = wanted.shift_remove("archived").and_then(|v| v.as_bool());
                    if archived == Some(false) {
                        let lift: IndexMap<String, Value> =
                            IndexMap::from([("archived".to_owned(), Value::Bool(false))]);
                        this.settings(name, &lift, live)?;
                    }
                    let frozen = archived == Some(true) && live.archived;
                    this.settings(name, &wanted, live)?;
                    if !frozen {
                        if let Some(topics) = &entry.topics {
                            this.topics(name, topics, live)?;
                        }
                        if let Some(hooks) = &entry.hooks {
                            this.hooks(name, hooks)?;
                        }
                        if let Some(keys) = &entry.deploy_keys {
                            this.deploy_keys(name, keys)?;
                        }
                        if let Some(protections) = &entry.branch_protections {
                            this.branch_protections(name, protections)?;
                        }
                    }
                    if archived == Some(true) {
                        let archive: IndexMap<String, Value> =
                            IndexMap::from([("archived".to_owned(), Value::Bool(true))]);
                        this.settings(name, &archive, live)?;
                    }
                    Ok(())
                });
            }
            if !self.apply {
                order.sort();
            }
            self.derived_protections(&repos, &order, &pass_derived)?;
            self.save_probes();
            lock(&self.unreached)
                .retain(|name| !pass.contains(name) || self.budget_stopped.contains(name));
            derived.extend(pass_derived);
        }
        if self.only.is_none() {
            crate::org_objects::teams(self, &live_orgs)?;
            crate::org_objects::org_actions_secrets(self, &live_orgs)?;
        }
        // Record digests only after a successful run (exit 0 or 3).
        if self.failure.is_none() {
            self.record_digests(&repos, &selected, &stored_digests, &derived)?;
        }
        let mut stopped = lock(&self.unreached);
        *stopped = self.budget_stopped.iter().cloned().collect();
        if !stopped.is_empty() {
            let names: Vec<&str> = stopped.iter().map(String::as_str).collect();
            eprintln!(
                "cidp: this run's budgets did not reach: {}",
                names.join(", ")
            );
        }
        drop(stopped);
        // A repository the budget did not reach was not judged: say so, or "changes 0" reads as "all switches right".
        let mut summary =
            obj! {"changes" => self.changes, "drift" => self.drift.len(), "apply" => self.apply};
        let unprobed = self
            .judged
            .unprobed
            .load(std::sync::atomic::Ordering::SeqCst);
        if unprobed > 0 && self.only.is_none() {
            summary.insert("ci_unprobed".to_owned(), json!(unprobed));
        }
        // a run of named repositories says so, with their names
        if self.only.is_some() {
            summary.insert("only".to_owned(), json!(self.only_order));
        }
        self.report.line(&summary);
        if let Some(failure) = self.failure.take() {
            return Err(failure);
        }
        Ok((self.changes, self.drift.clone()))
    }

    /// The contexts of the default branch's rendered workflows and the files of them that cannot be read, or `None` when this run's budget is used up (the
    /// next run reads it). Cached by repository id and `updated_at`.
    fn pr_contexts(
        &mut self,
        name: &str,
        repo: &RepositoryView,
    ) -> Result<Option<crate::observe::RenderedContexts>> {
        // The serial path keeps the budget bookkeeping of the original:
        // observe_contexts spends the same requests (1 listing + one per
        // file).
        let (got, entries, spent) = crate::observe::observe_contexts(
            self.admin,
            name,
            repo,
            &self.probes,
            (self.now)(),
            if self.only.is_some() {
                u32::MAX
            } else {
                self.protection_budget
            },
        )?;
        if self.only.is_none() {
            self.protection_budget -= spent;
        }
        for (key, value) in entries {
            self.probes.insert(key, value);
        }
        Ok(got)
    }

    /// One drift line for each rendered workflow of `name` that cannot be read: its jobs are unknown, so the rule stays
    /// as it is, and the repository is not recorded as clean.
    fn unreadable_workflows(&mut self, name: &str, files: &[(String, String)]) {
        for (file, reason) in files {
            self.found(
                "ci-workflow-unreadable",
                obj! {"repository" => name, "file" => file, "reason" => reason},
            );
        }
    }

    /// Derived correction of an EXISTING branch protection: where a first-party repository whose CI is ccid-rendered
    /// already has a rule on its default branch, the rule's required status contexts are brought to exactly the jobs
    /// that always report on a pull request. CORRECTIONS only: no rule is created (a protection would end force pushes
    /// and deletion of main, which nobody gave up) and none is removed; the push fields are never written (the live
    /// `enable_push` is sent back unchanged); a rule that is a declared gate (a merge or push whitelist, protected
    /// files) is left alone; a repository that declares `branch_protections` (its complete list wins) or
    /// `derived_protection: false` is skipped. Where a rendered workflow cannot be read the rule is left as it is and the
    /// file is reported as drift.
    fn derived_protections(
        &mut self,
        repos: &BTreeMap<String, RepositoryView>,
        order: &[String],
        derived: &IndexMap<String, CiState>,
    ) -> Result<()> {
        // The repository before this one: finished, so no longer unreached unless a budget stopped it.
        let mut previous: Option<&String> = None;
        for (name, state) in order.iter().filter_map(|n| derived.get_key_value(n)) {
            if let Some(done) = previous.replace(name) {
                if !self.budget_stopped.contains(done) {
                    lock(&self.unreached).remove(done);
                }
            }
            self.isolated(name, |this| this.derived_protection(name, *state, repos));
        }
        Ok(())
    }

    /// The derived correction of one repository's existing rule.
    fn derived_protection(
        &mut self,
        name: &String,
        state: CiState,
        repos: &BTreeMap<String, RepositoryView>,
    ) -> Result<()> {
        let declared = &self.declaration.repositories;
        if self.only.is_some() && !self.only_named(name) {
            return Ok(());
        }
        let entry = declared.get(name);
        // A repository declared archived is archived by the end of the run's writes, and the forge answers 423 to a
        // protection write on an archived repository: it is left out even while it is not archived yet.
        let skipped = entry.is_some_and(|e| {
            e.branch_protections.is_some()
                || e.derived_protection == Some(Value::Bool(false))
                || e.setting("archived") == Some(&Value::Bool(true))
        });
        if !(state.ccid && state.workflows) || skipped {
            return Ok(());
        }
        if crate::observe::protection_gated(Some(state), skipped).is_none() {
            return Ok(());
        }
        let Some(repo) = repos.get(name) else {
            return Ok(());
        };
        // The observation already took the contexts and the protection
        // read when the gating admitted it; the serial path reads them
        // here (the same gating, the same reads).
        if let Some(error) = self
            .observed
            .get(name)
            .and_then(|obs| obs.protection_error.clone())
        {
            return Err(error);
        }
        let unreadable = self.observed.get(name).map(|obs| obs.unreadable.clone());
        self.unreadable_workflows(name, &unreadable.unwrap_or_default());
        let (contexts, observed_rule) = if let Some(obs) = self.observed.get(name) {
            match (&obs.contexts, &obs.protections) {
                (Some(ctx), Some(rules)) => {
                    let branch = repo.default_branch.clone();
                    (
                        ctx.clone(),
                        rules.iter().find(|r| r.rule_name == branch).cloned(),
                    )
                }
                _ => return Ok(()),
            }
        } else {
            let Some((contexts, unreadable)) = self.pr_contexts(name, repo)? else {
                self.budget_stopped.insert(name.clone());
                return Ok(());
            };
            self.unreadable_workflows(name, &unreadable);
            if contexts.is_empty() {
                return Ok(());
            }
            let id = repo_id(name)?;
            let branch = repo.default_branch.clone();
            let rule = self
                .admin
                .branch_protections(&id)?
                .into_iter()
                .find(|p| p.rule_name == branch);
            (contexts, rule)
        };
        let id = repo_id(name)?;
        let branch = repo.default_branch.clone();
        // no protection is ever CREATED here: a protected branch refuses force pushes and deletion, and nobody gave
        // that up (the run enforces the jobs itself where there is none)
        let Some(rule) = observed_rule else {
            return Ok(());
        };
        if rule.enable_merge_whitelist
            || rule.enable_push_whitelist
            || !rule.protected_file_patterns.is_empty()
        {
            return Ok(());
        }
        let wanted: std::collections::BTreeSet<&String> = contexts.iter().collect();
        let live: std::collections::BTreeSet<&String> = rule.status_check_contexts.iter().collect();
        if rule.enable_status_check == Some(true) && live == wanted {
            return Ok(());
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
            self.written.insert(name.clone());
        }
        let mut was = rule.status_check_contexts.clone();
        was.sort();
        self.change(obj! {
                "repository" => name, "change" => "branch-protection-derived-update", "rule" => branch,
                "push" => "untouched",
                "was" => obj! {"enable_status_check" => rule.enable_status_check, "status_check_contexts" => was},
                "to" => obj! {"enable_status_check" => true, "status_check_contexts" => contexts}
            });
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
        let mut converged = false;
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
            converged = true;
            self.written.insert(name.to_owned());
        }
        let turns_actions_on =
            live.has_actions == Some(false) && diff.get("has_actions") == Some(&Value::Bool(true));
        self.change(
            obj! {"repository" => name, "change" => "settings", "to" => Value::Object(diff)},
        );
        // Forgejo starts a workflow only for pushes after Actions is on, so a repository whose switch this run turns
        // on would never run CI until its next push: dispatch its ci.yml once on the default branch. The switch is the
        // event: off live -> on applied by this run, in apply (or the would-be dispatch recorded in plan), never on an
        // archived repository or a mirror, and at most once per repository per run. A failed dispatch is a finding,
        // not a failure: the switch stays on.
        if !turns_actions_on || live.archived || live.mirror || self.ci_dispatched.contains(name) {
            return Ok(());
        }
        self.ci_dispatched.insert(name.to_owned());
        let branch = live.default_branch.clone();
        if branch.is_empty() {
            return Ok(());
        }
        let id = repo_id(name)?;
        if self
            .admin
            .contents(&id, ".forgejo/workflows/ci.yml", &branch)?
            .is_none()
        {
            self.change(obj! {
                "repository" => name, "change" => "ci-dispatch-skipped", "ref" => branch,
                "reason" => "no .forgejo/workflows/ci.yml on the default branch"
            });
            return Ok(());
        }
        if !self.apply {
            self.change(obj! {"repository" => name, "change" => "ci-dispatch", "ref" => branch});
            return Ok(());
        }
        // Only a converged switch dispatches: in apply this point is reached only after the read-back agreed.
        if !converged {
            return Ok(());
        }
        let dispatch = NewDispatch {
            workflow: "ci.yml".to_owned(),
            git_ref: branch.clone(),
            inputs: Vec::new(),
        };
        let sent = match &self.dispatcher {
            Some(dispatcher) => dispatcher(&id, &dispatch),
            None => Ok(()),
        };
        match sent {
            Ok(()) => {
                self.written.insert(name.to_owned());
                self.change(
                    obj! {"repository" => name, "change" => "ci-dispatch", "ref" => branch},
                );
            }
            Err(error) => {
                // A finding is what the forge answered. Without an answer nothing is known: the repository fails.
                let status: u16 = match error {
                    cidf::Error::Status { status, .. } => status,
                    cidf::Error::Unauthorized(_) => 401,
                    cidf::Error::Forbidden(_) => 403,
                    cidf::Error::RateLimited { .. } => 429,
                    other => return Err(other.into()),
                };
                self.found(
                    "ci-dispatch-failed",
                    obj! {"repository" => name, "ref" => branch, "status" => status},
                );
            }
        }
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
            self.written.insert(name.to_owned());
        }
        self.change(obj! {"repository" => name, "change" => "topics", "to" => wanted});
        Ok(())
    }
}

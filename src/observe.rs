//! Observation: the per-repository reads of one run (the CI probe, the
//! rendered contexts, the branch-protection read of a derived protection,
//! the forbidden-commit reads), done for ONE repository from a read-only
//! snapshot of the probe cache, and -- for the selected repositories --
//! concurrently with scoped threads (one worker per repository, spawned
//! on demand when the adaptive gate admits it; there is no fixed worker
//! count). Results are merged in name order so the report is
//! deterministic; probe-cache entries come back and are merged serially
//! by the planner.

use crate::adaptive::Adaptive;
use crate::derive::rendered_pr_contexts;
use crate::plan::Failure;
use crate::plan::{CiState, ObservationInputs, Probed, CI_PROBE_TTL, CODE_MANIFESTS};
use cidf::http::Http;
use cidf::{Admin, Contents, EntryKind, RepositoryView};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// What one repository's observation produced.
#[derive(Debug, Clone)]
pub struct Observed {
    pub ci: Option<CiState>,
    /// Rendered contexts, when the protection read was taken (see
    /// `protection_needed`). `Some` only when contexts were read.
    pub contexts: Option<Vec<String>>,
    /// `(file name, reason)` of each rendered workflow that cannot be read.
    pub unreadable: Vec<(String, String)>,
    /// The branch protections of the repository, when read.
    pub protections: Option<Vec<cidf::BranchProtection>>,
    /// Forbidden commits found present.
    pub history: Vec<String>,
    /// The three kinds of read fail apart: one that fails says nothing about the other two, so each is kept here and
    /// reported where the planner uses that answer.
    pub ci_error: Option<Failure>,
    pub protection_error: Option<Failure>,
    pub history_error: Option<Failure>,
    /// New probe-cache entries of this repository, merged serially.
    pub entries: Vec<(String, Probed)>,
}

/// Where the requests of one contexts read are taken from. The serial path reads against a number of its own; a
/// concurrent observer takes its share of the run's one protection budget in its turn.
pub trait Purse {
    /// What is left for this read. A concurrent observer waits here for its turn.
    fn left(&mut self) -> u32;
    /// Take `requests` of it, never more than `left` answered.
    fn take(&mut self, requests: u32);
}

impl Purse for u32 {
    fn left(&mut self) -> u32 {
        *self
    }
    fn take(&mut self, requests: u32) {
        *self -= requests;
    }
}

/// The one protection budget of a run, offered to the repositories in the order of the items given to `observe_all`.
struct SharedBudget {
    queue: Mutex<Queue>,
    moved: Condvar,
}

struct Queue {
    left: u32,
    /// The place whose turn it is.
    turn: usize,
    /// Places given up before their turn came.
    gone: BTreeSet<usize>,
}

impl SharedBudget {
    fn new(left: u32) -> Self {
        Self {
            queue: Mutex::new(Queue {
                left,
                turn: 0,
                gone: BTreeSet::new(),
            }),
            moved: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One observer's place in the order. Dropping it gives the place up, however the observer ends (a panic too), so
/// that no later one waits for it.
struct Turn<'a> {
    budget: &'a SharedBudget,
    place: usize,
}

impl Purse for Turn<'_> {
    fn left(&mut self) -> u32 {
        let mut queue = self.budget.queue();
        while queue.turn < self.place {
            queue = self
                .budget
                .moved
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        queue.left
    }

    fn take(&mut self, requests: u32) {
        self.budget.queue().left -= requests;
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut queue = self.budget.queue();
        queue.gone.insert(self.place);
        loop {
            let turn = queue.turn;
            if !queue.gone.remove(&turn) {
                break;
            }
            queue.turn += 1;
        }
        drop(queue);
        self.budget.moved.notify_all();
    }
}

/// The gating of the protection read (derived CI state, `ccid` and
/// workflows present, not skipped by the declaration, contexts
/// non-empty), used by both the observer and the serial
/// `derived_protections` path. `skipped` is the declaration's answer:
/// a declared `branch_protections` list, `derived_protection: false`,
/// or declared archived.
pub fn protection_gated(ci: Option<CiState>, skipped_by_declaration: bool) -> Option<CiState> {
    let state = ci?;
    if !(state.ccid && state.workflows) || skipped_by_declaration {
        return None;
    }
    Some(state)
}

/// The contexts of one repository's rendered workflows, and `(file name, reason)` of each that cannot be read.
pub(crate) type RenderedContexts = (Vec<String>, Vec<(String, String)>);

/// What one probe read returns: the answer, its new cache entries, the requests it spent.
pub(crate) type ProbeOutcome<T> = (Option<T>, Vec<(String, Probed)>, u32);

/// The CI probe alone, from a read-only snapshot of the probe cache.
/// `budget` is the caller's remaining CI budget; `None` out means the
/// budget is spent (the repository is left to the next run).
pub fn observe_ci(
    admin: &Admin,
    name: &str,
    repo: &RepositoryView,
    probes: &BTreeMap<String, Probed>,
    now: f64,
    budget: u32,
) -> Result<ProbeOutcome<CiState>, Failure> {
    let key = repo.id.map_or_else(|| name.to_owned(), |id| id.to_string());
    if let Some(Probed::Ci(seen)) = probes.get(&key) {
        if let Some(code) = seen.code {
            if seen.at == repo.updated_at && now - seen.time < CI_PROBE_TTL {
                return Ok((
                    Some(CiState {
                        ccid: seen.ccid,
                        workflows: seen.workflows,
                        requests: 0,
                        code,
                    }),
                    Vec::new(),
                    0,
                ));
            }
        }
    }
    if budget < 2 {
        return Ok((None, Vec::new(), 0));
    }
    let id = crate::plan::repo_id_pub(name)?;
    let branch = &repo.default_branch;
    let ccid = admin.contents(&id, ".ci/ccid.toml", branch)?.is_some();
    let workflows = ccid
        && admin
            .contents(&id, ".forgejo/workflows", branch)?
            .is_some_and(|c| !c.is_empty());
    let code = if ccid {
        false
    } else {
        match admin.contents(&id, "", branch)? {
            Some(Contents::Dir(entries)) => entries
                .iter()
                .any(|e| CODE_MANIFESTS.contains(&e.name.as_str()) && e.kind == EntryKind::File),
            Some(Contents::One(_)) => false,
            None => {
                return Err(Failure(format!(
                    "the forge answered 404 for the root of {name}"
                )))
            }
        }
    };
    Ok((
        Some(CiState {
            ccid,
            workflows,
            requests: 2,
            code,
        }),
        vec![(
            key,
            Probed::Ci(crate::plan::Cached {
                at: repo.updated_at.clone(),
                time: now,
                ccid,
                workflows,
                code: Some(code),
            }),
        )],
        2,
    ))
}

/// The rendered contexts alone, from a read-only snapshot. `purse` holds the
/// caller's remaining protection budget: the listing and one request per file are
/// taken from it before the files are read, nothing where they do not fit or the
/// answer is cached. It is given up before the files are read.
pub fn observe_contexts(
    admin: &Admin,
    name: &str,
    repo: &RepositoryView,
    probes: &BTreeMap<String, Probed>,
    now: f64,
    mut purse: impl Purse,
) -> Result<ProbeOutcome<RenderedContexts>, Failure> {
    let key = format!(
        "pr:{}",
        repo.id.map_or_else(|| name.to_owned(), |id| id.to_string())
    );
    if let Some(Probed::Contexts(seen)) = probes.get(&key) {
        if let Some(unreadable) = &seen.unreadable {
            if seen.at == repo.updated_at && now - seen.time < CI_PROBE_TTL {
                let answer = (seen.contexts.clone(), unreadable.clone());
                return Ok((Some(answer), Vec::new(), 0));
            }
        }
    }
    if purse.left() < 2 {
        return Ok((None, Vec::new(), 0));
    }
    let id = crate::plan::repo_id_pub(name)?;
    let branch = &repo.default_branch;
    let files: Vec<String> = match admin.contents(&id, ".forgejo/workflows", branch)? {
        Some(Contents::Dir(entries)) => entries
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
            .collect(),
        _ => Vec::new(),
    };
    let spent = 1 + files.len() as u32;
    if purse.left() < spent {
        return Ok((None, Vec::new(), 0));
    }
    purse.take(spent);
    drop(purse);
    let mut workflows = Vec::new();
    for file in files {
        let path = format!(".forgejo/workflows/{file}");
        let text = admin
            .file_text(&id, &path, branch)?
            .ok_or_else(|| Failure(format!("the forge answered 404 for {path} of {name}")))?;
        workflows.push((file, text));
    }
    let (contexts, notes, unreadable) = rendered_pr_contexts(&workflows);
    Ok((
        Some((contexts.clone(), unreadable.clone())),
        vec![(
            key,
            Probed::Contexts(crate::plan::CachedContexts {
                at: repo.updated_at.clone(),
                time: now,
                contexts,
                notes,
                unreadable: Some(unreadable),
            }),
        )],
        spent,
    ))
}

/// The forbidden commits present, one commit read each.
pub fn observe_history(admin: &Admin, name: &str, oids: &[String]) -> Result<Vec<String>, Failure> {
    let id = crate::plan::repo_id_pub(name)?;
    let mut present = Vec::new();
    for oid in oids {
        if admin.commit_exists(&id, oid)? {
            present.push(oid.clone());
        }
    }
    Ok(present)
}

/// Observe ONE repository: CI probe, then rendered contexts and the
/// protection read only when `protection_needed` says the gating above
/// admits it and the contexts are non-empty, and the forbidden-commit
/// reads. Reads take `admin` (shared, `Send + Sync` through its `Http`).
/// `purse` is this repository's turn at the protection budget, given up as
/// soon as its share is decided.
pub fn observe_one(
    admin: &Admin,
    inputs: &ObservationInputs,
    probes: &BTreeMap<String, Probed>,
    purse: impl Purse,
) -> Result<Observed, Failure> {
    let mut entries: Vec<(String, Probed)> = Vec::new();
    let history = if inputs.forbidden.is_empty() {
        Ok(Vec::new())
    } else {
        observe_history(admin, &inputs.name, &inputs.forbidden)
    };
    let (history, history_error) = match history {
        Ok(found) => (found, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    // The CI probe is taken exactly where the serial reconcile takes it:
    // for a first-party repository; an organization declared `"ci": false`
    // or a repository declared `settings.archived: true` gets the synthetic
    // off state without any read.
    let mut ci_error = None;
    let ci = if inputs.ci_off_org || inputs.ci_off_archived {
        Some(CiState {
            ccid: false,
            workflows: true,
            requests: 0,
            code: false,
        })
    } else if inputs.probe_ci {
        match observe_ci(
            admin,
            &inputs.name,
            &inputs.repo,
            probes,
            inputs.now,
            inputs.ci_budget,
        ) {
            Ok((state, ci_entries, _)) => {
                entries.extend(ci_entries);
                state
            }
            Err(error) => {
                ci_error = Some(error);
                None
            }
        }
    } else {
        None
    };

    let mut contexts = None;
    let mut unreadable = Vec::new();
    let mut protections = None;
    let mut protection_error = None;
    if protection_gated(ci, inputs.protection_skipped).is_some() {
        let mut local = probes.clone();
        for (k, v) in &entries {
            local.insert(k.clone(), v.clone());
        }
        let read = (|| -> Result<(), Failure> {
            let (got, ctx_entries, _) =
                observe_contexts(admin, &inputs.name, &inputs.repo, &local, inputs.now, purse)?;
            entries.extend(ctx_entries);
            if let Some((ctx, files)) = got {
                unreadable = files;
                let non_empty = !ctx.is_empty();
                contexts = Some(ctx);
                if non_empty {
                    let id = crate::plan::repo_id_pub(&inputs.name)?;
                    protections = Some(admin.branch_protections(&id)?);
                }
            }
            Ok(())
        })();
        protection_error = read.err();
    } else {
        drop(purse);
    }

    Ok(Observed {
        ci,
        contexts,
        unreadable,
        protections,
        history,
        ci_error,
        protection_error,
        history_error,
        entries,
    })
}

/// Observe the selected repositories concurrently: one worker per
/// repository, spawned on demand when the gate admits it. The dispatcher
/// keeps at most as many workers live as the gate's current limit; when
/// that many are live it waits for one to finish (a result on the channel)
/// before spawning the next. There is no fixed worker count: the limit
/// the forge serves well is the count, and it grows as answers stay good.
/// Each worker's own requests take slots of the same gate through the
/// transport, so requests in flight never exceed the limit either.
/// Results are merged in name order (a `BTreeMap`), so the report is
/// deterministic however the workers finish. A read failure in any
/// worker fails the whole observation, exactly as a serial one fails
/// the run.
/// What the observers found, and the repositories whose observation failed (in name order).
pub type Observations = (BTreeMap<String, Observed>, Vec<(String, Failure)>);

/// `protection_budget` is the run's: the repositories take their share of it in
/// the order of `items`, whatever order the workers finish in, and what is left
/// stays in it. Only the reads of the contexts are taken from it.
pub fn observe_all<H>(
    gate: &Arc<Adaptive<H>>,
    admin_for: &dyn Fn() -> Admin,
    items: Vec<ObservationInputs>,
    _ci_budget: u32,
    protection_budget: &mut u32,
) -> Result<Observations, Failure>
where
    H: Http + Send + Sync + 'static,
{
    let (sender, receiver) = std::sync::mpsc::channel::<(String, Result<Observed, Failure>)>();
    let mut results: BTreeMap<String, Observed> = BTreeMap::new();
    let mut failed: Vec<(String, Failure)> = Vec::new();
    let budget = SharedBudget::new(*protection_budget);
    std::thread::scope(|scope| -> Result<(), Failure> {
        let mut live = 0u32;
        let mut items = items.into_iter().enumerate();
        loop {
            // Wait for admission: while as many workers are live as the
            // gate currently admits, take one finished result.
            while live >= gate.limit().max(1) {
                let (name, outcome) = receiver
                    .recv()
                    .map_err(|_| Failure("an observer thread vanished".into()))?;
                live -= 1;
                match outcome {
                    Ok(found) => {
                        results.insert(name, found);
                    }
                    Err(error) => failed.push((name, error)),
                }
            }
            let Some((place, inputs)) = items.next() else {
                break;
            };
            let admin = admin_for();
            let probes = inputs.probes_snapshot.clone();
            let name = inputs.name.clone();
            let sender = sender.clone();
            let turn = Turn {
                budget: &budget,
                place,
            };
            scope.spawn(move || {
                // A panic must still be answered, or the dispatcher waits for ever; it goes on afterwards.
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    observe_one(&admin, &inputs, &probes, turn)
                }));
                match outcome {
                    Ok(outcome) => {
                        let _ = sender.send((name, outcome));
                    }
                    Err(panic) => {
                        let gone = Failure("an observer thread panicked".into());
                        let _ = sender.send((name, Err(gone)));
                        resume_unwind(panic);
                    }
                }
            });
            live += 1;
        }
        drop(sender);
        while live > 0 {
            let (name, outcome) = receiver
                .recv()
                .map_err(|_| Failure("an observer thread vanished".into()))?;
            live -= 1;
            match outcome {
                Ok(found) => {
                    results.insert(name, found);
                }
                Err(error) => failed.push((name, error)),
            }
        }
        Ok(())
    })?;
    *protection_budget = budget.queue().left;
    failed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((results, failed))
}

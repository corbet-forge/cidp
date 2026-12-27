//! `cfrg native --operation settings`: bring the settings of every copy in line with its
//! Forgejo primary (operating model R42). Without `--apply` it reads only and prints the plan.
//!
//! The copies are found from the primaries, not from the placement: every repository the
//! source lists should have a copy on every forge (R2), at the primary's path unless the
//! placement pins another. A copy that does not exist is reported, never created here.
//! GitHub writes honour the write gate's kill switch and per-organisation pause (an apply
//! that reaches GitHub refuses to start without both), and one run writes to at most
//! `--max-writes` copies when given, and by each service's own request spacing and budget (`pace.rs`). A contributed project (the
//! placement's `contributed`, R10/R11) is neither read nor written, on the source or a copy.
use super::{pace, Options};
use cfrgf::{
    endpoint::{Endpoint, Provider},
    http::Transport,
};
use cfrgl::Result;
use cfrgp::{
    contributed::Contributed,
    native::{
        github_copy_owned,
        links::{self, PublicGithub},
        owned_by,
        settings::{self, Field, Observed, Plan, Target},
        Content, Destination, Placement, Repository,
    },
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const PROVIDERS: [(Provider, &str, &str, &str); 3] = [
    (
        Provider::Github,
        "github",
        "https://api.github.com",
        "CFRG_GITHUB_TOKEN",
    ),
    (
        Provider::Gitlab,
        "gitlab",
        "https://gitlab.com",
        "CFRG_GITLAB_TOKEN",
    ),
    (
        Provider::Bitbucket,
        "bitbucket",
        "https://api.bitbucket.org",
        "CFRG_BITBUCKET_TOKEN",
    ),
];

fn observe(io: &mut dyn Transport, target: &Target) -> Result<Option<Observed>> {
    match target.provider {
        Provider::Github => cghb::settings::observe(io, target),
        Provider::Gitlab => cglb::settings::observe(io, target),
        Provider::Bitbucket => cbkt::settings::observe(io, target),
    }
}

fn head(io: &mut dyn Transport, target: &Target, branch: &str) -> Result<Option<String>> {
    match target.provider {
        Provider::Github => cghb::settings::head(io, target, branch),
        Provider::Gitlab => cglb::settings::head(io, target, branch),
        Provider::Bitbucket => cbkt::settings::head(io, target, branch),
    }
}

/// The state of a copy that does not exist: waiting for the GitHub gate when the gate manages it, else a finding.
fn absent_state(gate_manages_it: bool) -> &'static str {
    if gate_manages_it {
        "waiting-for-gate"
    } else {
        "absent"
    }
}

/// The repositories declared never to be copied to GitHub, in lowercase: `never_copy` of the `orgs.json` beside the
/// gate's catalogue. Without the file or the key, none.
fn never_copied(catalog: Option<&std::path::Path>) -> Vec<String> {
    let read = |path: std::path::PathBuf| -> Option<Value> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    };
    catalog
        .and_then(|catalog| read(catalog.parent()?.join("orgs.json")))
        .and_then(|orgs| orgs["never_copy"].as_array().cloned())
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str().map(str::to_ascii_lowercase))
        .collect()
}

/// Whether `description` is the marker by which an unfinished move knows the repository it created: `old` is the
/// recorded id the move takes away from.
fn marks_a_move(io: &dyn Transport, old: Option<&str>, description: &str) -> bool {
    old.is_some_and(|old| {
        description == cfrgp::native::transfer::bitbucket_marker(old)
            && io.recorded("bitbucket-transfer-done", old).is_none()
    })
}

/// The state of a copy that does not exist, by why: a declared hold first (the owner's word), then an empty primary
/// (nothing to copy yet), then the GitHub gate; any other missing copy is an `absent` finding.
fn missing_copy_state(held: bool, primary_empty: bool, gate_manages_it: bool) -> &'static str {
    if held {
        "held-by-declaration"
    } else if primary_empty {
        "empty"
    } else {
        absent_state(gate_manages_it)
    }
}

/// Whether the native step reports this copy as a DECLARED EXCEPTION: a profile or hidden-name repository, or an LFS one whose
/// copy on this forge is not declared pointers-only, never gets a copy there. The destination declared on the forge decides;
/// with none declared the repository as a whole does.
fn declared_exception(
    placement: &Placement,
    repo: Option<&Repository>,
    dest: Option<&Destination>,
) -> bool {
    repo.is_some_and(|repo| match dest {
        Some(dest) => !placement.destination_mirrorable(repo, dest) || !placement.mirrorable(repo),
        None => !placement.mirrorable(repo),
    })
}

/// Whether a copy in this state leaves the run incomplete. A declared hold (`held-by-declaration`), an empty primary (`empty`) and the gate's own
/// states (`waiting-for-gate`, `gate-rate-limited`, `gate-kill-switch`) are not findings; the write budget is a pacing limit
/// that still means copies are out of line, so it stays one until it has drained.
fn is_finding(state: &str) -> bool {
    matches!(
        state,
        "planned" | "absent" | "exposed" | "write-budget-spent"
    )
}

/// The lag book key of a copy row: `<provider>:<source path>`.
fn lag_key(row: &Value) -> String {
    format!(
        "{}:{}",
        row["provider"].as_str().unwrap_or_default(),
        row["source"].as_str().unwrap_or_default()
    )
}

/// A `not-owned` copy that native should own is in a transient state until native has created the push mirror (the copy
/// exists but the mirror does not yet, or native's own run was limited by a budget): it waits like a pending correction
/// and becomes a finding only when the lag book has seen it for longer than `MAX_LAG_SECS`.
fn not_owned_is_failing(row: &Value, lag: &pace::Lag, now: u64) -> bool {
    row["state"] == "not-owned"
        && row["should_own"] == true
        && lag
            .age_of(&lag_key(row), now)
            .is_some_and(|age| age > pace::MAX_LAG_SECS)
}

/// Whether native should own an existing copy: the destination is declared, present and mirrorable, the repository is
/// not a profile and the forge is not GitHub (where the gate may own the copy instead).
fn should_own(
    placement: &Placement,
    repo: Option<&Repository>,
    dest: Option<&Destination>,
    provider: Provider,
    hold: Option<&str>,
) -> bool {
    let (Some(repo), Some(dest)) = (repo, dest) else {
        return false;
    };
    provider != Provider::Github
        && hold.is_none()
        && !dest.absent
        && repo.content != Content::Profile
        && !repo.hidden_name()
        && placement.mirrorable(repo)
        && placement.destination_mirrorable(repo, dest)
}

/// Per forge: how many copies are in line, waiting (for the gate, its budget or a stop) or failing, how many corrections are
/// pending and the age in seconds of the oldest, and whether the service stopped this run. The numbers of the metrics file.
fn services_digest(rows: &[Value], lag: &pace::Lag, now: u64, stopped: &[&str]) -> Value {
    let mut out = serde_json::Map::new();
    for service in ["github", "gitlab", "bitbucket"] {
        let count = |states: &[&str]| {
            rows.iter()
                .filter(|r| {
                    r["provider"] == service
                        && r["state"].as_str().is_some_and(|s| states.contains(&s))
                })
                .count()
        };
        let failing = rows
            .iter()
            .filter(|r| {
                r["provider"] == service
                    && (matches!(
                        r["state"].as_str().unwrap_or_default(),
                        "absent" | "error" | "drift" | "exposed"
                    ) || not_owned_is_failing(r, lag, now))
            })
            .count();
        // A `not-owned` copy native should own waits for native's next pass until it is old enough to fail.
        let waiting_not_owned = rows
            .iter()
            .filter(|r| {
                r["provider"] == service
                    && r["state"] == "not-owned"
                    && r["should_own"] == true
                    && !not_owned_is_failing(r, lag, now)
            })
            .count();
        let (pending, oldest) = lag.report_for(service, now);
        out.insert(
            service.into(),
            json!({
                "in_line": count(&["converged", "applied"]),
                "waiting": count(&["empty", "waiting-for-gate", "gate-rate-limited", "gate-kill-switch", "write-budget-spent", "planned", "stopped-by-service", "pending"]) + waiting_not_owned,
                "failing": failing,
                "pending": pending,
                "oldest_age_seconds_max": oldest,
                "stopped_max": u64::from(stopped.contains(&service)),
            }),
        );
    }
    Value::Object(out)
}

/// What is left, in one object, for the log: only `errors` and `absent` are findings.
fn digest(rows: &[Value]) -> Value {
    let in_state = |states: &[&str]| {
        rows.iter()
            .filter(|r| r["state"].as_str().is_some_and(|s| states.contains(&s)))
            .count()
    };
    json!({
        "errors": in_state(&["error", "exposed"]),
        "absent": in_state(&["absent"]),
        "declared": in_state(&["held-by-declaration"]),
        "empty": in_state(&["empty"]),
        "waiting_for_gate": in_state(&["waiting-for-gate", "gate-rate-limited", "gate-kill-switch"]),
        "write_budget_spent": in_state(&["write-budget-spent"]),
        "stopped_by_service": in_state(&["stopped-by-service"]),
    })
}

/// Counts for one provider and organisation.
#[derive(Default)]
struct Count {
    copies: u32,
    absent: u32,
    converged: u32,
    to_change: u32,
    changed: u32,
    held: u32,
    errors: u32,
    not_owned: u32,
    by_field: BTreeMap<String, u32>,
    held_by: BTreeMap<String, u32>,
    unsupported: BTreeMap<String, u32>,
}

impl Count {
    fn to_json(&self) -> Value {
        json!({"copies":self.copies, "absent":self.absent, "converged":self.converged,
            "to_change":self.to_change, "changed":self.changed, "held":self.held, "errors":self.errors, "not_owned":self.not_owned,
            "changes_by_field":self.by_field, "held_by_reason":self.held_by, "unsupported":self.unsupported})
    }
}

fn field_name(field: Field) -> String {
    serde_json::to_value(field)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

pub fn run(options: &Options) -> Result<()> {
    let creds = super::creds::Creds::new(options.credentials_dir.clone());
    let mut placement = super::creds::placement(&creds, &std::fs::read(&options.placement)?)?;
    placement.validate()?;
    let contributed = Contributed::from_placement(&placement, &[])?;
    let write = options.apply;
    // The repositories the GitHub gate manages (keys of its catalogue); none without the option.
    let gate_repos: Vec<String> = match &options.github_gate_catalog {
        Some(path) => {
            let catalog: Value = serde_json::from_slice(&std::fs::read(path)?)?;
            catalog["repos"]
                .as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        }
        None => Vec::new(),
    };
    let never_copied = never_copied(options.github_gate_catalog.as_deref());
    // GitHub organisations the gate expects `flagged`: GitHub refuses App installations there.
    let flagged_orgs = super::flagged_orgs(options.github_gate_catalog.as_deref());
    // Fail closed: a GitHub write needs the write gate's kill switch and pause directory.
    if write
        && options
            .provider
            .as_deref()
            .is_none_or(|only| only == "github")
        && (options.github_kill_switch.is_none() || options.github_paused_dir.is_none())
    {
        return Err(
            "settings --apply on GitHub needs --github-kill-switch and --github-paused-dir (the write gate's files)"
                .into(),
        );
    }
    let mut io = creds.open(&options.state, write)?;
    super::journal::restore(options.lag_dir.as_deref(), &mut io.state)?;
    let mut book = super::stamps::Stamps::open(
        options
            .stamps
            .as_deref()
            .filter(|_| write && options.repository.is_none()),
        &format!("settings-{}", options.provider.as_deref().unwrap_or("all")),
        &super::stamp_inputs(options, &placement)?
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    let source = placement.source.clone();
    super::derive::apply(
        &creds,
        &mut placement,
        &mut book.tap(&mut io, &source),
        // A run for one repository (a placement) derives that row only, as the `native` step does: deriving the whole forge
        // first cost every placement some 25 minutes of reads.
        options.repository.as_deref(),
        options.stamps.as_deref(),
    )?;
    placement.validate()?;
    let mut rows = Vec::new();
    let mut counts: BTreeMap<(String, String), Count> = BTreeMap::new();
    let mut incomplete = false;
    let mut bitbucket_logged = false;

    // Per-service request gates (spacing and budget) and the lag book: when each pending correction was first seen.
    let mut gates: BTreeMap<&'static str, pace::Gate> = BTreeMap::new();
    let mut clock = pace::SystemClock;
    let lag_name = options
        .state
        .with_extension("lag.json")
        .file_name()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "settings.lag.json".into());
    let lag_file = match &options.lag_dir {
        Some(dir) => dir.join(lag_name),
        None => options.state.with_extension("lag.json"),
    };
    let mut lag = pace::Lag::load(&lag_file);
    let started = pace::Clock::now(&clock);
    let mut primaries =
        cfgj::native::list_primaries(&mut book.tap(&mut io, &source), &placement.source)?;
    // The oldest pending correction first, so that nothing starves behind newer ones (stable: the rest keeps the id order).
    primaries.sort_by_key(|p| lag.first_seen_of(&p.path).unwrap_or(u64::MAX));
    let mut stopped: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut written = 0usize;
    let budget = options.max_writes.unwrap_or(usize::MAX);

    let wanted: Vec<_> = primaries
        .iter()
        .filter(|primary| {
            options
                .repository
                .as_ref()
                .is_none_or(|only| only.eq_ignore_ascii_case(&primary.path))
        })
        .collect();
    let declarations = wanted
        .iter()
        .map(|primary| {
            let row = placement
                .repositories
                .iter()
                .find(|r| r.source_id == primary.id);
            let github = row.and_then(|r| {
                r.destinations
                    .iter()
                    .find(|d| d.provider == Provider::Github)
            });
            let listed = github_copy_owned(&primary.path, github, &gate_repos);
            Ok((primary.path.clone(), serde_json::to_string(&(row, listed))?))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut open = None;
    let mut deferred = 0;
    let turns = book.turns(&declarations);
    let stamps = book.why(&turns);
    for turn in turns {
        book.close(open.take(), &rows, &mut incomplete, good_row, super::now()?);
        let primary = wanted[turn.index];
        let late = turn.compare
            && options
                .deadline
                .is_some_and(|at| super::now().is_ok_and(|n| n >= at));
        if !turn.compare || late {
            deferred += u64::from(late);
            // What failed last time and is left over is still not done.
            incomplete |= late && book.unsettled(&turn.key);
            rows.extend(book.rows(&turn.key));
            continue;
        }
        open = Some(book.start(&turn, &rows, &mut incomplete, super::now()?));
        if primary.contributed
            || contributed
                .classify(&placement.source.origin, &primary.path)
                .is_some()
        {
            rows.push(json!({"source":primary.path, "state":"contributed-project", "note":"R10, R11: somebody else's project has no copies of ours"}));
            continue;
        }
        let declared = placement
            .repositories
            .iter()
            .find(|r| r.source_id == primary.id);
        // The derive policy's exclusions (scratch and probe repositories) hold for EVERY provider, not
        // only for the derived Bitbucket and GitLab rows: an undeclared, excluded primary gets no copy
        // settings anywhere (a declared row is the owner's explicit word and stays).
        if declared.is_none()
            && placement
                .derive
                .as_ref()
                .is_some_and(|derive| cfrgp::native::derive::is_excluded(derive, &primary.path))
        {
            rows.push(json!({"source":primary.path, "state":"excluded", "note":"derive.exclude: this repository has no copies"}));
            continue;
        }
        // What a Bitbucket copy's description may link to: the GitHub copy of this primary
        // when anyone can see it (GitHub is read before Bitbucket), and whether the primary
        // has wiki pages at all (read once, only when a link needs it).
        let mut github_public: Option<(String, bool)> = None;
        let mut wiki_pages: Option<bool> = None;
        // The push mirrors Forgejo holds for this primary, read once and only for an apply: a
        // copy is written only when one of them is ours (`owned_by`, R56) and points at it.
        let mut mirrors_cache: Option<Vec<Value>> = None;
        for (provider, name, origin, token_env) in PROVIDERS {
            if options.provider.as_deref().is_some_and(|only| only != name) {
                continue;
            }
            if provider == Provider::Bitbucket && !creds.available(token_env) {
                if !bitbucket_logged {
                    eprintln!("Bitbucket: skipped: no Bitbucket credential mounted");
                    bitbucket_logged = true;
                }
                continue;
            }
            let dest = declared.and_then(|r| {
                r.destinations
                    .iter()
                    .find(|d| d.provider == provider)
                    .map(|d| (r, d))
            });
            let (path, endpoint, hold) = match dest {
                Some((repo, d)) => {
                    let mut live = repo.clone();
                    live.path = primary.path.clone();
                    (
                        live.destination_path(d),
                        d.endpoint.clone(),
                        d.hold.clone().or(repo.hold.clone()),
                    )
                }
                // No destination declared on this forge: the copy sits at the primary's path,
                // and a hold on the repository holds it too.
                None => (
                    primary.path.clone(),
                    Endpoint {
                        origin: origin.into(),
                        token_env: token_env.into(),
                    },
                    declared.and_then(|r| r.hold.clone()),
                ),
            };
            if contributed.classify(&endpoint.origin, &path).is_some() {
                rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"contributed-project", "note":"R10, R11: this location is somebody else's project"}));
                continue;
            }
            let org = path.split('/').next().unwrap_or_default().to_string();
            if provider == Provider::Github && flagged_orgs.contains(&org) {
                rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"skipped", "reason":"flagged-org-no-app-installation"}));
                continue;
            }
            let count = counts.entry((name.into(), org.clone())).or_default();
            if let Some(why) = stopped.get(name) {
                rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"stopped-by-service", "reason":why}));
                continue;
            }
            let target = Target {
                provider,
                endpoint,
                path: path.clone(),
            };
            // A failed read of our own primary (Forgejo) fails this row only: it is no refusal
            // by the copy's forge, so that forge keeps going.
            let mut on_primary = false;
            let outcome = (|| -> Result<Value> {
                let Some(seen) = observe(&mut io, &target)? else {
                    // A missing copy that was never meant to exist is no finding: a declared hold covers it, or the
                    // primary has no commit yet (the native step reports the same repositories as `empty`).
                    // The branch is read only when no hold already answers.
                    let excepted = hold.is_some()
                        || declared_exception(&placement, declared, dest.map(|(_, d)| d));
                    let empty = !excepted
                        && cfgj::native::branch_head(
                            &mut io,
                            &placement.source,
                            &primary.path,
                            &primary.settings.default_branch,
                        )
                        .inspect_err(|_| on_primary = true)?
                        .is_none();
                    let state = missing_copy_state(
                        excepted
                            || (provider == Provider::Github
                                && never_copied.contains(&primary.path.to_ascii_lowercase())),
                        empty,
                        // A GitHub copy the gate manages (its catalogue lists it) is created by the gate under its own
                        // budgets: it is waiting for the gate, not a failure.
                        provider == Provider::Github
                            && github_copy_owned(&primary.path, dest.map(|(_, d)| d), &gate_repos),
                    );
                    if state != "held-by-declaration" && state != "empty" {
                        count.absent += 1;
                    }
                    return Ok(
                        json!({"source":primary.path, "provider":name, "destination":path, "state":state}),
                    );
                };
                count.copies += 1;
                let wiki_repo = provider != Provider::Github
                    || seen.private != Some(false)
                    || github_wiki_repo_exists(&path);
                if provider == Provider::Github
                    && seen.private == Some(false)
                    && !options
                        .github_paused_dir
                        .as_ref()
                        .is_some_and(|dir| dir.join(&org).exists())
                {
                    github_public = Some((path.clone(), seen.issues == Some(true)));
                }
                // ONE writer of descriptions: the wanted text, links included, comes from
                // `links::copy_description`; the planner only compares it.
                if provider != Provider::Gitlab && primary.has_wiki && wiki_pages.is_none() {
                    wiki_pages = Some(
                        cfgj::native::wiki_exists(&mut io, &placement.source, &primary.path)
                            .inspect_err(|_| on_primary = true)?,
                    );
                }
                let copy_wiki =
                    provider == Provider::Github && seen.private == Some(false) && wiki_repo;
                let facts = links::Facts {
                    provider,
                    private: primary.settings.private,
                    forge_origin: &placement.source.origin,
                    source_path: &primary.path,
                    issues: primary.issues,
                    wiki: wiki_pages.unwrap_or(false),
                    github: github_public.as_ref().map(|(path, issues)| PublicGithub {
                        path,
                        issues: *issues,
                        wiki: false,
                    }),
                    copy_wiki,
                };
                let mut wanted = primary.settings.clone();
                wanted.description = links::copy_description(&primary.settings.description, &facts);
                // The one exception: a repository an unfinished move created keeps the move's marker.
                let recorded = dest.and_then(|(_, d)| d.repository_id.as_deref());
                if let Some(marker) = seen.description.as_ref().filter(|text| {
                    provider == Provider::Bitbucket && marks_a_move(&io, recorded, text)
                }) {
                    wanted.description.clone_from(marker);
                }
                let mut plan = settings::plan_with_wiki_repo(provider, &wanted, &seen, wiki_repo);
                // A copy is archived only once it carries everything the primary has.
                // One that already is, and is opened to be closed, goes back as it was.
                if seen.archived != Some(true)
                    && plan.changes.iter().any(|c| c.field == Field::Archive)
                {
                    let want = cfgj::native::branch_head(
                        &mut io,
                        &placement.source,
                        &primary.path,
                        &primary.settings.default_branch,
                    )
                    .inspect_err(|_| on_primary = true)?;
                    let has = head(&mut io, &target, &primary.settings.default_branch)?;
                    if want.is_none() || want != has {
                        plan.changes.retain(|c| c.field != Field::Archive);
                        plan.held.push(settings::Held {
                            field: Field::Archive,
                            reason: "copy-not-yet-at-the-primary-head",
                            wanted: json!(true),
                        });
                    }
                }
                for held in &plan.held {
                    *count.held_by.entry(held.reason.into()).or_default() += 1;
                }
                for field in &plan.unsupported {
                    *count.unsupported.entry(field_name(*field)).or_default() += 1;
                }
                for change in &plan.changes {
                    *count.by_field.entry(field_name(change.field)).or_default() += 1;
                }
                if !plan.held.is_empty() {
                    count.held += 1;
                }
                if plan.changes.is_empty() {
                    if plan.held.is_empty() {
                        count.converged += 1;
                    }
                    return Ok(row(&primary.path, name, &path, "converged", &plan, None));
                }
                count.to_change += 1;
                // A public copy of a private repository waits for nothing but the GitHub gate's stops.
                let closing = settings::closes(&plan);
                let gate_owned = provider == Provider::Github
                    && github_copy_owned(&primary.path, dest.map(|(_, d)| d), &gate_repos);
                if !write {
                    let mut planned = row(&primary.path, name, &path, "planned", &plan, None);
                    if closing {
                        planned["exposed"] = json!(true);
                    }
                    if provider == Provider::Github {
                        planned["owned"] = json!(gate_owned);
                        planned["paused"] = json!(options
                            .github_paused_dir
                            .as_ref()
                            .is_some_and(|dir| dir.join(&org).exists()));
                    }
                    return Ok(planned);
                }
                // A declared hold wins, over visibility too: nothing is written, a person is told.
                if let Some(why) = closing.then(|| held_open(hold.as_deref())).flatten() {
                    return Ok(exposed(&primary.path, name, &path, &plan, &why));
                }
                if mirrors_cache.is_none() && provider != Provider::Github {
                    mirrors_cache = Some(match declared {
                        Some(repo) => {
                            let mut live = repo.clone();
                            live.path = primary.path.clone();
                            cfgj::native::Mirrors {
                                endpoint: &placement.source,
                                repository: &live,
                            }
                            .list(&mut io)
                            .inspect_err(|_| on_primary = true)?
                        }
                        None => Vec::new(),
                    });
                }
                let owned = gate_owned
                    || (provider != Provider::Github
                        && declared.is_some_and(|repo| {
                            let mut live = repo.clone();
                            live.path = primary.path.clone();
                            let wanted = format!(
                                "{}/{}",
                                copy_host(provider, &target.endpoint.origin),
                                path
                            );
                            mirrors_cache.iter().flatten().any(|m| {
                                owned_by(&live, placement.copy.as_ref(), m)
                                    && m["remote_address"]
                                        .as_str()
                                        .and_then(cfrgf::replicate::address_of)
                                        .is_some_and(|a| a.eq_ignore_ascii_case(&wanted))
                            })
                        }));
                // Not owned by a mirror yet, but a copy the placement declares is ours to close.
                if !owned && closing && dest.is_some() {
                    keep_closing(&mut plan);
                } else if !owned && closing {
                    return Ok(exposed(&primary.path, name, &path, &plan, "not-owned"));
                } else if !owned {
                    count.not_owned += 1;
                    let mut not_owned = row(&primary.path, name, &path, "not-owned", &plan, None);
                    if should_own(
                        &placement,
                        declared,
                        dest.map(|(_, d)| d),
                        provider,
                        hold.as_deref(),
                    ) {
                        not_owned["should_own"] = json!(true);
                        not_owned["reason"] = json!(
                            "no push mirror points at the copy yet: native creates it on its next pass; a finding once this lasts longer than the lag limit"
                        );
                    }
                    return Ok(not_owned);
                }
                let gate = gates.entry(name).or_insert_with(|| {
                    pace::Gate::for_service(name, options.min_interval_secs, options.max_requests)
                });
                if let Some(why) = refused(
                    options,
                    provider,
                    hold.as_deref(),
                    written,
                    budget,
                    gate.spent(),
                ) {
                    // The run's write budget does not keep a copy public (a hold was answered above).
                    let stopped = refused(options, provider, None, 0, usize::MAX, false);
                    if !closing {
                        return Ok(row(&primary.path, name, &path, why, &plan, None));
                    }
                    if let Some(why) = stopped {
                        return Ok(exposed(&primary.path, name, &path, &plan, why));
                    }
                    keep_closing(&mut plan);
                }
                let mut paced = pace::Paced {
                    inner: &mut io,
                    gate,
                    clock: &mut clock,
                };
                let applied = match provider {
                    Provider::Github => {
                        cghb::settings::apply(&mut paced, &target, &primary.settings, &plan.changes)
                    }
                    Provider::Gitlab => {
                        cglb::settings::apply(&mut paced, &target, &primary.settings, &plan.changes)
                    }
                    Provider::Bitbucket => {
                        cbkt::settings::apply(&mut paced, &target, &primary.settings, &plan.changes)
                    }
                };
                written += 1;
                let applied = match applied {
                    Ok(applied) => applied,
                    // The credential lacks the right to change this copy (R65: the GitHub App holds
                    // `Administration: read`): the row is drift, named by field and wanted value in
                    // `plan`, reported and not failed. The run goes on with the next repository.
                    Err(error)
                        if closing && error.to_string().contains(cfrgf::http::REFUSED_MARK) =>
                    {
                        return Ok(exposed(&primary.path, name, &path, &plan, "HTTP 403"));
                    }
                    Err(error) if error.to_string().contains(cfrgf::http::REFUSED_MARK) => {
                        let mut drift = row(&primary.path, name, &path, "drift", &plan, None);
                        drift["refused"] =
                            json!("HTTP 403: the credential may not change these settings");
                        return Ok(drift);
                    }
                    // The service's request budget ran out in the middle of this copy: the rest waits for the next run.
                    Err(error) if closing && error.to_string().contains(pace::BUDGET_MARK) => {
                        return Ok(exposed(
                            &primary.path,
                            name,
                            &path,
                            &plan,
                            "request budget spent",
                        ));
                    }
                    Err(error) if error.to_string().contains(pace::BUDGET_MARK) => {
                        return Ok(row(
                            &primary.path,
                            name,
                            &path,
                            "write-budget-spent",
                            &plan,
                            None,
                        ));
                    }
                    Err(error) => return Err(error),
                };
                count.changed += 1;
                let applied = serde_json::to_value(applied)?;
                let closed = closing
                    && applied.as_array().is_some_and(|done| {
                        done.iter()
                            .any(|a| a["field"] == "visibility" && a["outcome"] == "applied")
                    });
                if closing && !closed {
                    let mut row = exposed(
                        &primary.path,
                        name,
                        &path,
                        &plan,
                        "the forge did not take it",
                    );
                    row["applied"] = applied;
                    return Ok(row);
                }
                let mut row = row(&primary.path, name, &path, "applied", &plan, Some(applied));
                if closed {
                    eprintln!(
                        "cfrg settings: CLOSED: {name} {path} was public, {} is private",
                        primary.path
                    );
                    row["closed"] = json!("the copy was public, the repository is private");
                }
                Ok(row)
            })();
            match outcome {
                Ok(value) => {
                    let state = value["state"].as_str().unwrap_or_default();
                    incomplete |= is_finding(state)
                        || value["held"].as_array().is_some_and(|h| !h.is_empty());
                    // The lag book: a copy with corrections not yet written is pending, a converged or written one is forgotten.
                    let key = lag_key(&value);
                    match state {
                        "planned" | "exposed" | "write-budget-spent" | "gate-rate-limited"
                        | "gate-kill-switch" => lag.observe(&key, true, started),
                        // A copy native should own but does not yet is pending too; once it is no longer expected it is forgotten.
                        "not-owned" => lag.observe(&key, value["should_own"] == true, started),
                        "converged" | "applied" => lag.observe(&key, false, started),
                        _ => {}
                    }
                    rows.push(value);
                }
                Err(error) => {
                    let message = error.to_string();
                    // The GitHub copy does not exist yet (the gate creates it under its own budgets) while the App is
                    // installed on its owner: pending, not an error. A missing installation stays an error.
                    if message.contains(cghb::relay::REPOSITORY_ABSENT) {
                        rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"pending", "reason":"copy-not-created-yet"}));
                        continue;
                    }
                    // A refusal by the forge (auth, rate limit with or without `retry-after`, plan, server) stops that forge for
                    // the rest of the run: no retry, the window is recorded in the state. It is "stopped by the service", not a
                    // failure of this copy: the lag report turns it red once a correction is more than a day old.
                    // (`expect` failures, like a 422 on one repository, name the status too but
                    // are no refusal: only the transport's "stopped without retry" is.)
                    if !on_primary
                        && (message.contains("stopped without retry")
                            || message.contains("hold for"))
                    {
                        stopped.insert(name, message.clone());
                        rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"stopped-by-service", "reason":message}));
                        continue;
                    }
                    counts.entry((name.into(), org)).or_default().errors += 1;
                    incomplete = true;
                    let side = if on_primary { "primary" } else { "copy" };
                    rows.push(json!({"source":primary.path, "provider":name, "destination":path, "state":"error", "on":side, "error":message}));
                }
            }
        }
    }

    book.close(open.take(), &rows, &mut incomplete, good_row, super::now()?);
    if deferred > 0 {
        eprintln!("cfrg settings: {deferred} repositories left for the next run (deadline)");
    }

    // A whole run also forgets what no row can still be pending for: a copy that was once planned and is now absent, waiting
    // for the gate, held or gone kept its entry for good, and the run failed on its age every night.
    if options.repository.is_none() && deferred == 0 {
        lag.retain(
            &rows
                .iter()
                .filter(|r| may_be_pending(r))
                .map(lag_key)
                .collect(),
        );
    }

    let mut summary = serde_json::Map::new();
    let mut totals: BTreeMap<String, Count> = BTreeMap::new();
    for ((provider, org), count) in &counts {
        summary
            .entry(provider.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .map(|orgs| orgs.insert(org.clone(), count.to_json()));
        let total = totals.entry(provider.clone()).or_default();
        total.copies += count.copies;
        total.absent += count.absent;
        total.converged += count.converged;
        total.to_change += count.to_change;
        total.changed += count.changed;
        total.held += count.held;
        total.errors += count.errors;
        for (k, v) in &count.by_field {
            *total.by_field.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &count.held_by {
            *total.held_by.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &count.unsupported {
            *total.unsupported.entry(k.clone()).or_default() += v;
        }
    }
    let totals: serde_json::Map<String, Value> = totals
        .iter()
        .map(|(provider, count)| (provider.clone(), count.to_json()))
        .collect();
    // What is left, in one object: only `errors` and `absent` are findings. A declared hold, a copy the GitHub gate has not
    // created yet or has paused, are waiting states that exit 0.
    let (pending, oldest) = judged(
        &lag,
        options.repository.as_deref(),
        &rows,
        pace::Clock::now(&clock),
    );
    if write {
        // Without the saved ages the lag alert below never fires: that is not a complete run.
        if let Err(error) = lag.save(&lag_file) {
            eprintln!("lag file {} not written: {error}", lag_file.display());
            incomplete = true;
        }
    }
    // A pending correction older than a day is a finding: copies must never lag more than that.
    if oldest > pace::MAX_LAG_SECS {
        incomplete = true;
    }
    let mut digest = digest(&rows);
    digest["deferred"] = json!(deferred);
    if !stamps.is_null() {
        digest["stamps"] = stamps;
    }
    digest["pending"] = json!(pending);
    digest["oldest_pending_hours"] = json!(oldest / 3600);
    digest["requests"] = json!(gates.values().map(pace::Gate::used).sum::<u64>());
    eprintln!("cfrg settings: {digest}");
    let services = services_digest(
        &rows,
        &lag,
        pace::Clock::now(&clock),
        &stopped.keys().copied().collect::<Vec<_>>(),
    );
    cfrgl::emit_digest(&json!({
        "services": services,
        "errors": digest["errors"].as_u64().unwrap_or(0) + digest["absent"].as_u64().unwrap_or(0),
        "declared": digest["declared"],
        "empty": digest["empty"],
        "waiting_for_gate": digest["waiting_for_gate"],
        "deferred": deferred,
        "stopped_by_service": digest["stopped_by_service"],
        "pending_corrections": pending,
        "oldest_pending_hours_max": oldest / 3600,
    }));
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "complete": !incomplete, "applied": write, "digest": digest,
            "totals": totals, "by_organisation": summary, "copies": rows,
        }))?
    );
    if incomplete && write {
        return Err("Some copies were not brought in line; see the report".into());
    }
    Ok(())
}

/// What this run answers for: the whole lag book, or, for a run of one repository, the entries of the copies it looked at. A
/// run of one repository forgets nothing, so another repository's old entry in its book made every placement fail.
fn judged(lag: &pace::Lag, repository: Option<&str>, rows: &[Value], now: u64) -> (u64, u64) {
    if repository.is_none() {
        return lag.report(now);
    }
    let mine: Vec<u64> = rows
        .iter()
        .map(lag_key)
        .collect::<std::collections::BTreeSet<_>>()
        .iter()
        .filter_map(|key| lag.age_of(key, now))
        .collect();
    (mine.len() as u64, mine.into_iter().max().unwrap_or(0))
}

/// Whether a copy in this row's state may still have corrections waiting: they are planned or held back by a budget, the gate
/// or a stop, or this run could not tell.
fn may_be_pending(row: &Value) -> bool {
    match row["state"].as_str() {
        Some(
            "planned" | "write-budget-spent" | "gate-rate-limited" | "gate-kill-switch"
            | "stopped-by-service" | "error" | "drift" | "exposed",
        ) => true,
        Some("not-owned") => row["should_own"] == true,
        _ => false,
    }
}

/// Whether a copy row lets its repository be stamped: only a copy with nothing left to write or to find out.
/// Of the changes of a copy that must be closed, only those that close it (and archive it again).
fn keep_closing(plan: &mut Plan) {
    plan.changes.retain(|c| {
        matches!(
            c.field,
            Field::Unarchive | Field::Visibility | Field::Archive
        )
    });
}

/// Why a public copy of a private repository is left as it is, when a hold is declared for it.
fn held_open(hold: Option<&str>) -> Option<String> {
    hold.map(|why| format!("held by declaration: {why}"))
}

/// The row of a public copy of a private repository that this run did not close: a finding.
fn exposed(source: &str, provider: &str, destination: &str, plan: &Plan, why: &str) -> Value {
    eprintln!("cfrg settings: EXPOSED: {provider} {destination} is public, {source} is private; not closed: {why}");
    let mut row = row(source, provider, destination, "exposed", plan, None);
    row["reason"] = json!(why);
    row
}

fn good_row(row: &Value) -> bool {
    matches!(
        row["state"].as_str(),
        Some("converged" | "held-by-declaration" | "empty" | "excluded" | "contributed-project")
    )
}

fn row(
    source: &str,
    provider: &str,
    destination: &str,
    state: &str,
    plan: &Plan,
    applied: Option<Value>,
) -> Value {
    let mut row =
        json!({"source":source, "provider":provider, "destination":destination, "state":state});
    if !plan.converged() || !plan.unsupported.is_empty() {
        row["plan"] = plan.to_json();
    }
    if let Some(applied) = applied {
        row["applied"] = applied;
    }
    row
}

/// Whether `<repo>.wiki.git` of a public GitHub copy can be read (anonymous `git ls-remote`, no
/// credential; GitHub creates the repository with the first wiki page). Any failure counts as
/// "not there", so the copy is treated like a private one until a later run sees it.
fn github_wiki_repo_exists(path: &str) -> bool {
    wiki_answers(&format!("https://github.com/{path}.wiki.git"), 30)
}

/// `git ls-remote` of `url` reads it. A server that stops answering for `stall_seconds` ends the read (git alone waits for
/// good, and the whole pass with it).
fn wiki_answers(url: &str, stall_seconds: u32) -> bool {
    std::process::Command::new("git")
        .args(["ls-remote", "--exit-code", "--", url, "HEAD"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_HTTP_LOW_SPEED_LIMIT", "1")
        .env("GIT_HTTP_LOW_SPEED_TIME", stall_seconds.to_string())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The host a copy's address on this forge starts with (as `address_of` prints it).
fn copy_host(provider: Provider, origin: &str) -> String {
    match provider {
        Provider::Github => "github.com".into(),
        Provider::Bitbucket => "bitbucket.org".into(),
        Provider::Gitlab => origin
            .split_once("://")
            .map_or(origin, |(_, rest)| rest)
            .trim_end_matches('/')
            .to_ascii_lowercase(),
    }
}

/// Why a write must wait, if it must. GitHub honours the write gate's kill switch and GitHub's own wait.
fn refused(
    options: &Options,
    provider: Provider,
    hold: Option<&str>,
    written: usize,
    budget: usize,
    service_spent: bool,
) -> Option<&'static str> {
    if hold.is_some() {
        return Some("held-by-declaration");
    }
    if provider == Provider::Github {
        if options
            .github_kill_switch
            .as_ref()
            .is_some_and(|p| p.exists())
        {
            return Some("gate-kill-switch");
        }
        if options
            .github_paused_dir
            .as_ref()
            .is_some_and(|dir| cfrgg::gate::rate_limited_now(dir))
        {
            return Some("gate-rate-limited");
        }
    }
    (written >= budget || service_spent).then_some("write-budget-spent")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_never_copied_repositories_come_from_orgs_json_beside_the_catalogue() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = dir.path().join("gate-config.json");
        let orgs = dir.path().join("orgs.json");
        assert!(never_copied(Some(&catalog)).is_empty());
        std::fs::write(&orgs, r#"{"orgs":{}}"#).unwrap();
        assert!(never_copied(Some(&catalog)).is_empty());
        std::fs::write(&orgs, r#"{"orgs":{},"never_copy":["Org/Secrets"]}"#).unwrap();
        assert_eq!(never_copied(Some(&catalog)), ["org/secrets"]);
        assert!(never_copied(None).is_empty());
    }

    #[test]
    fn the_marker_of_an_unfinished_move_is_not_a_description_to_correct() {
        struct Notes(bool);
        impl Transport for Notes {
            fn send(&mut self, _: cfrgf::http::Request) -> cfrgl::Result<cfrgf::http::Response> {
                unreachable!()
            }
            fn recorded(&self, kind: &str, _: &str) -> Option<String> {
                (self.0 && kind == "bitbucket-transfer-done").then(|| "1".into())
            }
        }
        let marker = "cfrg-transfer-from:{old}";
        assert!(marks_a_move(&Notes(false), Some("{old}"), marker));
        // Done, or the placement already names the new repository: the real description goes on again.
        assert!(!marks_a_move(&Notes(true), Some("{old}"), marker));
        assert!(!marks_a_move(&Notes(false), Some("{new}"), marker));
        assert!(!marks_a_move(&Notes(false), Some("{old}"), "A project"));
    }

    #[test]
    fn a_wiki_server_that_never_answers_does_not_hold_the_pass() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x.wiki.git", listener.local_addr().unwrap());
        // Accepted by the kernel, never answered; the listener lives until the end of the test.
        let (send, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(wiki_answers(&url, 2)));
        assert_eq!(
            answer.recv_timeout(std::time::Duration::from_secs(60)),
            Ok(false),
            "the read did not give up"
        );
        drop(listener);
    }

    #[test]
    fn a_missing_copy_or_a_flagged_organisation_is_not_stamped() {
        for state in ["absent", "skipped"] {
            assert!(!good_row(&json!({"state":state})), "{state}");
        }
        assert!(good_row(&json!({"state":"converged"})));
    }

    #[test]
    fn a_whole_run_forgets_the_lag_of_copies_that_cannot_be_pending_any_more() {
        let mut lag = pace::Lag::default();
        for source in ["o/planned", "o/waiting", "o/gone", "o/owned-later"] {
            lag.observe(&format!("github:{source}"), true, 1);
        }
        let rows = [
            json!({"provider":"github", "source":"o/planned", "state":"planned"}),
            json!({"provider":"github", "source":"o/waiting", "state":"waiting-for-gate"}),
            json!({"provider":"github", "source":"o/owned-later", "state":"not-owned", "should_own":false}),
        ];
        lag.retain(
            &rows
                .iter()
                .filter(|r| may_be_pending(r))
                .map(lag_key)
                .collect(),
        );
        assert_eq!(lag.report(11), (1, 10));
    }

    #[test]
    fn a_run_of_one_repository_is_not_judged_by_anothers_old_entry() {
        let mut lag = pace::Lag::default();
        lag.observe("bitbucket:o/old", true, 0);
        lag.observe("bitbucket:o/mine", true, 90);
        let rows = [json!({"provider":"bitbucket", "source":"o/mine", "state":"planned"})];
        assert_eq!(judged(&lag, Some("o/mine"), &rows, 100), (1, 10));
        assert_eq!(judged(&lag, None, &rows, 100), (2, 100));
    }

    fn options(dir: &std::path::Path, provider: Option<&str>) -> Options {
        let placement = dir.join("placement.json");
        std::fs::write(
            &placement,
            r#"{"schema":1,"source":{"origin":"https://forge.example","token_env":"T"},"repositories":[]}"#,
        )
        .unwrap();
        Options {
            placement,
            state: dir.join("state.json"),
            credentials_dir: None,
            repository: None,
            provider: provider.map(String::from),
            existing_only: false,
            operation: super::super::Operation::Settings,
            apply: true,
            stamps: None,
            deadline: None,
            skip_copy: false,
            max_writes: None,
            min_interval_secs: None,
            max_requests: None,
            lag_dir: None,
            github_kill_switch: None,
            github_paused_dir: None,
            github_gate_catalog: None,
            identities: None,
            copies_from: None,
            operator: None,
            wiki_key: None,
            wiki_known_hosts: None,
            wiki_key_id: None,
            wiki_max_pushes: 20,
            wiki_push_gap_secs: 2,
        }
    }

    #[test]
    fn a_public_copy_of_a_private_repository_is_closed_alone_or_reported() {
        let change = |field| settings::Change {
            field,
            from: json!(null),
            to: json!(null),
        };
        let mut plan = Plan {
            changes: vec![
                change(Field::Visibility),
                change(Field::Description),
                change(Field::Archive),
            ],
            ..Plan::default()
        };
        assert!(settings::closes(&plan));
        keep_closing(&mut plan);
        let kept: Vec<_> = plan.changes.iter().map(|c| c.field).collect();
        assert_eq!(kept, [Field::Visibility, Field::Archive]);
        let row = exposed("o/r", "gitlab", "o/r", &plan, "not-owned");
        assert_eq!(row["state"], "exposed");
        assert!(is_finding("exposed") && !good_row(&row) && may_be_pending(&row));
        assert_eq!(digest(&[row])["errors"], 1);
    }

    #[test]
    fn a_declared_hold_keeps_a_public_copy_as_it_is_and_reports_it() {
        assert_eq!(held_open(None), None);
        let why = held_open(Some("hands off until the owner says so")).unwrap();
        let plan = Plan::default();
        let row = exposed("o/r", "bitbucket", "o/r", &plan, &why);
        assert_eq!(
            row["reason"],
            "held by declaration: hands off until the owner says so"
        );
        assert!(row.get("applied").is_none());
        assert!(is_finding(row["state"].as_str().unwrap()));
    }

    #[test]
    fn a_profile_or_unpointered_lfs_repository_is_a_declared_exception_on_every_forge() {
        let document = |content: &str, external: &str| {
            format!(
                r#"{{"schema":1,"source":{{"origin":"https://forge.example","token_env":"T"}},"external_content":{external},"repositories":[{{"path":"o/r","source_id":1,"private":false,"default_branch":"main","content":"{content}","hold":null,"destinations":[
                {{"provider":"bitbucket","endpoint":{{"origin":"https://api.bitbucket.org","token_env":"B"}},"path":"o/r","namespace":"PUB","repository_id":null,"mirror_user":"u","password_env":"B","use_ssh":true,"interval_seconds":3600,"branch_filter":"","hold":null,"absent":false,"remote_name":null}}]}}]}}"#
            )
        };
        let check = |content: &str, external: &str| {
            let placement =
                Placement::from_document(document(content, external).as_bytes()).unwrap();
            let repo = &placement.repositories[0];
            (
                declared_exception(&placement, Some(repo), Some(&repo.destinations[0])),
                declared_exception(&placement, Some(repo), None),
            )
        };
        // A profile repository: no copy on the declared forge and none on the forges that declare nothing.
        assert_eq!(check("profile", "{}"), (true, true));
        // LFS without a pointers-only declaration: an exception; with it, the declared forge is a real copy.
        assert_eq!(check("lfs", "{}"), (true, true));
        assert_eq!(
            check("lfs", r#"{"o/r":{"bitbucket":"pointers-only"}}"#),
            (false, false)
        );
        // An ordinary repository whose copy is missing stays a finding, declared on the forge or not.
        assert_eq!(check("native-git", "{}"), (false, false));
        let placement = Placement::from_document(document("native-git", "{}").as_bytes()).unwrap();
        assert!(!declared_exception(&placement, None, None));
    }

    #[test]
    fn declared_holds_and_the_gates_waiting_states_are_not_findings() {
        for waiting in [
            "held-by-declaration",
            "empty",
            "waiting-for-gate",
            "gate-rate-limited",
            "gate-kill-switch",
            "converged",
        ] {
            assert!(!is_finding(waiting), "{waiting}");
        }
        for finding in ["absent", "planned", "write-budget-spent"] {
            assert!(is_finding(finding), "{finding}");
        }
        assert_eq!(absent_state(true), "waiting-for-gate");
        assert_eq!(
            absent_state(false),
            "absent",
            "a copy nobody will create stays red"
        );
    }

    #[test]
    fn the_services_digest_sorts_copies_per_forge_and_carries_the_lag() {
        let row = |p: &str, s: &str| json!({"provider": p, "state": s});
        let rows = vec![
            row("github", "converged"),
            row("github", "waiting-for-gate"),
            row("github", "drift"),
            row("gitlab", "applied"),
            row("gitlab", "write-budget-spent"),
            row("bitbucket", "absent"),
            json!({"provider": "bitbucket", "source": "o/x", "state": "not-owned", "should_own": true}),
        ];
        let mut lag = pace::Lag::default();
        lag.observe("bitbucket:o/x", true, 900);
        lag.observe("github:o/a", true, 100);
        lag.observe("gitlab:o/b", true, 400);
        let d = services_digest(&rows, &lag, 1000, &["github"]);
        assert_eq!(
            d["github"],
            json!({"in_line":1,"waiting":1,"failing":1,"pending":1,"oldest_age_seconds_max":900,"stopped_max":1})
        );
        assert_eq!(d["gitlab"]["in_line"], 1);
        assert_eq!(d["gitlab"]["waiting"], 1);
        assert_eq!(d["gitlab"]["oldest_age_seconds_max"], 600);
        assert_eq!(d["gitlab"]["stopped_max"], 0);
        // A young not-owned copy that native should own waits for native's next pass; it is not failing yet.
        assert_eq!(d["bitbucket"]["failing"], 1);
        assert_eq!(d["bitbucket"]["waiting"], 1);
        assert_eq!(d["bitbucket"]["pending"], 1);
    }

    #[test]
    fn a_not_owned_copy_native_should_own_fails_only_after_the_lag_limit() {
        let owned = json!({"provider": "bitbucket", "source": "o/x", "state": "not-owned", "should_own": true});
        let unowned = json!({"provider": "bitbucket", "source": "o/x", "state": "not-owned"});
        let mut lag = pace::Lag::default();
        // Not in the lag book at all (not observed): not failing.
        assert!(!not_owned_is_failing(&owned, &lag, 10_000));
        lag.observe("bitbucket:o/x", true, 1000);
        let young = 1000 + pace::MAX_LAG_SECS;
        let old = young + 1;
        assert!(!not_owned_is_failing(&owned, &lag, young));
        assert!(not_owned_is_failing(&owned, &lag, old));
        // A copy native should not own (profile, GitHub, hold) never fails.
        assert!(!not_owned_is_failing(&unowned, &lag, old));
        // The digest counts it as failing, and no longer as waiting, once it is old.
        let d = services_digest(std::slice::from_ref(&owned), &lag, old, &[]);
        assert_eq!(
            (
                d["bitbucket"]["failing"].as_u64(),
                d["bitbucket"]["waiting"].as_u64()
            ),
            (Some(1), Some(0))
        );
        let d = services_digest(std::slice::from_ref(&owned), &lag, young, &[]);
        assert_eq!(
            (
                d["bitbucket"]["failing"].as_u64(),
                d["bitbucket"]["waiting"].as_u64()
            ),
            (Some(0), Some(1))
        );
        // The run turns red through the lag limit once the book has held it longer than that.
        let (pending, oldest) = lag.report(old);
        assert_eq!(pending, 1);
        assert!(oldest > pace::MAX_LAG_SECS);
    }

    #[test]
    fn not_owned_is_failing_only_when_native_should_own_the_copy() {
        let document = |content: &str, provider: &str, absent: bool| {
            format!(
                r#"{{"schema":1,"source":{{"origin":"https://forge.example","token_env":"T"}},"repositories":[{{"path":"o/r","source_id":1,"private":false,"default_branch":"main","content":"{content}","hold":null,"destinations":[
                {{"provider":"{provider}","endpoint":{{"origin":"https://api.example","token_env":"P"}},"path":"o/r","namespace":"PUB","repository_id":null,"mirror_user":"u","password_env":"P","use_ssh":true,"interval_seconds":3600,"branch_filter":"","hold":null,"absent":{absent},"remote_name":null}}]}}]}}"#
            )
        };
        let check = |content: &str, provider: &str, absent: bool, hold: Option<&str>| {
            let placement =
                Placement::from_document(document(content, provider, absent).as_bytes()).unwrap();
            let repo = &placement.repositories[0];
            let dest = &repo.destinations[0];
            should_own(
                &placement,
                Some(repo),
                Some(dest),
                match provider {
                    "github" => Provider::Github,
                    "gitlab" => Provider::Gitlab,
                    _ => Provider::Bitbucket,
                },
                hold,
            )
        };
        assert!(check("native-git", "bitbucket", false, None));
        assert!(check("native-git", "gitlab", false, None));
        // A profile repository and GitHub (the gate may own it) stay non-failing.
        assert!(!check("profile", "bitbucket", false, None));
        assert!(!check("native-git", "github", false, None));
        // Absent, held or not-mirrorable destinations are not copies native should own.
        assert!(!check("native-git", "bitbucket", true, None));
        assert!(!check("native-git", "bitbucket", false, Some("held")));
        assert!(!check("lfs", "bitbucket", false, None));
        // A hidden-name repository (any content) and a repository hold are not copies native should own.
        let hidden = Placement::from_document(
            document("native-git", "bitbucket", false)
                .replace(
                    r#""path":"o/r","source_id""#,
                    r#""path":"o/.hidden","source_id""#,
                )
                .as_bytes(),
        )
        .unwrap();
        assert!(!should_own(
            &hidden,
            Some(&hidden.repositories[0]),
            Some(&hidden.repositories[0].destinations[0]),
            Provider::Bitbucket,
            None
        ));
        let repo_held = Placement::from_document(
            document("native-git", "bitbucket", false)
                .replace(
                    r#""hold":null,"destinations""#,
                    r#""hold":"held","destinations""#,
                )
                .as_bytes(),
        )
        .unwrap();
        assert!(!should_own(
            &repo_held,
            Some(&repo_held.repositories[0]),
            Some(&repo_held.repositories[0].destinations[0]),
            Provider::Bitbucket,
            None
        ));
        // The summary keeps profile and GitHub `not-owned` rows non-failing.
        let rows = vec![
            json!({"provider":"gitlab","state":"not-owned"}),
            json!({"provider":"github","state":"not-owned"}),
        ];
        let d = services_digest(&rows, &pace::Lag::default(), 1000, &[]);
        assert_eq!(d["gitlab"]["failing"], 0);
        assert_eq!(d["github"]["failing"], 0);
    }

    #[test]
    fn a_missing_copy_is_a_finding_unless_a_hold_or_an_empty_primary_explains_it() {
        // An empty primary has nothing to copy: not a finding, not an error.
        assert_eq!(missing_copy_state(false, true, false), "empty");
        // A declared exception: the hold wins, even over an empty primary and over the gate.
        assert_eq!(
            missing_copy_state(true, false, false),
            "held-by-declaration"
        );
        assert_eq!(missing_copy_state(true, true, true), "held-by-declaration");
        // A copy that is really missing where one is declared is still a finding; the gate's own wait is not.
        assert_eq!(missing_copy_state(false, false, false), "absent");
        assert!(is_finding(missing_copy_state(false, false, false)));
        assert_eq!(missing_copy_state(false, false, true), "waiting-for-gate");
        assert!(!is_finding(missing_copy_state(false, true, true)));
        assert!(!is_finding(missing_copy_state(true, false, false)));
    }

    #[test]
    fn only_real_absent_rows_become_errors_in_the_run_summary() {
        let rows: Vec<Value> = ["empty", "empty", "held-by-declaration", "absent", "error"]
            .iter()
            .map(|s| json!({"state": s}))
            .collect();
        let d = digest(&rows);
        // The `errors` sent to the daily summary is errors + absent (run, below the digest print).
        assert_eq!(
            d["errors"].as_u64().unwrap() + d["absent"].as_u64().unwrap(),
            2
        );
        assert_eq!(d["empty"], 2);
        assert_eq!(d["declared"], 1);
        // A correction pending longer than the lag threshold still reddens the run, independent of these states.
        assert_eq!(pace::MAX_LAG_SECS, 24 * 3600);
    }

    #[test]
    fn the_digest_counts_each_waiting_kind_apart() {
        let rows: Vec<Value> = [
            "error",
            "absent",
            "absent",
            "held-by-declaration",
            "empty",
            "empty",
            "waiting-for-gate",
            "gate-rate-limited",
            "write-budget-spent",
            "converged",
        ]
        .iter()
        .map(|s| json!({"state": s}))
        .collect();
        assert_eq!(
            digest(&rows),
            json!({"errors":1,"absent":2,"declared":1,"empty":2,"waiting_for_gate":2,"write_budget_spent":1,"stopped_by_service":0})
        );
    }

    #[test]
    fn an_apply_that_reaches_github_needs_the_write_gate_files_before_any_request() {
        let dir = tempfile::tempdir().unwrap();
        for provider in [None, Some("github")] {
            let mut o = options(dir.path(), provider);
            let error = run(&o).unwrap_err().to_string();
            assert!(error.contains("--github-kill-switch"), "{error}");
            o.github_kill_switch = Some(PathBuf::from("/nonexistent/kill"));
            assert!(run(&o)
                .unwrap_err()
                .to_string()
                .contains("--github-paused-dir"));
        }
        // Nothing was opened: no state, no lock.
        assert!(!dir.path().join("state.json").exists());
        assert!(!dir.path().join("state.lock").exists());
    }
}

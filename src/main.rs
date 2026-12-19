//! `cidp`: keeps a Forgejo in its declared state (`configs/forge/forge-state.json`).
//!
//! * `validate`: the declaration alone (with the placement: its agreement with it).
//! * `plan`: GET only; one JSON line per change and per drift, then a summary; exit 3 on drift.
//! * `apply`: the plan's changes for organizations and repositories, each read back (the rest, and the verdict of
//!   `--state-dir`, not yet); `check`: not yet ported.
//! * `forbidden-list`: the forge guard's list, one `owner/repo commit` line per forbidden commit.
//! * `moved-list`: the guard's list of moved repositories, one `destination source commit` line per `moved_from`.
//! * `signed-push-list`: the guard's list, one `owner/repo scheme mode refs keys-list keys-dir` line per `signed_push`.
//!
//! With `--digests FILE`, `plan` and `apply` record each repository's digest after a successful run and read only
//! the repositories it selects (new, changed, or expired); `--full` observes everything again. Without the flag the
//! walk is a full walk, exactly as before. Reads run concurrently behind one adaptive gate (no fixed pace);
//! writes stay serial and are never retried by the transport.
//!
//! Exit status: 0 done; 1 the run failed; 2 a usage error or a mode not yet ported; 3 drift.
mod adaptive;
mod declaration;
mod derive;
mod guard;
mod observe;
mod plan;
mod report;
mod secrets;
mod validate;
mod walk;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_archived;
#[cfg(test)]
mod tests_guards;
#[cfg(test)]
mod tests_protection;
#[cfg(test)]
mod tests_repos;
#[cfg(test)]
mod tests_walk;

use clap::{Parser, ValueEnum};
use declaration::{Declaration, Placement, DECLARATION, PLACEMENT};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// The forge this program keeps. One forge: the declaration is about it.
const FORGE: &str = "https://forge.corbet.ch";
const DRIFT_EXIT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// The declaration alone; with the placement, its agreement with it
    Validate,
    /// GET only: one JSON line per change an apply would make and per drift, then a summary; exit 3 on drift
    Plan,
    /// The plan's changes through the API, each read back (organizations and repositories only so far)
    Apply,
    /// The ccid gate: declaration, ccid policy and live visibility agree on every location (not yet ported)
    Check,
    /// The forge guard's list: one `owner/repo commit` line per declared forbidden commit
    ForbiddenList,
    /// The forge guard's list of moved repositories: one `destination source commit` line per declared `moved_from`
    MovedList,
    /// The forge guard's signed-push list: one `owner/repo scheme mode refs keys-list keys-dir` line per `signed_push`
    SignedPushList,
}

#[derive(Parser, Debug)]
#[command(version, about = "Keeps a Forgejo in its declared state", long_about = None)]
struct Cli {
    mode: Mode,
    /// The declaration (default: configs/forge/forge-state.json of the current directory)
    #[arg(long)]
    declaration: Option<PathBuf>,
    /// The native view of configs/forge/placement.json (default: that file's `native` key, in the current directory)
    #[arg(long)]
    placement: Option<PathBuf>,
    /// The brain's secrets directory (forge API tokens)
    #[arg(
        long,
        env = "FORGE_STATE_SECRETS",
        default_value = "/solid/agents/knowledge/secrets"
    )]
    secrets: PathBuf,
    /// The forge API tokens as plain files named after the forge (instead of --secrets and sops)
    #[arg(long)]
    token_dir: Option<PathBuf>,
    /// Decrypted hook secrets (the unit's runtime directory)
    #[arg(long)]
    secret_dir: Option<PathBuf>,
    /// Keep the CI probe cache here; with apply, publish the verdict here (exit 0 even on failure or drift)
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// check: the ccid policy selection
    #[arg(long)]
    settings: Option<PathBuf>,
    /// check: a directory with a repository SSH key per forge and known_hosts
    #[arg(long)]
    ssh_dir: Option<PathBuf>,
    /// plan, apply: requests per run for the CI derivation (a first plan may read every repository at once)
    #[arg(long, default_value_t = plan::CI_PROBE_BUDGET)]
    ci_probe_budget: u32,
    /// plan, apply: requests per run for reading the rendered workflows of the derived branch protections (a first plan
    /// or apply may take them all)
    #[arg(long, default_value_t = plan::PROTECTION_PROBE_BUDGET)]
    protection_budget: u32,
    /// apply: send every declared hook's secret again (after a rotation of its file)
    #[arg(long)]
    rotate_hook_secrets: bool,
    /// plan, apply: only these repositories (owner/repo), nothing else
    #[arg(long, num_args = 1.., value_name = "OWNER/REPO")]
    only: Vec<String>,
    /// plan, apply: the digests state file; repositories whose digest is
    /// unchanged and unexpired are not read again (without it: a full walk)
    #[arg(long, value_name = "FILE")]
    digests: Option<PathBuf>,
    /// plan, apply: ignore the stored digests and observe every repository
    /// again (new digests are still written)
    #[arg(long)]
    full: bool,
}

fn fail(error: impl std::fmt::Display) -> ExitCode {
    eprintln!("cidp: {error}");
    ExitCode::from(1)
}

fn not_yet(what: &str, slice: &str) -> ExitCode {
    eprintln!("cidp: {what} is not yet ported ({slice}); use scripts/forge-state.py for it");
    ExitCode::from(2)
}

fn read(path: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let declaration_path = cli
        .declaration
        .clone()
        .unwrap_or_else(|| DECLARATION.into());
    let declaration_text = match read(&declaration_path) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let declaration = match Declaration::parse(&declaration_text) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let placement_text = match &cli.placement {
        Some(path) => read(path),
        None => read(&PathBuf::from(PLACEMENT)),
    };
    let placement_text = match placement_text {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let placement = match &cli.placement {
        Some(_) => Placement::parse_native(&placement_text),
        None => Placement::parse_file(&placement_text),
    };
    let placement = match placement {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    if let Err(e) = validate::validate(&declaration, Some(&placement)) {
        return fail(e);
    }
    match cli.mode {
        Mode::ForbiddenList => {
            print!("{}", validate::forbidden_list(&declaration));
            ExitCode::SUCCESS
        }
        Mode::MovedList => {
            print!("{}", validate::moved_list(&declaration));
            ExitCode::SUCCESS
        }
        Mode::SignedPushList => {
            print!("{}", validate::signed_push_list(&declaration));
            ExitCode::SUCCESS
        }
        Mode::Validate => {
            println!(
                "{}",
                report::dumps(&serde_json::Value::Object(obj! {
                    "organizations" => declaration.organizations.len(),
                    "repositories" => declaration.repositories.len(),
                    "state" => "valid"
                }))
            );
            ExitCode::SUCCESS
        }
        Mode::Apply => {
            if cli.state_dir.is_some() {
                // with a state directory apply is a unit that always exits 0 and publishes a verdict
                return not_yet("apply with --state-dir (the verdict)", "slice 7");
            }
            if !cli.only.is_empty() {
                return not_yet("--only", "slice 7");
            }
            if cli.rotate_hook_secrets {
                return not_yet("--rotate-hook-secrets", "slice 4");
            }
            apply_mode(
                &cli,
                &declaration,
                &placement,
                &declaration_text,
                &placement_text,
            )
        }
        Mode::Check => not_yet("check", "slice 7"),
        Mode::Plan => {
            if !cli.only.is_empty() {
                return not_yet("--only", "slice 7");
            }
            plan_mode(
                &cli,
                &declaration,
                &placement,
                &declaration_text,
                &placement_text,
            )
        }
    }
}

/// The transport of a run: the production client behind the adaptive gate.
type Transport = Arc<adaptive::Adaptive<Arc<dyn cidf::http::Http>>>;

/// The one adaptive client of a run (a redirect is read as moved, never followed): an AIMD gate on requests
/// in flight, no fixed pace. The forge and the token beside it.
fn client(cli: &Cli) -> Result<(Transport, cidf::Forge, cidf::Token), String> {
    let token = secrets::token(&cli.secrets, cli.token_dir.as_deref(), "forgejo")?;
    let client = cidf::http::Client::with(cidf::http::Settings {
        user_agent: format!("cidp/{}", env!("CARGO_PKG_VERSION")),
        timeout: Duration::from_secs(30),
        redirects: cidf::http::Redirects::None,
        https_only: true,
        ..cidf::http::Settings::default()
    });
    let forge = cidf::Forge::new(cidf::Kind::Forgejo, FORGE).map_err(|e| e.to_string())?;
    let inner: Arc<dyn cidf::http::Http> = Arc::new(client);
    Ok((Arc::new(adaptive::Adaptive::new(inner)), forge, token))
}

const NOT_YET: &str =
    "hooks, deploy keys, declared branch protections, teams, organization secrets, system hooks and OAuth2 \
     applications are not yet ported";

fn plan_mode(
    cli: &Cli,
    declaration: &Declaration,
    placement: &Placement,
    declaration_text: &str,
    placement_text: &str,
) -> ExitCode {
    let (gate, forge, token) = match client(cli) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    // a plan only looks: its transport refuses everything but GET and HEAD, whatever the code above asks for, and the
    // planner it builds holds no editor
    let admin = cidf::administer(
        forge.clone(),
        Arc::new(cidf::http::ReadOnly(gate.clone())),
        Some(token.clone()),
    );
    eprintln!(
        "cidp: this plan covers the organizations and the repositories (settings, topics, CI, visibility, history, the derived correction of existing branch protections); {NOT_YET}"
    );
    let mut options = options(cli, cli.state_dir.clone(), placement);
    options.declaration_text = Some(declaration_text.to_owned());
    options.placement_text = Some(placement_text.to_owned());
    let admin_maker: Arc<dyn Fn() -> cidf::Admin + Send + Sync> = {
        let forge = forge.clone();
        let gate = gate.clone();
        let token = token.clone();
        Arc::new(move || {
            cidf::administer(
                forge.clone(),
                Arc::new(cidf::http::ReadOnly(gate.clone())),
                Some(token.clone()),
            )
        })
    };
    let mut planner = plan::Planner::new(declaration, &admin, report::Report::stdout(), options);
    planner = planner.with_gate(gate.clone(), admin_maker);
    exit_of(planner.run())
}

/// Apply: the plan's changes for the organizations and the repositories, each read back. This is the one mode that holds
/// an editor; the reads and the writes share one adaptive transport.
fn apply_mode(
    cli: &Cli,
    declaration: &Declaration,
    placement: &Placement,
    declaration_text: &str,
    placement_text: &str,
) -> ExitCode {
    let (gate, forge, token) = match client(cli) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    // the second guard under the typed bodies: no write but a repository's creation may carry a visibility field
    let http: Arc<dyn cidf::http::Http> = Arc::new(guard::NoVisibilityWrite(gate.clone()));
    let admin = cidf::administer(forge.clone(), http.clone(), Some(token.clone()));
    let editor = cidf::editor(forge.clone(), http, Some(token.clone()));
    eprintln!(
        "cidp: this apply covers the organizations and the repositories (description, create, settings, topics, the derived correction of existing branch protections); {NOT_YET}"
    );
    let mut options = options(cli, None, placement);
    options.declaration_text = Some(declaration_text.to_owned());
    options.placement_text = Some(placement_text.to_owned());
    let admin_maker: Arc<dyn Fn() -> cidf::Admin + Send + Sync> = {
        let forge = forge.clone();
        let gate = gate.clone();
        let token = token.clone();
        Arc::new(move || {
            cidf::administer(
                forge.clone(),
                Arc::new(guard::NoVisibilityWrite(gate.clone())),
                Some(token.clone()),
            )
        })
    };
    let mut planner = plan::Planner::with_editor(
        declaration,
        &admin,
        &editor,
        report::Report::stdout(),
        options,
    );
    planner = planner.with_gate(gate.clone(), admin_maker);
    exit_of(planner.run())
}

/// The options of a run: the contributed projects of the placement, the state directory and the two request budgets.
fn options(cli: &Cli, state_dir: Option<PathBuf>, placement: &Placement) -> plan::Options {
    let mut options = plan::Options::new(&placement.contributed_paths(), state_dir);
    options.budget = cli.ci_probe_budget;
    options.protection_budget = cli.protection_budget;
    options.digests_path = cli.digests.clone();
    options.full_walk = cli.full;
    options.secrets = Some(Arc::new(secrets::Secrets::new(
        cli.secret_dir.as_deref(),
        std::path::Path::new("."),
        &cli.secrets,
    )));
    options.rotate = cli.rotate_hook_secrets;
    options
}

fn exit_of(result: plan::Result<(u32, Vec<plan::Drift>)>) -> ExitCode {
    match result {
        Ok((_, drift)) if drift.is_empty() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(DRIFT_EXIT),
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod exit_tests {
    use super::*;

    /// The exit convention of the run, as the script this program replaces has it: 0 healthy, 3 drift, 1 anything else
    /// (a failure of the forge or of the declaration).
    #[test]
    fn healthy_is_0_drift_is_3_and_any_failure_is_1() {
        let drift = plan::Drift {
            kind: "visibility".into(),
            fields: serde_json::Map::new(),
        };
        let code = |r| format!("{:?}", exit_of(r));
        assert_eq!(code(Ok((7, vec![]))), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(
            code(Ok((0, vec![drift.clone()]))),
            format!("{:?}", ExitCode::from(3))
        );
        assert_eq!(
            code(Ok((7, vec![drift]))),
            format!("{:?}", ExitCode::from(3))
        );
        assert_eq!(
            code(Err(plan::Failure("the forge answered 500".into()))),
            format!("{:?}", ExitCode::from(1))
        );
    }
}

//! `cidp`: keeps a Forgejo in its declared state (`configs/forge/forge-state.json`).
//!
//! * `validate`: the declaration alone (with the placement: its agreement with it).
//! * `plan`: GET only; one JSON line per change and per drift, then a summary; exit 3 on drift.
//! * `apply`, `check`: not yet ported.
//! * `forbidden-list`: the forge guard's list, one `owner/repo commit` line per forbidden commit.
//!
//! Exit status: 0 done; 1 the run failed; 2 a usage error or a mode not yet ported; 3 drift.
mod declaration;
mod plan;
mod report;
mod secrets;
mod validate;

#[cfg(test)]
mod tests;

use clap::{Parser, ValueEnum};
use declaration::{Declaration, Placement, DECLARATION, PLACEMENT};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// The forge this program keeps. One forge: the declaration is about it.
const FORGE: &str = "https://forge.corbet.ch";
/// The pause between two requests to the forge.
const PACE: Duration = Duration::from_millis(500);
const DRIFT_EXIT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// The declaration alone; with the placement, its agreement with it
    Validate,
    /// GET only: one JSON line per change an apply would make and per drift, then a summary; exit 3 on drift
    Plan,
    /// The plan's changes through the API, each read back (not yet ported)
    Apply,
    /// The ccid gate: declaration, ccid policy and live visibility agree on every location (not yet ported)
    Check,
    /// The forge guard's list: one `owner/repo commit` line per declared forbidden commit
    ForbiddenList,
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
    /// apply: send every declared hook's secret again (after a rotation of its file)
    #[arg(long)]
    rotate_hook_secrets: bool,
    /// plan, apply: only these repositories (owner/repo), nothing else
    #[arg(long, num_args = 1.., value_name = "OWNER/REPO")]
    only: Vec<String>,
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
    let declaration = match read(
        &cli.declaration
            .clone()
            .unwrap_or_else(|| DECLARATION.into()),
    )
    .and_then(|text| Declaration::parse(&text))
    {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let placement = match &cli.placement {
        Some(path) => read(path).and_then(|t| Placement::parse_native(&t)),
        None => read(&PathBuf::from(PLACEMENT)).and_then(|t| Placement::parse_file(&t)),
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
        Mode::Apply => not_yet("apply", "slices 3 to 7"),
        Mode::Check => not_yet("check", "slice 7"),
        Mode::Plan => {
            if !cli.only.is_empty() {
                return not_yet("--only", "slice 7");
            }
            plan_mode(&cli, &declaration, &placement)
        }
    }
}

fn plan_mode(cli: &Cli, declaration: &Declaration, placement: &Placement) -> ExitCode {
    let token = match secrets::token(&cli.secrets, cli.token_dir.as_deref(), "forgejo") {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let client = cidf::http::Client::with(cidf::http::Settings {
        user_agent: format!("cidp/{}", env!("CARGO_PKG_VERSION")),
        timeout: Duration::from_secs(30),
        // a moved repository is read as moved, never followed
        redirects: cidf::http::Redirects::None,
        https_only: true,
        ..cidf::http::Settings::default()
    });
    let forge = match cidf::Forge::new(cidf::Kind::Forgejo, FORGE) {
        Ok(f) => f,
        Err(e) => return fail(e),
    };
    let admin = cidf::administer(
        forge,
        // a plan only looks: its transport refuses everything but GET and HEAD, whatever the code above asks for
        Arc::new(cidf::http::ReadOnly(cidf::http::Paced::new(client, PACE))),
        Some(token),
    );
    eprintln!(
        "cidp: this plan covers the organizations and the repositories (settings, topics, CI, visibility, history); \
         hooks, deploy keys, branch protections, teams, organization secrets, system hooks and OAuth2 applications \
         are not yet ported"
    );
    let options = plan::Options::new(&placement.contributed_paths(), cli.state_dir.clone());
    let mut planner = plan::Planner::new(declaration, &admin, report::Report::stdout(), options);
    match planner.run() {
        Ok((_, drift)) if drift.is_empty() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(DRIFT_EXIT),
        Err(e) => fail(e),
    }
}

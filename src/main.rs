//! `cidp`: keeps a Forgejo in its declared state (`configs/forge/forge-state.json`).
//!
//! * `validate`: the declaration alone (with the placement: its agreement with it).
//! * `plan`: GET only; one JSON line per change and per drift, then a summary; exit 3 on drift.
//! * `apply`: the plan's changes (organizations, system hooks, OAuth2 applications, repositories with their hooks, deploy
//!   keys and branch protections, teams, organization secrets), each read back; with `--state-dir`, the verdict mode:
//!   the run's verdict is published in the state directory and the exit status is 0 in every case.
//! * `check`: the ccid gate: declaration, ccid policy and live visibility agree on every location.
//! * `forbidden-list`: the forge guard's list, one `owner/repo commit` line per forbidden commit.
//! * `moved-list`: the guard's list of moved repositories, one `destination source commit` line per `moved_from`.
//! * `signed-push-list`: the guard's list, one `owner/repo scheme mode refs keys-list keys-dir` line per `signed_push`.
//! * `shadow`: the script's `plan` against this program's `plan`, recorded; `--status` reads the record (the B5 exit rule).
//! * `contexts FILE...`: the required pull-request status contexts of the given rendered workflow files, one per line
//!   (the derivation `plan` uses for branch protection); notes on stderr; no declaration is read.
//!
//! With `--digests FILE`, `plan` and `apply` record each repository's digest after a successful run and read only
//! the repositories it selects (new, changed, or expired); `--full` observes everything again. Without the flag the
//! walk is a full walk, exactly as before. Reads run concurrently behind one adaptive gate (no fixed pace);
//! writes stay serial and are never retried by the transport.
//!
//! Exit status: 0 done; 1 the run failed; 2 a usage error; 3 drift.
mod adaptive;
mod check;
mod complete;
mod declaration;
mod derive;
mod global_objects;
mod guard;
mod objects;
mod observe;
mod org_objects;
mod plan;
mod report;
mod runners;
mod secrets;
mod shadow;
mod validate;
mod verdict;
mod walk;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_archived;
#[cfg(test)]
mod tests_failures;
#[cfg(test)]
mod tests_global;
#[cfg(test)]
mod tests_guards;
#[cfg(test)]
mod tests_halves;
#[cfg(test)]
mod tests_objects;
#[cfg(test)]
mod tests_only;
#[cfg(test)]
mod tests_order;
#[cfg(test)]
mod tests_org;
#[cfg(test)]
mod tests_protection;
#[cfg(test)]
mod tests_repos;
#[cfg(test)]
mod tests_walk;

use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};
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
    /// The ccid gate: declaration, ccid policy and live visibility agree on every location
    Check,
    /// The forge guard's list: one `owner/repo commit` line per declared forbidden commit
    ForbiddenList,
    /// The forge guard's list of moved repositories: one `destination source commit` line per declared `moved_from`
    MovedList,
    /// The forge guard's signed-push list: one `owner/repo scheme mode refs keys-list keys-dir` line per `signed_push`
    SignedPushList,
    /// The shadow comparison: the script's plan against this program's plan, recorded (never fails its caller)
    Shadow,
    /// The required pull-request contexts of rendered workflow files (one per line; notes on stderr)
    Contexts,
    /// The leftover rows of offline ephemeral runners: printed, and removed only with --remove (needs --state-dir)
    Runners,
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
    /// The directory of the sops secrets files (forge API tokens; the deployment passes it or sets FORGE_STATE_SECRETS)
    #[arg(long, env = "FORGE_STATE_SECRETS", default_value = "secrets")]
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
    /// The forge to plan or apply against (default: the public forge). The forge token is sent to whatever address is
    /// given here, so name only a forge that token belongs to. Plain `http` is accepted for a loopback address
    /// only, so that a throwaway forge on this machine can be driven; every other address must be `https`.
    #[arg(long, value_name = "URL", env = "FORGE_STATE_FORGE_URL")]
    forge_url: Option<String>,
    /// The file holding the token of the forge named by --forge-url (required with it: the token meant for the public
    /// forge is never sent to another address)
    #[arg(long, value_name = "FILE", env = "FORGE_STATE_FORGE_TOKEN_FILE")]
    forge_token_file: Option<PathBuf>,
    /// apply against a --forge-url that is not a loopback address: the exact host it may write to (a forge other
    /// than a throwaway one on this machine is never written to by accident)
    #[arg(long, value_name = "HOST")]
    allow_apply_to: Option<String>,
    /// Whether --secrets was given on the command line (set after parsing; the variable and the default do not count)
    #[arg(skip)]
    secrets_explicit: bool,
    /// A single-sign-on identity of the deployment: a login that is no account of the forge, so no organization,
    /// personal namespace or repository owner may carry it (repeatable)
    #[arg(long, value_name = "NAME")]
    reserved_identity: Vec<String>,
    /// plan, apply: only these repositories (owner/repo), nothing else
    #[arg(long, num_args = 1.., value_name = "OWNER/REPO")]
    only: Vec<String>,
    /// plan, apply, with --only: names neither the declaration nor the placement knows do not fail the call; with no
    /// known name it ends 0 without asking the forge (the event Job)
    #[arg(long, requires = "only")]
    skip_unknown: bool,
    /// plan, apply: the digests state file; repositories whose digest is
    /// unchanged and unexpired are not read again (without it: a full walk)
    #[arg(long, value_name = "FILE")]
    digests: Option<PathBuf>,
    /// plan, apply: ignore the stored digests and observe every repository
    /// again (new digests are still written)
    #[arg(long)]
    full: bool,
    /// runners: remove the rows instead of only printing them
    #[arg(long)]
    remove: bool,
    /// runners: a runner name whose rows may be removed, `*` for any run of characters (repeatable; needed with
    /// --remove, other rows are only named as kept)
    #[arg(long, value_name = "PATTERN")]
    name: Vec<String>,
    /// runners: how long a row must have been seen offline; a removal needs at least the longest a job may run
    #[arg(long, default_value_t = 24, value_name = "HOURS")]
    offline_hours: u32,
    /// shadow: the record file to append one sample to
    #[arg(long, value_name = "FILE")]
    record: Option<PathBuf>,
    /// shadow: read the record and print the exit rule (B5) instead of sampling
    #[arg(long, value_name = "FILE")]
    status: Option<PathBuf>,
    /// shadow: the revision the sample describes
    #[arg(long, value_name = "TEXT")]
    revision: Option<String>,
    /// shadow: the script's apply wrote something before this sample
    #[arg(long = "after-changes")]
    after_changes: bool,
    /// shadow: the whole sample's deadline in seconds
    #[arg(long = "limit-seconds", default_value_t = shadow::DEFAULT_LIMIT_SECONDS, value_name = "N")]
    limit_seconds: u64,
    /// shadow: one argument for the cidp plan child, in order (values may start with `-`)
    #[arg(long = "cidp-arg", allow_hyphen_values = true, value_name = "ARG")]
    cidp_arg: Vec<String>,
    /// contexts: the rendered workflow files to derive the required contexts from (at least one; fail closed)
    #[arg(num_args = 1.., value_name = "FILE")]
    files: Vec<PathBuf>,
    /// shadow: the script command line, after `--`
    #[arg(last = true, allow_hyphen_values = true, value_name = "SCRIPT")]
    script: Vec<String>,
}

/// The calls `--only` is refused in: a mode other than plan and apply, and together with `--state-dir` (a run of named
/// repositories publishes no verdict and keeps no probe cache).
fn only_refusal(cli: &Cli) -> Option<String> {
    if cli.only.is_empty() {
        return None;
    }
    if !matches!(cli.mode, Mode::Plan | Mode::Apply) {
        let mode = cli.mode.to_possible_value();
        let mode = mode.as_ref().map_or("this mode", |v| v.get_name());
        return Some(format!("--only applies to plan and apply, not to {mode}"));
    }
    cli.state_dir.as_ref().map(|_| {
        "--only cannot be combined with --state-dir: a run of named repositories publishes no verdict and keeps no \
         probe cache"
            .to_owned()
    })
}

fn fail(error: impl std::fmt::Display) -> ExitCode {
    eprintln!("cidp: {error}");
    ExitCode::from(1)
}

fn read(path: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// `contexts`: the required pull-request contexts of the given rendered workflow files, one per line on stdout,
/// the derivation's notes on stderr. The file name in a note is the base name, as in `plan` (which reads
/// `.forgejo/workflows/<file>`). Fail closed: no file, or an unreadable or non-UTF-8 file, is a non-zero exit
/// and nothing is printed; so is a rendered file that is no workflow, whose note names the reason (`plan` reports it as
/// drift). A file that is not rendered by ccid yields only its note, as in `plan`.
fn contexts_mode(files: &[PathBuf]) -> ExitCode {
    if files.is_empty() {
        eprintln!("cidp: contexts needs at least one FILE (fail closed)");
        return ExitCode::from(2);
    }
    let mut workflows: Vec<(String, String)> = Vec::with_capacity(files.len());
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        match std::fs::read_to_string(path) {
            Ok(text) => workflows.push((name, text)),
            Err(e) => {
                eprintln!("cidp: {}: {e}", path.display());
                return ExitCode::from(1);
            }
        }
    }
    let (contexts, notes, unreadable) = derive::rendered_pr_contexts(&workflows);
    for note in &notes {
        eprintln!("{note}");
    }
    if !unreadable.is_empty() {
        eprintln!("cidp: a rendered workflow cannot be read, so there is no list (fail closed)");
        return ExitCode::from(1);
    }
    for context in &contexts {
        println!("{context}");
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let mut cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    cli.secrets_explicit = matches.value_source("secrets") == Some(ValueSource::CommandLine);
    if let Err(message) = custom_forge_rules(&cli) {
        eprintln!("cidp: {message}");
        return ExitCode::from(2);
    }
    if let Some(message) = only_refusal(&cli) {
        eprintln!("cidp: {message}");
        return ExitCode::from(2);
    }
    // The shadow needs no token and no declaration of its own: it runs the
    // script and this program's plan as children and records the verdict.
    if cli.mode == Mode::Shadow {
        let options = shadow::Options {
            record: cli.record.clone(),
            status: cli.status.clone(),
            revision: cli.revision.clone(),
            after_changes: cli.after_changes,
            limit_seconds: cli.limit_seconds,
            digests: cli.digests.clone(),
            cidp_args: cli.cidp_arg.clone(),
            script: cli.script.clone(),
        };
        return shadow::run(&options);
    }
    // `contexts` reads only the files it is given: no declaration, no token, no forge (fail closed with no FILE).
    if cli.mode == Mode::Contexts {
        return contexts_mode(&cli.files);
    }
    if !cli.files.is_empty() {
        eprintln!("cidp: FILE arguments belong to contexts");
        return ExitCode::from(2);
    }
    if cli.remove && cli.mode != Mode::Runners {
        eprintln!("cidp: --remove belongs to runners");
        return ExitCode::from(2);
    }
    if !cli.name.is_empty() && cli.mode != Mode::Runners {
        eprintln!("cidp: --name belongs to runners");
        return ExitCode::from(2);
    }
    // The sweep of runner rows reads the forge alone: no declaration says which runners there are.
    if cli.mode == Mode::Runners {
        return runners_mode(&cli);
    }
    // `--only` names a repository, and only for plan and apply: a shape
    // that is no `owner/repo` is a usage error (exit 2).
    if !cli.only.is_empty() {
        for name in &cli.only {
            if !plan::only_name_ok(name) {
                eprintln!("cidp: Invalid --only name (owner/repo): {name}");
                return ExitCode::from(2);
            }
        }
    }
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
    if let Err(e) = validate::validate_with(&declaration, Some(&placement), &cli.reserved_identity)
    {
        return fail(e);
    }
    // `--only` names are looked up before the first request to the forge. A name neither the declaration nor the
    // placement knows (a repository that has just left them) is named and left out; the known ones are reconciled and the
    // command exits 2. With no known name it is refused. With `--skip-unknown` neither counts against the call: the
    // exit is that of the known ones, and with none of them there is nothing to do.
    let (known, unknown) = known_names(&cli.only, &declaration, &placement);
    if !unknown.is_empty() {
        let names = unknown.join(", ");
        if known.is_empty() && !cli.skip_unknown {
            eprintln!("cidp: --only: in neither the declaration nor the placement: {names}");
            return ExitCode::from(2);
        }
        eprintln!("cidp: --only: skipped, in neither the declaration nor the placement: {names}");
        if known.is_empty() {
            return ExitCode::SUCCESS;
        }
    }
    // from here on in the spelling the declaration or the placement has, each once
    cli.only = known;
    // Said before anything is done with them (the defaults are relative to the current directory).
    eprintln!("cidp: {}", files_used(&cli, &declaration_path));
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
        Mode::Apply if !unknown.is_empty() && !cli.skip_unknown => skipped_names(apply_mode(
            &cli,
            &declaration,
            &placement,
            &declaration_text,
            &placement_text,
        )),
        Mode::Plan if !unknown.is_empty() && !cli.skip_unknown => skipped_names(plan_mode(
            &cli,
            &declaration,
            &placement,
            &declaration_text,
            &placement_text,
        )),
        Mode::Apply => {
            if let Some(directory) = &cli.state_dir {
                // the verdict mode: the unit that calls it must never be failed by the run (exit 0 in every case)
                verdict::advisory_apply(
                    directory.clone(),
                    prepared(
                        &cli,
                        &declaration,
                        &declaration_text,
                        &placement,
                        &placement_text,
                        directory.clone(),
                    ),
                );
                return ExitCode::SUCCESS;
            }
            apply_mode(
                &cli,
                &declaration,
                &placement,
                &declaration_text,
                &placement_text,
            )
        }
        Mode::Check => check_mode(&cli, &declaration),
        // Handled before the declaration is read; unreachable.
        Mode::Shadow | Mode::Contexts | Mode::Runners => ExitCode::from(2),
        Mode::Plan => plan_mode(
            &cli,
            &declaration,
            &placement,
            &declaration_text,
            &placement_text,
        ),
    }
}

/// The transport of a run: the production client behind the adaptive gate.
type Transport = Arc<adaptive::Adaptive<Arc<dyn cidf::http::Http>>>;

/// The one adaptive client of a run (a redirect is read as moved, never followed): an AIMD gate on requests
/// in flight, no fixed pace. The forge and the token beside it.
fn client(cli: &Cli) -> Result<(Transport, cidf::Forge, cidf::Token), String> {
    let custom = custom_forge(cli.forge_url.as_deref());
    let token = match (custom, cli.forge_token_file.as_deref()) {
        (true, Some(file)) => secrets::token_file(file)?,
        (true, None) => {
            return Err("--forge-url names another forge: give its token with --forge-token-file; the token of the \
                        public forge is never sent to another address"
                .into())
        }
        (false, Some(_)) => return Err("--forge-token-file belongs to --forge-url".into()),
        (false, None) => secrets::token(&cli.secrets, cli.token_dir.as_deref(), "forgejo")?,
    };
    let client = cidf::http::Client::with(cidf::http::Settings {
        user_agent: format!("cidp/{}", env!("CARGO_PKG_VERSION")),
        timeout: Duration::from_secs(30),
        redirects: cidf::http::Redirects::None,
        https_only: !loopback_http(cli.forge_url.as_deref()),
        ..cidf::http::Settings::default()
    });
    let address = cli.forge_url.as_deref().unwrap_or(FORGE);
    let forge = cidf::Forge::new(cidf::Kind::Forgejo, address).map_err(|e| e.to_string())?;
    // the innermost layer: a half object is an unreadable answer for every reader above
    let inner: Arc<dyn cidf::http::Http> = Arc::new(complete::CompleteObjects(client));
    Ok((Arc::new(adaptive::Adaptive::new(inner)), forge, token))
}

/// What a run against another forge may and may not carry: never the secrets of the public forge by default, and an
/// apply only to a loopback forge or to the host the caller names.
fn custom_forge_rules(cli: &Cli) -> Result<(), String> {
    if !custom_forge(cli.forge_url.as_deref()) {
        if cli.allow_apply_to.is_some() {
            return Err("--allow-apply-to belongs to --forge-url".into());
        }
        return Ok(());
    }
    // A refused address is decided here, from the parsed text, before any token is read or any connection is tried.
    let url = cli.forge_url.as_deref().unwrap_or_default();
    match authority(url) {
        None => {
            return Err(format!(
                "--forge-url has no usable host (user-info, a bad port or no https:// or http:// scheme): {url}"
            ))
        }
        Some(a) if a.http && !is_loopback_host(&a.host) => {
            return Err(format!(
                "--forge-url {url}: plain http is only for a loopback forge, use https"
            ))
        }
        Some(_) => {}
    }
    if !cli.secrets_explicit && std::env::var_os("FORGE_STATE_SECRETS").is_some() {
        return Err("FORGE_STATE_SECRETS is ignored with --forge-url: the secrets of the public forge never follow to \
                    another forge; name --secrets DIR on the command line, or --secret-dir"
            .into());
    }
    if cli.mode == Mode::Apply || (cli.mode == Mode::Runners && cli.remove) {
        if !cli.secrets_explicit && cli.secret_dir.is_none() {
            return Err(
                "apply with --forge-url needs its own secrets: --secret-dir DIR or --secrets DIR"
                    .into(),
            );
        }
        let host = authority(url).map(|a| a.host);
        match host {
            None => return Err(format!("--forge-url has no usable host to apply to: {url}")),
            Some(host) if is_loopback_host(&host) => {}
            Some(host) => {
                if cli
                    .allow_apply_to
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                    != Some(host.as_str())
                {
                    return Err(format!(
                        "apply to {host} is refused: it is not a loopback forge; name it with --allow-apply-to {host}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The scheme and the host (lower case, no port) of an address, `None` when it has user-info, a bad port or no host.
struct Authority {
    http: bool,
    host: String,
}

fn authority(url: &str) -> Option<Authority> {
    let (http, rest) = if let Some(rest) = url.strip_prefix("http://") {
        (true, rest)
    } else {
        (false, url.strip_prefix("https://")?)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (inside, tail) = after.split_once(']')?;
        let port = match tail {
            "" => None,
            tail => Some(tail.strip_prefix(':')?),
        };
        (format!("[{inside}]"), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty()
        || port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(Authority {
        http,
        host: host.to_ascii_lowercase(),
    })
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Whether `--forge-url` names a forge other than the compiled public one (a trailing slash does not make it another).
fn custom_forge(url: Option<&str>) -> bool {
    url.is_some_and(|u| u.trim_end_matches('/') != FORGE)
}

/// Plain `http` is allowed for a loopback forge only (a throwaway forge on this machine); anything else stays `https`.
/// Decided on the parsed authority, never on a prefix of the text: no `@` (a user-info part would hide the real host),
/// the host exactly `127.0.0.1`, `localhost` or `[::1]`, and a port made of digits only.
fn loopback_http(url: Option<&str>) -> bool {
    url.and_then(authority)
        .is_some_and(|a| a.http && is_loopback_host(&a.host))
}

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
    let editor = cidf::editor(forge.clone(), http.clone(), Some(token.clone()));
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
    let api: Box<dyn cidf::Api> = cidf::connect(forge.clone(), http.clone(), Some(token.clone()));
    let mut planner = plan::Planner::with_editor(
        declaration,
        &admin,
        &editor,
        report::Report::stdout(),
        options,
    )
    .with_dispatcher(Box::new(move |repo, dispatch| {
        cidf::Api::dispatch_workflow(&*api, repo, dispatch)
    }));
    planner = planner.with_gate(gate.clone(), admin_maker);
    exit_of(planner.run())
}

/// `runners`: the leftover runner rows, printed or, with `--remove`, removed.
fn runners_mode(cli: &Cli) -> ExitCode {
    let Some(state_dir) = &cli.state_dir else {
        eprintln!("cidp: runners needs --state-dir: it remembers since when a row is offline");
        return ExitCode::from(2);
    };
    if cli.remove && cli.name.is_empty() {
        eprintln!(
            "cidp: runners --remove needs --name: only rows of the named runners are removed"
        );
        return ExitCode::from(2);
    }
    if cli.remove && cli.offline_hours < runners::LEAST_OFFLINE_HOURS {
        eprintln!(
            "cidp: runners --remove needs --offline-hours of at least {}, the longest a job may run",
            runners::LEAST_OFFLINE_HOURS
        );
        return ExitCode::from(2);
    }
    let (gate, forge, token) = match client(cli) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    // without --remove the transport refuses every write
    let http: Arc<dyn cidf::http::Http> = if cli.remove {
        gate
    } else {
        Arc::new(cidf::http::ReadOnly(gate))
    };
    let admin = cidf::administer(forge.clone(), http.clone(), Some(token.clone()));
    let sweep = runners::Sweep {
        http,
        base: forge.base.clone(),
        token,
        state_dir,
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64()),
        offline_for: f64::from(cli.offline_hours) * 3600.0,
        remove: cli.remove,
        pause: runners::PAUSE,
        names: &cli.name,
        wait: &|pause| {
            eprintln!(
                "cidp: waiting {} minutes before the rows are read again",
                pause.as_secs() / 60
            );
            std::thread::sleep(pause);
        },
    };
    match sweep.run(&admin, &mut report::Report::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// What the verdict run needs, ready to move to its worker thread: the declaration (cloned, so the worker owns it),
/// the forge and its one adaptive transport and token, and the options — whose state directory is the verdict's, so
/// the planner's probe cache is read and written there as the script does (the digests file stays its own file). A
/// preparation that fails (no token) is the run's failure: the verdict is `failing`, still exit 0.
fn prepared(
    cli: &Cli,
    declaration: &Declaration,
    declaration_text: &str,
    placement: &Placement,
    placement_text: &str,
    state_dir: PathBuf,
) -> Result<verdict::Prepared, String> {
    let (gate, forge, token) = client(cli)?;
    let mut options = options(cli, Some(state_dir), placement);
    options.declaration_text = Some(declaration_text.to_owned());
    options.placement_text = Some(placement_text.to_owned());
    Ok(verdict::Prepared {
        declaration: declaration.clone(),
        forge,
        gate,
        token,
        options,
    })
}

/// The `--only` names the declaration or the placement (declared, placed for copying, or a contributed fork) knows, in
/// any case of letters, and the others. A known name comes back in the declaration's spelling, else the contributed
/// fork's, else the placement's, and once, in the order of the command line.
fn known_names(
    only: &[String],
    declaration: &Declaration,
    placement: &Placement,
) -> (Vec<String>, Vec<String>) {
    let spelled: std::collections::HashMap<String, String> = placement
        .repositories
        .iter()
        .map(|r| r.path.clone())
        .chain(placement.contributed_paths())
        .chain(declaration.repositories.keys().cloned())
        .map(|name| (name.to_lowercase(), name))
        .collect();
    let (mut known, mut unknown) = (Vec::new(), Vec::new());
    for name in only {
        match spelled.get(&name.to_lowercase()) {
            Some(spelling) if !known.contains(spelling) => known.push(spelling.clone()),
            Some(_) => {}
            None => unknown.push(name.clone()),
        }
    }
    (known, unknown)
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
    if !cli.only.is_empty() {
        options.only = Some(cli.only.clone());
    }
    options
}

/// The files and folders this run reads, as one line.
fn files_used(cli: &Cli, declaration: &std::path::Path) -> String {
    let mut line = format!(
        "declaration {}, placement {}",
        declaration.display(),
        cli.placement
            .as_deref()
            .unwrap_or(std::path::Path::new(PLACEMENT))
            .display()
    );
    if matches!(cli.mode, Mode::Plan | Mode::Apply | Mode::Check) {
        let secrets = cli.secrets.display();
        match &cli.token_dir {
            Some(dir) => line += &format!(", tokens {}", dir.display()),
            None => line += &format!(", tokens {secrets}"),
        }
        match &cli.secret_dir {
            Some(dir) => line += &format!(", hook secrets {}", dir.display()),
            None => line += &format!(", hook secrets {secrets}"),
        }
    }
    line
}

/// The `check` gate: never the walk, one read per location. Forgejo through the administering client (read-only
/// transport), the other forges through the plain HTTP client of cidf (no redirects, the script's user agent);
/// GitLab anonymously and by the repository key when `--ssh-dir` is given, otherwise through its API with a token;
/// Bitbucket through its API with the repository token.
fn check_mode(cli: &Cli, declaration: &Declaration) -> ExitCode {
    let Some(settings) = &cli.settings else {
        return fail("check needs --settings FILE (the ccid policy selection)");
    };
    let text = match read(settings) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let selections: Vec<check::Selection> = match serde_json::from_str(&text) {
        Ok(s) => s,
        Err(e) => {
            return fail(format!(
                "The settings {} cannot be read: {e}",
                settings.display()
            ))
        }
    };
    let (gate, forge, token) = match client(cli) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let admin = cidf::administer(
        forge,
        Arc::new(cidf::http::ReadOnly(gate.clone())),
        Some(token),
    );
    let http = cidf::http::Client::with(cidf::http::Settings {
        user_agent: "corbet-forge-state/1".to_owned(),
        timeout: Duration::from_secs(60),
        redirects: cidf::http::Redirects::None,
        https_only: true,
        ..cidf::http::Settings::default()
    });
    let tokens = check::FileTokens::new(&cli.secrets, cli.token_dir.as_deref());
    match check::check(
        declaration,
        &admin,
        &http,
        &tokens,
        &check::GitLsRemote,
        &selections,
        cli.ssh_dir.as_deref(),
    ) {
        Ok((verified, absent)) => {
            println!("{}", check::line(verified, &absent));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// The exit of a run that left unknown `--only` names out: 2, as the call asked for more than was done, unless the run
/// itself failed (1).
fn skipped_names(of_the_run: ExitCode) -> ExitCode {
    let failed = format!("{of_the_run:?}") == format!("{:?}", ExitCode::FAILURE);
    if failed {
        of_the_run
    } else {
        ExitCode::from(2)
    }
}

fn exit_of(result: plan::Result<(u32, Vec<plan::Drift>)>) -> ExitCode {
    match result {
        Ok((_, drift)) if drift.is_empty() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(DRIFT_EXIT),
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod only_name_tests {
    use super::*;

    #[test]
    fn a_declared_or_placed_name_is_accepted_in_any_case() {
        let declaration = Declaration::parse(
            r#"{"schema":1,"organizations":{},"repositories":{"team/Mixed":{"visibility":"public"}}}"#,
        )
        .unwrap();
        let placement = Placement::parse_native(
            r#"{"repositories":[{"path":"team/placed","private":true},{"path":"team/mixed","private":false}],
                "contributed":[{"forks":["https://git.corbet.ch/team/Fork"]}]}"#,
        )
        .unwrap();
        let names = [
            "team/mixed",
            "team/PLACED",
            "team/fork",
            "team/Mixed",
            "team/gone",
        ];
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let (known, unknown) = known_names(&names, &declaration, &placement);
        assert_eq!(known, ["team/Mixed", "team/placed", "team/Fork"]);
        assert_eq!(unknown, ["team/gone"]);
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

#[cfg(test)]
mod loopback_tests {
    use super::{authority, custom_forge, is_loopback_host, loopback_http, FORGE};

    #[test]
    fn only_another_address_is_a_custom_forge() {
        assert!(!custom_forge(None));
        assert!(!custom_forge(Some(FORGE)));
        assert!(!custom_forge(Some(&format!("{FORGE}/"))));
        assert!(custom_forge(Some("http://127.0.0.1:3000")));
        assert!(custom_forge(Some("https://example.invalid")));
        // A look-alike of the public forge is another forge.
        assert!(custom_forge(Some(&format!("{FORGE}.example.invalid"))));
        assert!(custom_forge(Some(&format!("{FORGE}@example.invalid"))));
    }

    #[test]
    fn plain_http_is_for_a_loopback_forge_only() {
        for ok in [
            "http://127.0.0.1:3000",
            "http://localhost",
            "http://localhost:8080/",
            "http://[::1]:3000",
            "http://[::1]",
        ] {
            assert!(loopback_http(Some(ok)), "{ok}");
        }
        for bad in [
            "https://127.0.0.1:3000",
            "http://example.invalid",
            "http://127.0.0.1.example.invalid",
            "http://localhost.example.invalid",
            "http://127.0.0.1:x@attacker.example",
            "http://127.0.0.1:x@attacker.example/",
            "http://localhost@attacker.example",
            "http://[::1]:1@attacker.example",
            "http://127.0.0.1:3000x",
            "http://127.0.0.1:",
            "http://[::1",
            "http://[::1]x",
            "http://[::1]:",
            "HTTP://LOCALHOST",
            " http://localhost",
            "http://",
            "",
        ] {
            assert!(!loopback_http(Some(bad)), "{bad}");
        }
        assert!(!loopback_http(None));
    }

    #[test]
    fn the_host_of_an_address_is_the_parsed_one() {
        let host = |u: &str| authority(u).map(|a| a.host);
        assert_eq!(
            host("https://Forge.Example.invalid:8443/x"),
            Some("forge.example.invalid".into())
        );
        assert_eq!(host("http://[::1]:3000/"), Some("[::1]".into()));
        // A user-info part would hide the real host: no host at all.
        assert_eq!(host("https://127.0.0.1@forge.example.invalid"), None);
        assert_eq!(host("https://forge.example.invalid:80x"), None);
        assert!(is_loopback_host("127.0.0.1") && !is_loopback_host("127.0.0.2"));
    }
}

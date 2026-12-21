//! `cidp-placement`: two tools that keep a forge bridge's placement file true to what happened on the forges.
//!
//! * [`transfers`] (`apply-transfers`) records the moves a bridge run reports as finished.
//! * [`ids`] (`record-ids`) records the live identity of the declared GitLab and Bitbucket destinations.
//!
//! Both read and rewrite the placement document with the key order and the text format Python's
//! `json.dumps(indent=2, ensure_ascii=False)` gives, so a file written by the former Python tools and by these are the
//! same bytes.
pub mod ids;
pub mod transfers;

/// An error is a message; the binary prints it and exits 1.
pub type Result<T> = std::result::Result<T, String>;

pub const USAGE: &str = "\
cidp-placement: keep the placement file true to the forges

  cidp-placement apply-transfers --placement FILE [--check] REPORT|-
      record the `transferred` rows of a bridge report (a JSON document with a `repositories` list, a JSON list of
      rows, or a run's log with one JSON object per line; `-` reads standard input) in the placement file.
      --check   print what would change and exit 1 when the placement is stale
      exit 2: a row matches no destination or more than one (nothing is written then)
  cidp-placement record-ids --placement FILE [--forget-missing] [--check]
                [--gitlab-base URL] [--bitbucket-base URL]
      read the live id of every declared GitLab and Bitbucket destination (tokens in CFRG_GITLAB_TOKEN and
      CFRG_BITBUCKET_TOKEN) and write only `repository_id` and `namespace`; print one line per changed destination.
      --forget-missing   a Bitbucket destination gone from its declared path gets repository_id null
      --check            write nothing, exit 1 when the file would change";

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    ApplyTransfers {
        placement: String,
        check: bool,
        report: String,
    },
    RecordIds {
        placement: String,
        check: bool,
        forget_missing: bool,
        gitlab_base: String,
        bitbucket_base: String,
    },
    Help,
    Version,
}

/// A command line that does not parse: the binary prints the message and the usage and exits 2.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> std::result::Result<Command, String> {
    let mut args = args.into_iter();
    let sub = args.next().ok_or("no command given")?;
    if matches!(sub.as_str(), "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if matches!(sub.as_str(), "-V" | "--version") {
        return Ok(Command::Version);
    }
    let mut placement = None;
    let mut check = false;
    let mut forget_missing = false;
    let mut gitlab_base = None;
    let mut bitbucket_base = None;
    let mut positional: Vec<String> = Vec::new();
    let mut only_positional = false;
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        if only_positional || arg == "-" || !arg.starts_with('-') {
            positional.push(arg);
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
            _ => (arg.clone(), None),
        };
        let mut value = |what: &str| -> std::result::Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => args.next().ok_or_else(|| format!("{what} needs a value")),
            }
        };
        match name.as_str() {
            "--" => only_positional = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--placement" => placement = Some(value("--placement")?),
            "--check" => check = true,
            "--forget-missing" if sub == "record-ids" => forget_missing = true,
            "--gitlab-base" if sub == "record-ids" => gitlab_base = Some(value("--gitlab-base")?),
            "--bitbucket-base" if sub == "record-ids" => {
                bitbucket_base = Some(value("--bitbucket-base")?)
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let placement = placement.ok_or("--placement FILE is required")?;
    match sub.as_str() {
        "apply-transfers" => {
            let mut positional = positional.into_iter();
            let report = positional
                .next()
                .ok_or("a REPORT (or - for standard input) is required")?;
            if let Some(extra) = positional.next() {
                return Err(format!("unexpected argument {extra}"));
            }
            Ok(Command::ApplyTransfers {
                placement,
                check,
                report,
            })
        }
        "record-ids" => {
            if let Some(extra) = positional.into_iter().next() {
                return Err(format!("unexpected argument {extra}"));
            }
            Ok(Command::RecordIds {
                placement,
                check,
                forget_missing,
                gitlab_base: gitlab_base.unwrap_or_else(|| ids::GITLAB_BASE.to_owned()),
                bitbucket_base: bitbucket_base.unwrap_or_else(|| ids::BITBUCKET_BASE.to_owned()),
            })
        }
        other => Err(format!("unknown command {other}")),
    }
}

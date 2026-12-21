//! The `cidp-placement` command. See `cidp-placement --help`.
use cidf::http::Client;
use placement::{ids, parse, transfers, Command, Result, USAGE};
use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

fn read(path: &str) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn run(command: Command) -> Result<i32> {
    match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(0)
        }
        Command::Version => {
            println!("cidp-placement {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Command::ApplyTransfers {
            placement,
            check,
            report,
        } => {
            let report = if report == "-" {
                let mut text = String::new();
                std::io::stdin()
                    .read_to_string(&mut text)
                    .map_err(|e| format!("standard input: {e}"))?;
                text
            } else {
                read(&report)?
            };
            let outcome = transfers::run(&report, &read(&placement)?, check)?;
            for line in &outcome.stdout {
                println!("{line}");
            }
            for line in &outcome.stderr {
                eprintln!("{line}");
            }
            if let Some(text) = outcome.write {
                std::fs::write(&placement, text).map_err(|e| format!("{placement}: {e}"))?;
            }
            Ok(outcome.code)
        }
        Command::RecordIds {
            placement,
            check,
            forget_missing,
            gitlab_base,
            bitbucket_base,
        } => {
            let text = read(&placement)?;
            let mut document: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| format!("{placement}: {e}"))?;
            let http = Client::new(
                concat!("cidp-placement/", env!("CARGO_PKG_VERSION")),
                Duration::from_secs(30),
            );
            let gitlab_token = std::env::var("CFRG_GITLAB_TOKEN").unwrap_or_default();
            let bitbucket_token = std::env::var("CFRG_BITBUCKET_TOKEN").unwrap_or_default();
            let forges = ids::Forges {
                http: &http,
                gitlab_base: &gitlab_base,
                bitbucket_base: &bitbucket_base,
                gitlab_token: &gitlab_token,
                bitbucket_token: &bitbucket_token,
            };
            let changed = ids::record(&mut document, &forges, forget_missing, &mut |line| {
                println!("{line}")
            })?;
            if check {
                return Ok(if changed > 0 { 1 } else { 0 });
            }
            if changed > 0 {
                std::fs::write(&placement, pyjson::dumps(&document, 2) + "\n")
                    .map_err(|e| format!("{placement}: {e}"))?;
            }
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let command = match parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("cidp-placement: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(code) => ExitCode::from(code as u8),
        Err(message) => {
            eprintln!("cidp-placement: error: {message}");
            ExitCode::from(1)
        }
    }
}

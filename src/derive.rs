//! The status contexts a pull request ALWAYS produces, read from the workflow files `ccid render` writes, and the notes
//! on what is left out. The reading is `cidp-contexts`, the member `contexts` of this workspace, which `cidt-renovate`
//! takes too, so what `plan` requires and what `protect-verify` requires are one answer.
use cidp_contexts::{required, Why, RENDER_MARKER};
use std::collections::BTreeSet;

/// `(contexts, notes, unreadable)` of `workflows` (`(file name, text)`): the contexts sorted, the notes in the order
/// they arise, and `(file name, reason)` of each rendered file that cannot be read. With one of those there is no
/// context at all: its jobs are unknown, not gone, so an existing protection must stay as it is instead of losing them,
/// and the caller must say so.
pub fn rendered_pr_contexts(
    workflows: &[(String, String)],
) -> (Vec<String>, Vec<String>, Vec<(String, String)>) {
    let (mut contexts, notes) = required(workflows);
    let unreadable: Vec<(String, String)> = notes
        .iter()
        .filter_map(|n| match &n.why {
            Why::Unparsable(reason) => Some((n.file.clone(), reason.clone())),
            _ => None,
        })
        .collect();
    if !unreadable.is_empty() {
        contexts.clear();
    }
    (
        contexts,
        notes.iter().map(ToString::to_string).collect(),
        unreadable,
    )
}

/// What `plan` and `apply` require, as `(contexts, notes)`: [`rendered_pr_contexts`], and a rendered file that is no
/// valid YAML read line by line, as the script reads every file, so that such a file neither stops the correction of the
/// rule nor is a finding.
pub fn derived_pr_contexts(workflows: &[(String, String)]) -> (Vec<String>, Vec<String>) {
    let (parsed, mut notes) = required(workflows);
    let mut contexts: BTreeSet<String> = parsed.into_iter().collect();
    for note in &notes {
        if !matches!(note.why, Why::Unparsable(_)) {
            continue;
        }
        for (_, text) in workflows.iter().filter(|(file, _)| *file == note.file) {
            contexts.extend(line_read(text));
        }
    }
    (
        contexts.into_iter().collect(),
        notes.drain(..).map(|n| n.to_string()).collect(),
    )
}

/// The script's reader of one rendered workflow (`rendered_pr_contexts` of `forge-state.py`): the fixed shape `ccid
/// render` writes, `name:`, `on:` with `pull_request:`, `jobs:` with one key per job.
fn line_read(text: &str) -> Vec<String> {
    if !text.starts_with(RENDER_MARKER) {
        return Vec::new();
    }
    let value = |v: &str| v.trim().trim_matches('"').to_owned();
    let top = |line: &str| line.chars().next().is_some_and(|c| !c.is_whitespace());
    let Some(name) = text
        .lines()
        .find_map(|l| l.strip_prefix("name:").map(value))
        .filter(|n| !n.is_empty())
    else {
        return Vec::new();
    };
    let (mut trigger, mut filtered, mut in_on, mut in_pr) = (false, false, false, false);
    for line in text.lines() {
        if top(line) {
            (in_on, in_pr) = (line.starts_with("on:"), false);
            continue;
        }
        let body = line.trim_start();
        if !in_on || body.is_empty() || body.starts_with('#') {
            continue;
        }
        if line.len() - body.len() == 2 {
            in_pr = body.starts_with("pull_request:");
            trigger |= in_pr;
        } else if in_pr
            && line.starts_with(char::is_whitespace)
            && (body.starts_with("paths:") || body.starts_with("paths-ignore:"))
        {
            filtered = true;
        }
    }
    if !trigger || filtered {
        return Vec::new();
    }
    // (key, shown name, matrix)
    let mut jobs: Vec<(String, Option<String>, bool)> = Vec::new();
    let (mut in_jobs, mut open) = (false, false);
    for line in text.lines() {
        if top(line) {
            (in_jobs, open) = (line.starts_with("jobs:"), false);
            continue;
        }
        if !in_jobs {
            continue;
        }
        let key = line.strip_prefix("  ").and_then(|rest| {
            let (key, rest) = rest.split_once(':')?;
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
            (!key.is_empty() && key.chars().all(word) && matches!(rest.trim(), "" | "{}"))
                .then_some(key)
        });
        if let Some(key) = key {
            jobs.retain(|(k, _, _)| k != key);
            jobs.push((key.to_owned(), None, false));
            open = true;
        } else if let Some(job) = jobs.last_mut().filter(|_| open) {
            if let Some(v) = line
                .strip_prefix("    name:")
                .filter(|v| !v.trim().is_empty())
            {
                let v = value(v);
                job.1 = (!v.contains("${{")).then_some(v);
            } else if line.starts_with("    strategy:") {
                job.2 = true;
            }
        }
    }
    jobs.into_iter()
        .filter(|(_, _, matrix)| !matrix)
        .map(|(key, shown, _)| {
            let shown = shown.filter(|s| !s.is_empty()).unwrap_or(key);
            format!("{name} / {shown} (pull_request)")
        })
        .collect()
}

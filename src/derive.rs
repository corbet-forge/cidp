//! The status contexts a pull request ALWAYS produces, read from the workflow files `ccid render` writes, and the notes
//! on what is left out. The reading is `cidp-contexts`, the member `contexts` of this workspace, which `cidt-renovate`
//! takes too, so what `plan` requires and what `protect-verify` requires are one answer.
use cidp_contexts::{required, Why};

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

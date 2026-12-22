//! The status contexts a pull request ALWAYS produces, read from the workflow files `ccid render` writes, and the notes
//! on what is left out. The reading is `cidp-contexts`, the member `contexts` of this workspace, which `cidt-renovate`
//! takes too, so what `plan` requires and what `protect-verify` requires are one answer.
use cidp_contexts::{required, Why};

/// `(contexts, notes)` of `workflows` (`(file name, text)`): the contexts sorted, the notes in the order they arise.
/// No context at all when a rendered file cannot be read: its jobs are unknown, not gone, so an existing protection
/// must stay as it is instead of losing them.
pub fn rendered_pr_contexts(workflows: &[(String, String)]) -> (Vec<String>, Vec<String>) {
    let (mut contexts, notes) = required(workflows);
    if notes.iter().any(|n| matches!(n.why, Why::Unparsable(_))) {
        contexts.clear();
    }
    (contexts, notes.iter().map(ToString::to_string).collect())
}

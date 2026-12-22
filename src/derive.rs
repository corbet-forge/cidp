//! The status contexts a pull request ALWAYS produces, read from the workflow files `ccid render` writes, and the notes
//! on what is left out. The reading is `cidp-contexts`, the member `contexts` of this workspace, which `cidt-renovate`
//! takes too, so what `plan` requires and what `protect-verify` requires are one answer.

/// `(contexts, notes)` of `workflows` (`(file name, text)`): the contexts sorted, the notes in the order they arise.
pub fn rendered_pr_contexts(workflows: &[(String, String)]) -> (Vec<String>, Vec<String>) {
    let (contexts, notes) = cidp_contexts::required(workflows);
    (contexts, notes.iter().map(ToString::to_string).collect())
}

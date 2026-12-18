//! The rules of the declaration that its types cannot hold: patterns, counts, and the references between its parts.
//! The refusals and their words are those of `scripts/forge-state.py` `validate()`.
use crate::declaration::{Declaration, Placement, Targets, Visibility, PLACEMENT};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub type Result<T> = std::result::Result<T, String>;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(&format!("^(?:{pattern})$")).expect("a fixed pattern"))
}

macro_rules! pattern {
    ($p:expr) => {{
        static CELL: OnceLock<Regex> = OnceLock::new();
        re(&CELL, $p)
    }};
}

const SETTINGS_BOOL: [&str; 7] = [
    "has_wiki",
    "has_issues",
    "has_pull_requests",
    "has_projects",
    "has_releases",
    "has_packages",
    "has_actions",
];
const SETTINGS_STR: [&str; 3] = ["default_branch", "description", "website"];

/// Words refused wherever a family is named, ROT13-encoded here too: the names are copied to forges whose automatic
/// systems would flag them. Checked in the organization's description and in the names and descriptions of its
/// declared repositories.
const REFUSED_WORDS: [(&str, [&str; 5]); 1] = [(
    "corbet-channels",
    ["cbea", "nqhyg", "k-engrq", "afsj", "kkk"],
)];

fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

/// `type value` without its comment: the part of a key that identifies it.
pub fn key_material(key: &str) -> String {
    key.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

fn name_ok(text: &str) -> bool {
    pattern!("[A-Za-z0-9_.-]+").is_match(text)
}

fn http(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

pub fn validate(declaration: &Declaration, placement: Option<&Placement>) -> Result<()> {
    if declaration.schema != 1 {
        return Err("Unsupported declaration schema".into());
    }
    let personal = &declaration.personal_namespaces;
    let (orgs, repos) = (&declaration.organizations, &declaration.repositories);
    // The operator's personal account is the Forgejo user julian-corbet (the same name as on GitHub and GitLab);
    // `richc` is only the single-sign-on identity, so neither may be an organization or own a repository here.
    if orgs.contains_key("julian-corbet")
        || orgs.contains_key("richc")
        || personal.iter().any(|p| p == "richc")
    {
        return Err("Personal namespaces cannot be Forgejo organizations".into());
    }
    for (name, entry) in orgs {
        if !name_ok(name) || entry.ci == Some(true) {
            return Err(format!("Invalid organization entry: {name}"));
        }
        // Declared teams: each limited to the repositories it names (declared ones of this organization), with its
        // members; a team without `members` has them managed elsewhere. The organization's other teams (Owners, a
        // Members team over all repositories) are not declared here and are left as they are.
        for (team, want) in entry.teams.iter().flatten() {
            let members = want.members.as_deref().unwrap_or_default();
            let bad = !name_ok(team)
                || team.to_lowercase() == "owners"
                || !matches!(want.permission.as_str(), "read" | "write")
                || want.repositories.is_empty()
                || want
                    .repositories
                    .iter()
                    .any(|r| !repos.contains_key(&format!("{name}/{r}")))
                || !members.iter().all(|m| name_ok(m))
                || want.repositories.iter().collect::<HashSet<_>>().len()
                    != want.repositories.len()
                || members.iter().collect::<HashSet<_>>().len() != members.len();
            if bad {
                return Err(format!("Invalid team entry: {name}/{team}"));
            }
        }
    }
    for (org, encoded) in REFUSED_WORDS {
        let words: Vec<String> = encoded.iter().map(|w| rot13(w)).collect();
        let mut texts = vec![
            org.to_owned(),
            orgs.get(org)
                .and_then(|o| o.description.clone())
                .unwrap_or_default(),
        ];
        for (name, entry) in repos {
            if name.split('/').next() == Some(org) {
                texts.push(name.clone());
                texts.push(
                    entry
                        .setting("description")
                        .and_then(|d| d.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
        }
        for text in texts {
            let lower = text.to_lowercase();
            if words.iter().any(|w| lower.contains(w.as_str())) {
                return Err(format!(
                    "A word refused for the family of {org} (REFUSED_WORDS) in: {text}"
                ));
            }
        }
    }
    for app in &declaration.oauth2_applications {
        // An application a person's program signs in through: a name, where the forge may send the browser back, and
        // whether the program can keep a secret (a program on a person's machine cannot: a public client with PKCE).
        if !pattern!("[A-Za-z0-9_. -]+").is_match(&app.name)
            || app.redirect_uris.is_empty()
            || !app.redirect_uris.iter().all(|u| http(u))
        {
            return Err(format!("Invalid OAuth2 application entry: {}", app.name));
        }
    }
    let names: HashSet<&String> = declaration
        .oauth2_applications
        .iter()
        .map(|a| &a.name)
        .collect();
    if names.len() != declaration.oauth2_applications.len() {
        return Err("An OAuth2 application is declared twice".into());
    }
    let system_hooks = &declaration.system_hooks;
    for hook in system_hooks {
        // A system hook is called for every repository of the forge: the declaration is explicit about what it listens to.
        if hook.kind != "forgejo"
            || !matches!(
                hook.content_type.as_deref().unwrap_or("json"),
                "json" | "form"
            )
            || !http(&hook.url)
            || hook.events.is_empty()
            || hook.events.iter().any(String::is_empty)
            || !pattern!("brain:[A-Za-z0-9_.-]+\\.yml:[a-z_]+").is_match(&hook.secret)
        {
            return Err(format!("Invalid system hook entry: {}", hook.url));
        }
    }
    if system_hooks
        .iter()
        .map(|h| &h.url)
        .collect::<HashSet<_>>()
        .len()
        != system_hooks.len()
    {
        return Err("Two system hooks with one URL".into());
    }
    for (name, entry) in repos {
        if !pattern!("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+").is_match(name) {
            return Err(format!("Invalid repository name: {name}"));
        }
        let owner = name.split('/').next().unwrap_or_default();
        if owner == "richc" {
            return Err(format!(
                "Forgejo personal repositories belong under julian-corbet: {name}"
            ));
        }
        if !orgs.contains_key(owner) && !personal.iter().any(|p| p == owner) {
            return Err(format!("Repository of an undeclared owner: {name}"));
        }
        if entry.create.is_some_and(|c| !c) {
            return Err(format!("Invalid create flag: {name}"));
        }
        if entry.create == Some(true) && !orgs.contains_key(owner) {
            return Err(format!("Create requires a declared organization: {name}"));
        }
        let only_visibility = entry.create.is_none()
            && entry.forbidden_commits.is_none()
            && entry.settings.is_none()
            && entry.topics.is_none()
            && entry.hooks.is_none()
            && entry.deploy_keys.is_none()
            && entry.branch_protections.is_none();
        if entry.visibility == Visibility::Private && only_visibility {
            return Err(format!(
                "Redundant entry (undeclared repositories are private): {name}"
            ));
        }
        if entry.visibility == Visibility::Public
            && orgs.get(owner).map(|o| o.visibility) == Some(Visibility::Private)
        {
            return Err(format!(
                "Public repository hidden by its organization: {name}"
            ));
        }
        if entry
            .forbidden()
            .iter()
            .any(|oid| !pattern!("[0-9a-f]{40}|[0-9a-f]{64}").is_match(oid))
        {
            return Err(format!("Invalid private-history exclusion: {name}"));
        }
        for (key, value) in entry.settings.iter().flatten() {
            let typed = (SETTINGS_BOOL.contains(&key.as_str()) && value.is_boolean())
                || (SETTINGS_STR.contains(&key.as_str()) && value.is_string());
            if !typed {
                return Err(format!("Invalid repository setting {key}: {name}"));
            }
        }
        if let Some(topics) = &entry.topics {
            if topics.len() > 20
                || topics.iter().collect::<HashSet<_>>().len() != topics.len()
                || !topics
                    .iter()
                    .all(|t| pattern!("[a-z0-9][a-z0-9-]{0,34}").is_match(t))
            {
                return Err(format!("Invalid topics: {name}"));
            }
        }
        if let Some(hooks) = &entry.hooks {
            // A declared list is the repository's complete set. cfrg serve registers its own repository hooks on
            // personal repositories (a user has no organization hook), so they cannot be declared here.
            if personal.iter().any(|p| p == owner) {
                return Err(format!(
                    "Hooks of personal repositories belong to cfrg serve: {name}"
                ));
            }
            for hook in hooks {
                if !matches!(hook.kind.as_str(), "forgejo" | "gitea")
                    || !matches!(
                        hook.content_type.as_deref().unwrap_or("json"),
                        "json" | "form"
                    )
                    || !http(&hook.url)
                    || hook.events.is_empty()
                    || !pattern!("secrets/[A-Za-z0-9_.-]+\\.enc").is_match(&hook.secret)
                {
                    return Err(format!("Invalid hook entry: {name}"));
                }
            }
            if hooks.iter().map(|h| &h.url).collect::<HashSet<_>>().len() != hooks.len() {
                return Err(format!("Two hooks with one URL: {name}"));
            }
        }
        if let Some(protections) = &entry.branch_protections {
            // A declared list is the repository's complete set of protections (a deliberate history rewrite is a
            // change of the declaration).
            if protections
                .iter()
                .any(|p| !pattern!("[A-Za-z0-9_.*/-]+").is_match(&p.rule_name))
            {
                return Err(format!("Invalid branch protection entry: {name}"));
            }
            if protections
                .iter()
                .map(|p| &p.rule_name)
                .collect::<HashSet<_>>()
                .len()
                != protections.len()
            {
                return Err(format!("One branch protection declared twice: {name}"));
            }
        }
        if let Some(keys) = &entry.deploy_keys {
            for key in keys {
                if key.title.is_empty()
                    || !pattern!(
                        "(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+) [A-Za-z0-9+/=]+( .*)?"
                    )
                    .is_match(&key.key)
                {
                    return Err(format!("Invalid deploy key entry: {name}"));
                }
            }
            if keys
                .iter()
                .map(|k| key_material(&k.key))
                .collect::<HashSet<_>>()
                .len()
                != keys.len()
            {
                return Err(format!("One deploy key declared twice: {name}"));
            }
        }
    }
    let mut seen = HashSet::new();
    for entry in &declaration.org_actions_secrets {
        // An organization-level Actions secret: NAME, the sops blob it comes from and, when the blob holds key=value
        // lines (an AWS credentials file), the FIELD to take; `organizations` is "all" (every declared organization)
        // or a list of declared organizations.
        let targets_ok = match &entry.organizations {
            Targets::Word(word) => word == "all",
            Targets::List(list) => !list.is_empty() && list.iter().all(|o| orgs.contains_key(o)),
        };
        if !pattern!("[A-Z][A-Z0-9_]*").is_match(&entry.name)
            || !pattern!("secrets/[A-Za-z0-9_.-]+\\.enc").is_match(&entry.secret)
            || !pattern!("[A-Za-z0-9_]+").is_match(entry.field.as_deref().unwrap_or("x"))
            || !targets_ok
        {
            return Err(format!(
                "Invalid organization Actions secret: {}",
                entry.name
            ));
        }
        if !seen.insert(&entry.name) {
            return Err(format!(
                "Organization Actions secret declared twice: {}",
                entry.name
            ));
        }
    }
    if let Some(placement) = placement {
        // cfrg native verifies every source's and destination's visibility against the placement's `private` flag, so
        // the placement must state what the declaration states (both describe what is, neither changes it).
        for repo in &placement.repositories {
            let declared = repos
                .get(&repo.path)
                .map_or(Visibility::Private, |r| r.visibility);
            let placed = if repo.private {
                Visibility::Private
            } else {
                Visibility::Public
            };
            if declared != placed {
                return Err(format!(
                    "{PLACEMENT} `private` differs from the declaration: {}",
                    repo.path
                ));
            }
        }
    }
    Ok(())
}

/// The forge guard's list: a header and one `owner/repo commit` line per forbidden commit, lower-case names (Forgejo's
/// paths), sorted. The header names the script this program replaces: the committed list is byte-equal to its output
/// until that script is deleted (then the header changes with it).
pub fn forbidden_list(declaration: &Declaration) -> String {
    let mut lines: Vec<String> = declaration
        .repositories
        .iter()
        .flat_map(|(name, entry)| {
            entry
                .forbidden()
                .iter()
                .map(move |oid| format!("{} {oid}", name.to_lowercase()))
        })
        .collect();
    lines.sort();
    let mut text = String::from(
        "# GENERATED by infra scripts/forge-state.py forbidden-list from configs/forge/forge-state.json (forbidden_commits): one line per commit that\n\
         # the pre-receive hook forbidden-commits refuses in a push to that repository. Do not edit; regenerate.\n",
    );
    for line in lines {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// The first refused word, decoded, for the tests of the refusal.
#[cfg(test)]
pub fn tests_word() -> String {
    rot13(REFUSED_WORDS[0].1[1])
}

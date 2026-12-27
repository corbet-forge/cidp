//! The rules of the declaration that its types cannot hold: patterns, counts, and the references between its parts.
//! The refusals and their words are those of `scripts/forge-state.py` `validate()`.
use crate::declaration::{Declaration, Placement, Repo, Targets, Visibility, PLACEMENT};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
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

const SETTINGS_BOOL: [&str; 8] = [
    "has_wiki",
    "has_issues",
    "has_pull_requests",
    "has_projects",
    "has_releases",
    "has_packages",
    "has_actions",
    "archived",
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

/// `moved_from`: a non-empty list of `{"repo": "owner/repo", "at": "<commit id>"}`, each repo once (any case). No
/// component of a name starts with a dot, so none is `..`.
fn check_moved_shape(name: &str, moved: &Value) -> Result<()> {
    let invalid = || format!("Invalid moved_from: {name}");
    let list = moved
        .as_array()
        .filter(|l| !l.is_empty())
        .ok_or_else(invalid)?;
    let mut seen = HashSet::new();
    for item in list {
        let object = item.as_object().ok_or_else(invalid)?;
        let (Some(repo), Some(at)) = (
            object.get("repo").and_then(Value::as_str),
            object.get("at").and_then(Value::as_str),
        ) else {
            return Err(invalid());
        };
        if object.len() != 2
            || !pattern!("[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*").is_match(repo)
            || !pattern!("[0-9a-f]{40}|[0-9a-f]{64}").is_match(at)
            || !seen.insert(repo.to_lowercase())
        {
            return Err(invalid());
        }
    }
    if list.iter().any(|m| {
        m["repo"]
            .as_str()
            .is_some_and(|r| r.to_lowercase() == name.to_lowercase())
    }) {
        return Err(format!("moved_from names the repository itself: {name}"));
    }
    Ok(())
}

/// `signed_push`: `{"scheme": openpgp|present, "mode": observe|enforce, "refs": [full ref names, `*` globs],
/// "keys": {"list": path, "dir": path}}`; `keys` only for openpgp (and then required).
fn check_signed_push_shape(name: &str, signed: &Value) -> Result<()> {
    let invalid = || format!("Invalid signed_push: {name}");
    let object = signed.as_object().ok_or_else(invalid)?;
    let text = |key: &str| object.get(key).and_then(Value::as_str);
    if !["scheme", "mode", "refs"]
        .iter()
        .all(|k| object.contains_key(*k))
        || object
            .keys()
            .any(|k| !["scheme", "mode", "refs", "keys"].contains(&k.as_str()))
        || !matches!(text("scheme"), Some("openpgp" | "present"))
        || !matches!(text("mode"), Some("observe" | "enforce"))
    {
        return Err(invalid());
    }
    // a full ref name; `*` is the hook's glob; no `..`, no empty component, no comma or space (the list is split on them)
    let refs_ok = object["refs"].as_array().is_some_and(|refs| {
        !refs.is_empty()
            && refs.iter().collect::<HashSet<_>>().len() == refs.len()
            && refs.iter().all(|r| {
                r.as_str().is_some_and(|r| {
                    pattern!("refs/[A-Za-z0-9._*-]+(/[A-Za-z0-9._*-]+)*").is_match(r)
                        && !r.contains("..")
                        && !r.ends_with(".lock")
                })
            })
    });
    if !refs_ok {
        return Err(format!("Invalid signed_push refs: {name}"));
    }
    // an absent `keys` and an explicit null are the same thing to the script this program replaces
    let keys = object.get("keys").filter(|k| !k.is_null());
    if text("scheme") == Some("present") {
        if keys.is_some() {
            return Err(format!(
                "signed_push scheme present takes no keys (it only asks that a signature exists): {name}"
            ));
        }
    } else {
        // a path inside the repository: no leading slash or dot component, so no `..`
        let path_ok = |v: &Value| {
            v.as_str().is_some_and(|p| {
                pattern!("[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*").is_match(p)
                    && !p.contains("..")
            })
        };
        let ok = keys.and_then(Value::as_object).is_some_and(|k| {
            k.len() == 2 && k.get("list").is_some_and(path_ok) && k.get("dir").is_some_and(path_ok)
        });
        if !ok {
            return Err(format!(
                "signed_push scheme openpgp needs keys {{list, dir}}, paths inside the repository: {name}"
            ));
        }
    }
    Ok(())
}

/// The copy providers a repository has in the placement (none when it has no entry: no copy is declared). Forgejo
/// paths are case-insensitive, and the placement may spell one in another case.
fn placement_providers<'a>(placement: &'a Placement, path: &str) -> HashSet<&'a str> {
    let path = path.to_lowercase();
    placement
        .repositories
        .iter()
        .filter(|r| r.path.to_lowercase() == path)
        .flat_map(|r| r.destinations.iter().map(|d| d.provider.as_str()))
        .collect()
}

/// The guard does not scan a blob again that a declared source holds, so the destination must not reach readers the
/// source does not have. A public source (and every public ancestor of it) allows any destination. A source that is
/// not public (or has a non-public ancestor) allows only a PRIVATE destination of the SAME owner, and, when the
/// placement is given, with no copy provider that the source lacks (a destination without a placement entry has no
/// copy yet; the check runs again when placement adds one). The ancestors are the sources of the sources: a chain is
/// judged as a whole. `moved_from` stays declared for good: it is what refuses a later public flip of the destination.
fn check_moved_audience(
    repos: &IndexMap<String, Repo>,
    placement: Option<&Placement>,
) -> Result<()> {
    for (name, entry) in repos {
        if entry.moved_from.is_none() {
            continue;
        }
        let mut seen = HashSet::new();
        let mut stack: Vec<&str> = entry.moved().into_iter().map(|(repo, _)| repo).collect();
        while let Some(source) = stack.pop() {
            if !seen.insert(source) {
                continue;
            }
            let Some(declared) = repos.get(source) else {
                return Err(format!(
                    "moved_from names an undeclared repository: {name} <- {source}"
                ));
            };
            stack.extend(declared.moved().into_iter().map(|(repo, _)| repo));
            if declared.visibility == Visibility::Public {
                continue;
            }
            if entry.visibility != Visibility::Private {
                return Err(format!(
                    "A public repository cannot be moved from a non-public one: {name} <- {source}"
                ));
            }
            let owner = |n: &str| n.split('/').next().unwrap_or_default().to_lowercase();
            if owner(source) != owner(name) {
                return Err(format!(
                    "A non-public source moves only into a repository of the same owner: {name} <- {source}"
                ));
            }
            if let Some(placement) = placement {
                if !placement_providers(placement, name)
                    .is_subset(&placement_providers(placement, source))
                {
                    return Err(format!(
                        "The destination has a copy provider that the non-public source lacks: {name} <- {source}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `licence`: an SPDX expression, `upstream`, or "no licence" (not on a public repository); several projects in one
/// repository give `{".": <value>, "<folder>": <value>}`.
fn check_licence(name: &str, value: &Value, visibility: Visibility) -> Result<()> {
    let by_folder: Vec<(&str, &Value)> = match value.as_object() {
        Some(map) => map.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        None => vec![(".", value)],
    };
    if !by_folder.iter().any(|(folder, _)| *folder == ".")
        || !by_folder.iter().all(|(folder, _)| {
            pattern!("\\.|[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")
                .is_match(folder)
        })
    {
        return Err(format!(
            "Invalid licence folders (\".\" and relative folders): {name}"
        ));
    }
    for (_, value) in by_folder {
        let text = value.as_str().unwrap_or_default();
        if text == "none: private, all rights reserved" {
            if visibility != Visibility::Private {
                return Err(format!(
                    "A public repository cannot have no licence: {name}"
                ));
            }
        } else if text != "upstream"
            && !pattern!("[A-Za-z0-9.+-]+( (AND|OR|WITH) [A-Za-z0-9.+-]+)*").is_match(text)
        {
            return Err(format!("Invalid licence: {name}"));
        }
    }
    Ok(())
}

pub fn validate(declaration: &Declaration, placement: Option<&Placement>) -> Result<()> {
    if declaration.schema != 1 {
        return Err("Unsupported declaration schema".into());
    }
    let personal = &declaration.personal_namespaces;
    let reserved = &declaration.reserved_identities;
    for (field, list) in [
        ("personal_namespaces", personal),
        ("reserved_identities", reserved),
    ] {
        let mut seen = HashSet::new();
        if list.is_empty() || !list.iter().all(|n| name_ok(n) && seen.insert(n)) {
            return Err(format!(
                "The declaration needs {field}: a list of distinct names, not empty"
            ));
        }
    }
    // A forge takes a name in any case for the same account.
    let among = |list: &[String], name: &str| list.iter().any(|n| n.eq_ignore_ascii_case(name));
    let (orgs, repos) = (&declaration.organizations, &declaration.repositories);
    if let Some(priority) = &declaration.priority_orgs {
        // `null` arrives here as a value (the field keeps what was written) and
        // is not an array, like every other non-list shape.
        let invalid =
            || "priority_orgs must be a list of distinct declared organizations".to_owned();
        let list = priority.as_array().ok_or_else(invalid)?;
        let mut seen = HashSet::new();
        for org in list {
            let org = org.as_str().ok_or_else(invalid)?;
            if !orgs.contains_key(org) || !seen.insert(org) {
                return Err(invalid());
            }
        }
    }
    // A personal namespace is a user of the forge, not an organization; a reserved identity (a single-sign-on login) is
    // neither, so it may be no organization, no personal namespace and own no repository here.
    if orgs
        .keys()
        .any(|o| among(personal, o) || among(reserved, o))
        || personal.iter().any(|p| among(reserved, p))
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
        if among(reserved, owner) {
            return Err(format!(
                "Forgejo personal repositories belong under {}: {name}",
                personal.join(", ")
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
            && entry.moved_from.is_none()
            && entry.signed_push.is_none()
            && entry.derived_protection.is_none()
            && entry.licence.is_none()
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
        if let Some(moved) = &entry.moved_from {
            check_moved_shape(name, moved)?;
        }
        if let Some(signed) = &entry.signed_push {
            check_signed_push_shape(name, signed)?;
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
        if entry
            .derived_protection
            .as_ref()
            .is_some_and(|v| *v != Value::Bool(false))
        {
            return Err(format!(
                "derived_protection can only be false (an opt-out of the derived branch protection): {name}"
            ));
        }
        if let Some(licence) = &entry.licence {
            check_licence(name, licence, entry.visibility)?;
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
    check_moved_audience(repos, placement)?;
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

/// The forge guard's moved-from list: a header and one `destination source commit` line per declared `moved_from`,
/// lower-case names (Forgejo's paths), sorted. The pre-receive hook secret-scan does not refuse a blob that is in the
/// history of that commit of the declared source.
pub fn moved_list(declaration: &Declaration) -> String {
    let mut lines: Vec<String> = declaration
        .repositories
        .iter()
        .flat_map(|(name, entry)| {
            entry.moved().into_iter().map(move |(source, at)| {
                format!("{} {} {at}", name.to_lowercase(), source.to_lowercase())
            })
        })
        .collect();
    lines.sort();
    let mut text = String::from(
        "# GENERATED by infra scripts/forge-state.py moved-list from configs/forge/forge-state.json (moved_from): one line `destination source commit` (lower-case owner/repo,\n\
         # the source's commit that was reviewed) per repository that was moved with its history. The pre-receive hook secret-scan does not refuse a blob that is in the\n\
         # history of that commit of the declared source. Do not edit; regenerate.\n",
    );
    for line in lines {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// The forge guard's signed-push list: a header and one `owner/repo scheme mode refs keys-list keys-dir` line per
/// declared `signed_push`, lower-case names (Forgejo's paths), sorted; `-` where keys do not apply.
pub fn signed_push_list(declaration: &Declaration) -> String {
    let mut lines: Vec<String> = declaration
        .repositories
        .iter()
        .filter_map(|(name, entry)| {
            let signed = entry.signed_push.as_ref()?;
            let text =
                |v: &Value, key: &str| v.get(key).and_then(Value::as_str).unwrap_or("-").to_owned();
            let refs: Vec<&str> = signed["refs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let keys = signed.get("keys").cloned().unwrap_or(Value::Null);
            Some(
                [
                    name.to_lowercase(),
                    text(signed, "scheme"),
                    text(signed, "mode"),
                    refs.join(","),
                    text(&keys, "list"),
                    text(&keys, "dir"),
                ]
                .join(" "),
            )
        })
        .collect();
    lines.sort();
    let mut text = String::from(
        "# GENERATED by infra scripts/forge-state.py signed-push-list from configs/forge/forge-state.json (signed_push): one line `owner/repo scheme mode refs keys-list keys-dir` (lower-case\n\
         # owner/repo, refs a comma list where `*` globs, `-` where a field does not apply) per repository whose pushes the pre-receive hook signed-push judges: the commits a push\n\
         # adds to those refs need a valid signature (scheme openpgp: of a key of the repository's own key list; present: a signature exists). mode observe logs and accepts, enforce\n\
         # refuses. Do not edit; regenerate.\n",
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

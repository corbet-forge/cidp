//! The declaration (`configs/forge/forge-state.json`) and the placement (`configs/forge/placement.json`, key `native`)
//! as typed data. Every closed object refuses a field it does not name (`deny_unknown_fields`): that is the refusal of
//! an unknown field. The rest of the rules (patterns, counts, cross references) are in [`crate::validate`].
//!
//! The order of the file is kept (`IndexMap`, and the settings of a repository as an ordered map): the report lists a
//! repository's settings in the order the declaration gives them.
// The whole declaration is typed now; the fields no mode reads yet are read by the slices that port hooks, keys,
// protections, teams, secrets and applications.
#![allow(dead_code)]
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// An optional field may be absent, but one that is written must hold a value of its type: an explicit `null` is
/// refused, as the script this program replaces refuses it (a plain `Option` would read it as absent).
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Where the declaration and the placement are inside an infra checkout.
pub const DECLARATION: &str = "configs/forge/forge-state.json";
pub const PLACEMENT: &str = "configs/forge/placement.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    Private,
    Public,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Private => "private",
            Visibility::Public => "public",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub schema: i64,
    /// Free text: what the declaration is for.
    #[serde(default, deserialize_with = "present")]
    pub rule: Option<String>,
    #[serde(default)]
    pub personal_namespaces: Vec<String>,
    /// Names that are only a login and never an account or organization of the forge: the single-sign-on identities of
    /// the deployment. Required (`validate`): a missing protection must not look like none needed.
    #[serde(default)]
    pub reserved_identities: Vec<String>,
    pub organizations: IndexMap<String, Org>,
    pub repositories: IndexMap<String, Repo>,
    #[serde(default)]
    pub org_actions_secrets: Vec<OrgSecret>,
    #[serde(default)]
    pub system_hooks: Vec<Hook>,
    #[serde(default)]
    pub oauth2_applications: Vec<OAuthApp>,
    /// Organizations whose dispatched CI runs rank above other dispatches; reconciled with nothing on Forgejo.
    /// Kept as the value written so `validate` checks the exact rule (list of distinct declared organizations).
    #[serde(default, deserialize_with = "present")]
    pub priority_orgs: Option<Value>,
}

impl Repo {
    /// The commits no push to this repository may contain.
    pub fn forbidden(&self) -> &[String] {
        self.forbidden_commits.as_deref().unwrap_or_default()
    }

    /// The `(source, commit)` pairs of `moved_from`, as written. Meaningful after `validate` (a malformed entry is
    /// skipped here; `validate` refuses it).
    pub fn moved(&self) -> Vec<(&str, &str)> {
        self.moved_from
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| Some((m.get("repo")?.as_str()?, m.get("at")?.as_str()?)))
            .collect()
    }

    /// The declared setting `key`, if any.
    pub fn setting(&self, key: &str) -> Option<&Value> {
        self.settings.as_ref().and_then(|s| s.get(key))
    }
}

impl Declaration {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| format!("The declaration cannot be read: {e}"))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Org {
    pub id: i64,
    pub visibility: Visibility,
    #[serde(default, deserialize_with = "present")]
    pub description: Option<String>,
    /// Only `false` is valid: the organization runs no CI (the archive).
    #[serde(default, deserialize_with = "present")]
    pub ci: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    pub teams: Option<IndexMap<String, Team>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Team {
    pub permission: String,
    pub repositories: Vec<String>,
    /// Absent: the members are left alone.
    #[serde(default, deserialize_with = "present")]
    pub members: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    pub visibility: Visibility,
    /// Only `true` is valid (organizations only).
    #[serde(default, deserialize_with = "present")]
    pub create: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    pub forbidden_commits: Option<Vec<String>>,
    /// The declared repositories this one was moved from with their history: a list of `{"repo", "at"}`. Kept as the
    /// value that was written: the shape is checked by `validate` in the words of the script this program replaces
    /// (see [`Repo::moved`] for the checked list).
    #[serde(default, deserialize_with = "present")]
    pub moved_from: Option<Value>,
    /// The refusal of an unsigned push (`scheme`, `mode`, `refs`, `keys`); the shape is checked by `validate`.
    #[serde(default, deserialize_with = "present")]
    pub signed_push: Option<Value>,
    /// Only `false` is valid: the opt-out of the derived correction of the branch protection.
    #[serde(default, deserialize_with = "present")]
    pub derived_protection: Option<Value>,
    /// The licence the owner set (one value, or one per folder); the shape is checked by `validate`. Nothing
    /// reconciles it.
    #[serde(default, deserialize_with = "present")]
    pub licence: Option<Value>,
    /// In the order of the file; the allowed keys and their types are checked by `validate`.
    #[serde(default, deserialize_with = "present")]
    pub settings: Option<IndexMap<String, Value>>,
    #[serde(default, deserialize_with = "present")]
    pub topics: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    pub hooks: Option<Vec<Hook>>,
    #[serde(default, deserialize_with = "present")]
    pub deploy_keys: Option<Vec<DeployKey>>,
    #[serde(default, deserialize_with = "present")]
    pub branch_protections: Option<Vec<Protection>>,
}

/// A repository hook, or a system hook (which also carries a `brain:` secret).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(default, deserialize_with = "present")]
    pub content_type: Option<String>,
    pub events: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    pub branch_filter: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub active: Option<bool>,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployKey {
    pub title: String,
    pub key: String,
    pub read_only: bool,
}

/// A branch protection (Forgejo's names). The first three are always stated; the others are compared when given.
/// `order` holds the declared field names in the order the declaration gives them, which the report lines follow (as the
/// script's, which goes through the declared dictionary).
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "serde_json::Map<String, serde_json::Value>")]
pub struct Protection {
    pub rule_name: String,
    pub enable_push: bool,
    pub apply_to_admins: bool,
    pub enable_push_whitelist: Option<bool>,
    pub push_whitelist_deploy_keys: Option<bool>,
    pub push_whitelist_usernames: Option<Vec<String>>,
    pub push_whitelist_teams: Option<Vec<String>>,
    pub enable_merge_whitelist: Option<bool>,
    pub merge_whitelist_usernames: Option<Vec<String>>,
    pub merge_whitelist_teams: Option<Vec<String>>,
    pub enable_status_check: Option<bool>,
    pub status_check_contexts: Option<Vec<String>>,
    pub protected_file_patterns: Option<String>,
    pub order: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectionFields {
    rule_name: String,
    enable_push: bool,
    apply_to_admins: bool,
    #[serde(default, deserialize_with = "present")]
    enable_push_whitelist: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    push_whitelist_deploy_keys: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    push_whitelist_usernames: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    push_whitelist_teams: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    enable_merge_whitelist: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    merge_whitelist_usernames: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    merge_whitelist_teams: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    enable_status_check: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    status_check_contexts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    protected_file_patterns: Option<String>,
}

impl TryFrom<serde_json::Map<String, serde_json::Value>> for Protection {
    type Error = String;

    fn try_from(map: serde_json::Map<String, serde_json::Value>) -> Result<Self, String> {
        let order = map.keys().cloned().collect();
        let f: ProtectionFields =
            serde_json::from_value(serde_json::Value::Object(map)).map_err(|e| e.to_string())?;
        Ok(Protection {
            rule_name: f.rule_name,
            enable_push: f.enable_push,
            apply_to_admins: f.apply_to_admins,
            enable_push_whitelist: f.enable_push_whitelist,
            push_whitelist_deploy_keys: f.push_whitelist_deploy_keys,
            push_whitelist_usernames: f.push_whitelist_usernames,
            push_whitelist_teams: f.push_whitelist_teams,
            enable_merge_whitelist: f.enable_merge_whitelist,
            merge_whitelist_usernames: f.merge_whitelist_usernames,
            merge_whitelist_teams: f.merge_whitelist_teams,
            enable_status_check: f.enable_status_check,
            status_check_contexts: f.status_check_contexts,
            protected_file_patterns: f.protected_file_patterns,
            order,
        })
    }
}

/// An organization-level Actions secret.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgSecret {
    pub name: String,
    pub secret: String,
    #[serde(default, deserialize_with = "present")]
    pub field: Option<String>,
    pub organizations: Targets,
}

/// `"all"` (every declared organization) or a list of them.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Targets {
    Word(String),
    List(Vec<String>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthApp {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub confidential_client: bool,
}

/// The part of the placement this program reads.
#[derive(Debug, Clone, Deserialize)]
pub struct Placement {
    pub repositories: Vec<Placed>,
    #[serde(default)]
    pub contributed: Vec<Contributed>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Placed {
    pub path: String,
    pub private: bool,
    /// The copies of the repository; only the provider of each is read.
    #[serde(default)]
    pub destinations: Vec<Destination>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Destination {
    pub provider: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Contributed {
    #[serde(default)]
    pub forks: Vec<String>,
}

impl Placement {
    /// A placement file as given with `--placement`: the native view itself.
    pub fn parse_native(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| format!("The placement cannot be read: {e}"))
    }

    /// The repository's `configs/forge/placement.json`: the native view is under the key `native`.
    pub fn parse_file(text: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct File {
            native: Placement,
        }
        serde_json::from_str::<File>(text)
            .map(|f| f.native)
            .map_err(|e| format!("The placement cannot be read: {e}"))
    }

    /// The contributed projects' repositories on this forge (`contributed[].forks`, either spelling of the forge host),
    /// sorted and without repeats.
    pub fn contributed_paths(&self) -> Vec<String> {
        let hosts = ["https://forge.corbet.ch/", "https://git.corbet.ch/"];
        let mut paths: Vec<String> = self
            .contributed
            .iter()
            .flat_map(|project| &project.forks)
            .flat_map(|fork| {
                hosts
                    .iter()
                    .filter_map(move |host| fork.strip_prefix(host).map(str::to_owned))
            })
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }
}

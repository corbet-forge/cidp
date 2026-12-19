//! The objects of one repository beyond its settings: its webhooks (`hooks`), its deploy keys (`deploy_keys`) and
//! its branch protections (`branch_protections`) — the same decisions, order of requests and report lines as the
//! script this program replaces (`Reconciler.hooks`/`deploy_keys`/`branch_protections`, `wanted_hook`,
//! `hook_differs`, `key_material`). Called from [`Planner::run`](crate::plan::Planner::run) where the script calls
//! them: after the topics, only when the repository is not frozen (not declared archived and already archived).
//!
//! A declared list is the repository's complete set. A plan holds no editor and writes nothing; an apply writes
//! what the plan lists and reads every family back (a difference is the script's `NotConverged`).
use crate::declaration::{DeployKey, Hook, Protection};
use crate::obj;
use crate::plan::{repo_id, Failure, Planner, Result};
use crate::secrets::Secrets;
use crate::validate::key_material;
use cidf::{
    BranchProtectionEdit, HookConfig, HookEdit, NewBranchProtection, NewDeployKey, NewHook,
    RepositoryHook,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// The protection fields a declaration may state (`PROTECTION_ALL` of the script): the three required ones and the
/// optional ones, in the declaration struct's order.
const PROTECTION_FIELDS: [&str; 13] = [
    "rule_name",
    "enable_push",
    "apply_to_admins",
    "enable_push_whitelist",
    "push_whitelist_deploy_keys",
    "push_whitelist_usernames",
    "push_whitelist_teams",
    "enable_merge_whitelist",
    "merge_whitelist_usernames",
    "merge_whitelist_teams",
    "enable_status_check",
    "status_check_contexts",
    "protected_file_patterns",
];

/// The optional protection fields (`PROTECTION_OPTIONAL` of the script): a patch that touches one always carries
/// `enable_push` (the forge ignores the whitelist fields of a patch without it).
const PROTECTION_OPTIONAL: [&str; 10] = [
    "enable_push_whitelist",
    "push_whitelist_deploy_keys",
    "push_whitelist_usernames",
    "push_whitelist_teams",
    "enable_merge_whitelist",
    "merge_whitelist_usernames",
    "merge_whitelist_teams",
    "enable_status_check",
    "status_check_contexts",
    "protected_file_patterns",
];

/// The value of a declared protection's field `key` (`None` when it does not declare it).
fn declared_field(rule: &Protection, key: &str) -> Option<Value> {
    match key {
        "rule_name" => Some(Value::String(rule.rule_name.clone())),
        "enable_push" => Some(Value::Bool(rule.enable_push)),
        "apply_to_admins" => Some(Value::Bool(rule.apply_to_admins)),
        "enable_push_whitelist" => rule.enable_push_whitelist.map(Value::Bool),
        "push_whitelist_deploy_keys" => rule.push_whitelist_deploy_keys.map(Value::Bool),
        "push_whitelist_usernames" => rule.push_whitelist_usernames.as_ref().map(|v| json!(v)),
        "push_whitelist_teams" => rule.push_whitelist_teams.as_ref().map(|v| json!(v)),
        "enable_merge_whitelist" => rule.enable_merge_whitelist.map(Value::Bool),
        "merge_whitelist_usernames" => rule.merge_whitelist_usernames.as_ref().map(|v| json!(v)),
        "merge_whitelist_teams" => rule.merge_whitelist_teams.as_ref().map(|v| json!(v)),
        "enable_status_check" => rule.enable_status_check.map(Value::Bool),
        "status_check_contexts" => rule.status_check_contexts.as_ref().map(|v| json!(v)),
        "protected_file_patterns" => rule
            .protected_file_patterns
            .as_ref()
            .map(|v| Value::String(v.clone())),
        _ => None,
    }
}

/// The declared fields but the rule name on which the live rule differs, in the order above.
fn protection_diff(rule: &Protection, live: &Map<String, Value>) -> Map<String, Value> {
    let mut diff = Map::new();
    for key in PROTECTION_FIELDS {
        if key == "rule_name" {
            continue;
        }
        if let Some(declared) = declared_field(rule, key) {
            if live.get(key) != Some(&declared) {
                diff.insert(key.to_owned(), declared);
            }
        }
    }
    diff
}

/// The JSON `to` of a `branch-protection-create` line: the declared fields but the rule name.
fn protection_to(rule: &Protection) -> Map<String, Value> {
    let mut to = Map::new();
    for key in PROTECTION_FIELDS {
        if key == "rule_name" {
            continue;
        }
        if let Some(value) = declared_field(rule, key) {
            to.insert(key.to_owned(), value);
        }
    }
    to
}

/// The declared protection as the body Forgejo receives on its creation.
fn new_protection(rule: &Protection) -> NewBranchProtection {
    NewBranchProtection {
        rule_name: rule.rule_name.clone(),
        enable_push: rule.enable_push,
        apply_to_admins: rule.apply_to_admins,
        enable_push_whitelist: rule.enable_push_whitelist,
        push_whitelist_deploy_keys: rule.push_whitelist_deploy_keys,
        push_whitelist_usernames: rule.push_whitelist_usernames.clone(),
        push_whitelist_teams: rule.push_whitelist_teams.clone(),
        enable_merge_whitelist: rule.enable_merge_whitelist,
        merge_whitelist_usernames: rule.merge_whitelist_usernames.clone(),
        merge_whitelist_teams: rule.merge_whitelist_teams.clone(),
        enable_status_check: rule.enable_status_check,
        status_check_contexts: rule.status_check_contexts.clone(),
        protected_file_patterns: rule.protected_file_patterns.clone(),
    }
}

/// Whether a webhook differs from the declared one (`hook_differs` of the script): type, active, the events as a
/// set, the branch filter (empty for none) and the content type. Its secret is never compared (the forge never
/// returns it).
fn hook_differs(hook: &Hook, live: &RepositoryHook) -> bool {
    let mut declared_events = hook.events.clone();
    declared_events.sort();
    let mut live_events = live.events.clone();
    live_events.sort();
    live.kind != hook.kind
        || live.active != hook.active.unwrap_or(true)
        || live_events != declared_events
        || live.branch_filter != hook.branch_filter.as_deref().unwrap_or("")
        || live.content_type.as_deref() != Some(hook.content_type.as_deref().unwrap_or("json"))
}

/// The secret of `hook`, read through the run's `Secrets`.
fn hook_secret(secrets: &Option<Arc<Secrets>>, hook: &Hook) -> Result<String> {
    let Some(secrets) = secrets else {
        return Err(Failure(format!(
            "The hook secret cannot be read: {}",
            hook.secret
        )));
    };
    secrets.get(&hook.secret).map_err(Failure)
}

/// `wanted_hook` of the script, with its config in the order the script writes it.
fn wanted_config(hook: &Hook, secret: String) -> HookConfig {
    HookConfig {
        url: hook.url.clone(),
        content_type: hook.content_type.clone().unwrap_or_else(|| "json".into()),
        secret,
    }
}

impl<'a> Planner<'a> {
    /// The repository's webhooks reconciled with the declared list (its complete set): an undeclared hook is
    /// deleted, a hook whose type differs is replaced (the forge cannot change a type), a missing one created, a
    /// differing one edited — and, with `rotate`, edited even when it does not differ (its secret is sent again).
    pub(crate) fn hooks(&mut self, name: &str, wanted: &[Hook]) -> Result<()> {
        let id = repo_id(name)?;
        let live = self.admin.hooks(&id)?;
        let by_url: BTreeMap<&str, &RepositoryHook> =
            live.iter().map(|h| (h.url.as_str(), h)).collect();
        let declared: HashSet<&str> = wanted.iter().map(|h| h.url.as_str()).collect();
        let before = self.changes;
        for (url, hook) in &by_url {
            if !declared.contains(url) {
                if let Some(editor) = self.editor {
                    editor.delete_hook(&id, hook.id)?;
                    self.written.insert(name.to_owned());
                }
                self.change(obj! {"repository" => name, "change" => "hook-delete", "hook" => hook.id, "url" => url});
            }
        }
        for hook in wanted {
            let mut current = by_url.get(hook.url.as_str()).copied();
            if let Some(found) = current {
                if found.kind != hook.kind {
                    // Forgejo cannot change a hook's type: the hook is replaced.
                    if let Some(editor) = self.editor {
                        editor.delete_hook(&id, found.id)?;
                        self.written.insert(name.to_owned());
                    }
                    self.change(obj! {"repository" => name, "change" => "hook-delete", "hook" => found.id, "url" => hook.url});
                    current = None;
                }
            }
            match current {
                None => {
                    if let Some(editor) = self.editor {
                        let secret = hook_secret(&self.secrets, hook)?;
                        editor.create_hook(
                            &id,
                            &NewHook {
                                kind: hook.kind.clone(),
                                active: hook.active.unwrap_or(true),
                                events: hook.events.clone(),
                                branch_filter: hook.branch_filter.clone().unwrap_or_default(),
                                config: wanted_config(hook, secret),
                            },
                        )?;
                        self.written.insert(name.to_owned());
                    }
                    self.change(
                        obj! {"repository" => name, "change" => "hook-create", "url" => hook.url},
                    );
                }
                Some(found) => {
                    if hook_differs(hook, found) || self.rotate {
                        if let Some(editor) = self.editor {
                            let secret = hook_secret(&self.secrets, hook)?;
                            editor.edit_hook(
                                &id,
                                found.id,
                                &HookEdit {
                                    active: hook.active.unwrap_or(true),
                                    events: hook.events.clone(),
                                    branch_filter: hook.branch_filter.clone().unwrap_or_default(),
                                    config: wanted_config(hook, secret),
                                },
                            )?;
                            self.written.insert(name.to_owned());
                        }
                        let rotate = self.rotate;
                        self.change(obj! {"repository" => name, "change" => "hook-update", "hook" => found.id, "url" => hook.url, "rotate" => rotate});
                    }
                }
            }
        }
        if self.editor.is_some() && self.changes != before {
            let after = self.admin.hooks(&id)?;
            let after_by_url: BTreeMap<&str, &RepositoryHook> =
                after.iter().map(|h| (h.url.as_str(), h)).collect();
            let converged = after_by_url.keys().copied().collect::<HashSet<_>>() == declared
                && wanted.iter().all(|hook| {
                    after_by_url
                        .get(hook.url.as_str())
                        .is_some_and(|found| !hook_differs(hook, found))
                });
            if !converged {
                return Err(Failure::not_converged("Repository hooks", name));
            }
        }
        Ok(())
    }

    /// The repository's deploy keys reconciled with the declared list: a key whose material is undeclared, or whose
    /// title or read access differs, is deleted (the forge cannot edit one: a changed key is a new key), and a
    /// declared key whose material is missing is created.
    pub(crate) fn deploy_keys(&mut self, name: &str, wanted: &[DeployKey]) -> Result<()> {
        let id = repo_id(name)?;
        let live = self.admin.deploy_keys(&id)?;
        let before = self.changes;
        let mut by_material: BTreeMap<String, &cidf::DeployKey> = BTreeMap::new();
        for key in &live {
            by_material.insert(key_material(&key.key), key);
        }
        let declared: BTreeMap<String, &DeployKey> =
            wanted.iter().map(|k| (key_material(&k.key), k)).collect();
        for (material, key) in by_material.clone() {
            let stale = match declared.get(&material) {
                None => true,
                Some(want) => {
                    (key.title.as_str(), key.read_only) != (want.title.as_str(), want.read_only)
                }
            };
            if stale {
                if let Some(editor) = self.editor {
                    editor.delete_deploy_key(&id, key.id)?;
                    self.written.insert(name.to_owned());
                }
                self.change(obj! {"repository" => name, "change" => "deploy-key-delete", "key" => key.id, "title" => key.title});
                by_material.remove(&material);
            }
        }
        for want in wanted {
            if !by_material.contains_key(&key_material(&want.key)) {
                if let Some(editor) = self.editor {
                    editor.create_deploy_key(
                        &id,
                        &NewDeployKey {
                            title: want.title.clone(),
                            key: want.key.clone(),
                            read_only: want.read_only,
                        },
                    )?;
                    self.written.insert(name.to_owned());
                }
                self.change(obj! {"repository" => name, "change" => "deploy-key-create", "title" => want.title, "read_only" => want.read_only});
            }
        }
        if self.editor.is_some() && self.changes != before {
            let after = self.admin.deploy_keys(&id)?;
            let wanted_map: BTreeMap<String, (&str, bool)> = declared
                .iter()
                .map(|(m, k)| (m.clone(), (k.title.as_str(), k.read_only)))
                .collect();
            let after_map: BTreeMap<String, (&str, bool)> = after
                .iter()
                .map(|k| (key_material(&k.key), (k.title.as_str(), k.read_only)))
                .collect();
            if after_map != wanted_map {
                return Err(Failure::not_converged("Deploy keys", name));
            }
        }
        Ok(())
    }

    /// The repository's branch protections reconciled with the declared list (its complete set, compared on the
    /// declared fields of the live rules, whatever they are): an undeclared rule is deleted, a missing one created,
    /// a differing one patched with exactly its difference — plus `enable_push` when the difference touches an
    /// optional field, which the forge requires or it ignores the whitelist fields of the patch.
    pub(crate) fn branch_protections(&mut self, name: &str, wanted: &[Protection]) -> Result<()> {
        let id = repo_id(name)?;
        let live = live_protections(self.admin.branch_protection_objects(&id)?);
        let declared: BTreeMap<&str, &Protection> =
            wanted.iter().map(|r| (r.rule_name.as_str(), r)).collect();
        let before = self.changes;
        for rule_name in live.keys() {
            if !declared.contains_key(rule_name.as_str()) {
                if let Some(editor) = self.editor {
                    editor.delete_branch_protection(&id, rule_name)?;
                    self.written.insert(name.to_owned());
                }
                self.change(obj! {"repository" => name, "change" => "branch-protection-delete", "rule" => rule_name});
            }
        }
        for (rule_name, rule) in &declared {
            match live.get(*rule_name) {
                None => {
                    if let Some(editor) = self.editor {
                        editor.create_branch_protection(&id, &new_protection(rule))?;
                        self.written.insert(name.to_owned());
                    }
                    let mut fields = obj! {"repository" => name, "change" => "branch-protection-create", "rule" => rule_name};
                    fields.insert("to".to_owned(), Value::Object(protection_to(rule)));
                    self.change(fields);
                }
                Some(current) => {
                    let diff = protection_diff(rule, current);
                    if !diff.is_empty() {
                        let mut edit = BranchProtectionEdit::default();
                        for (key, value) in &diff {
                            edit.set(key, value).map_err(|e| {
                                Failure(format!(
                                    "the branch protection field {key} cannot be sent: {e}"
                                ))
                            })?;
                        }
                        if diff
                            .keys()
                            .any(|k| PROTECTION_OPTIONAL.contains(&k.as_str()))
                        {
                            edit.enable_push = Some(rule.enable_push);
                        }
                        if let Some(editor) = self.editor {
                            editor.edit_branch_protection(&id, rule_name, &edit)?;
                            self.written.insert(name.to_owned());
                        }
                        let mut fields = obj! {"repository" => name, "change" => "branch-protection-update", "rule" => rule_name};
                        fields.insert("to".to_owned(), Value::Object(diff));
                        self.change(fields);
                    }
                }
            }
        }
        if self.editor.is_some() && self.changes != before {
            let after = live_protections(self.admin.branch_protection_objects(&id)?);
            let converged = after.keys().map(String::as_str).collect::<HashSet<_>>()
                == declared.keys().copied().collect::<HashSet<_>>()
                && declared.iter().all(|(rule_name, rule)| {
                    after
                        .get(*rule_name)
                        .is_some_and(|current| protection_diff(rule, current).is_empty())
                });
            if !converged {
                return Err(Failure::not_converged("Branch protections", name));
            }
        }
        Ok(())
    }
}

/// The live branch protections by rule name: the raw objects, whatever fields the forge states on them.
fn live_protections(objects: Vec<Value>) -> BTreeMap<String, Map<String, Value>> {
    let mut live = BTreeMap::new();
    for object in objects {
        if let Some(map) = object.as_object() {
            let rule = map
                .get("rule_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            live.insert(rule, map.clone());
        }
    }
    live
}

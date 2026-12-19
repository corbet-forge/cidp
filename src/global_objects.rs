//! The system hooks and the OAuth2 applications: the steps that run before (and on their own apart from) the
//! repositories. A system hook is called for every repository of the forge and matched by url; an OAuth2 application
//! belongs to the token's user and is matched by name. Both are created and corrected, never deleted, and every write
//! is read back: the stored events (a forge once dropped some) and the stored application must match the declaration.
use crate::declaration::{Hook, OAuthApp};
use crate::plan::{Failure, Result};
use crate::secrets::Secrets;
use cidf::{NewOAuth2Application, NewSystemHook, SystemHook};
use serde_json::Value;
use std::collections::BTreeMap;

/// What the global steps need of the planner (its reads, its editor when applying, its report).
pub(crate) struct Globals<'a> {
    pub admin: &'a cidf::Admin,
    pub editor: Option<&'a cidf::Editor>,
    pub apply: bool,
    pub secrets: Option<std::sync::Arc<Secrets>>,
    pub rotate: bool,
    /// The change lines are collected here in order (with `applied` already appended); the caller reports them.
    pub changes: u32,
    pub lines: Vec<serde_json::Map<String, Value>>,
}

fn sorted(values: &[String]) -> Vec<String> {
    let mut values = values.to_vec();
    values.sort();
    values
}

/// Whether the live hook differs from the wanted one (the script's `hook_differs`).
fn hook_differs(hook: &Hook, live: &SystemHook) -> bool {
    let want_content = hook.content_type.as_deref().unwrap_or("json");
    (
        live.kind.as_str(),
        live.active,
        sorted(&live.events),
        live.branch_filter.clone(),
        live.config.content_type.clone(),
    ) != (
        hook.kind.as_str(),
        hook.active.unwrap_or(true),
        sorted(&hook.events),
        hook.branch_filter.clone().unwrap_or_default(),
        want_content.to_owned(),
    )
}

fn secret(secrets: &Option<std::sync::Arc<Secrets>>, reference: &str) -> Result<String> {
    match secrets {
        Some(secrets) => secrets.get(reference).map_err(Failure),
        None => Err(Failure(format!(
            "The hook secret cannot be read: {reference}: no secret store"
        ))),
    }
}

fn wanted(hook: &Hook, secrets: &Option<std::sync::Arc<Secrets>>) -> Result<NewSystemHook> {
    Ok(NewSystemHook {
        kind: hook.kind.clone(),
        active: hook.active.unwrap_or(true),
        events: hook.events.clone(),
        branch_filter: hook.branch_filter.clone().unwrap_or_default(),
        url: hook.url.clone(),
        content_type: hook.content_type.clone().unwrap_or_else(|| "json".into()),
        secret: secret(secrets, &hook.secret)?,
    })
}

/// The declared SYSTEM webhooks (`/admin/hooks`). A type change is refused, never improvised.
pub(crate) fn system_hooks(g: &mut Globals<'_>, wanted_hooks: &[Hook]) -> Result<()> {
    if wanted_hooks.is_empty() {
        return Ok(());
    }
    let live: BTreeMap<String, SystemHook> =
        crate::plan::all_pages(|page| g.admin.system_hooks(page))?
            .into_iter()
            .map(|hook| (hook.config.url.clone(), hook))
            .collect();
    let before = g.changes;
    for hook in wanted_hooks {
        let current = live.get(&hook.url);
        if let Some(current) = current {
            if current.kind != hook.kind {
                return Err(Failure(format!(
                    "A system hook cannot change its type, remove it by hand: {}",
                    hook.url
                )));
            }
        }
        match current {
            None => {
                if g.apply {
                    let body = wanted(hook, &g.secrets)?;
                    if let Some(editor) = g.editor {
                        editor.create_system_hook(&body)?;
                    }
                }
                let events = sorted(&hook.events);
                g.changes += 1;
                g.lines.push(crate::obj! {
                    "system_hook" => hook.url.clone(), "change" => "system-hook-create",
                    "events" => events, "applied" => g.apply
                });
            }
            Some(current) => {
                if hook_differs(hook, current) || g.rotate {
                    if g.apply {
                        let body = wanted(hook, &g.secrets)?.edit();
                        if let Some(editor) = g.editor {
                            editor.edit_system_hook(current.id, &body)?;
                        }
                    }
                    let id = current.id;
                    let rotate = g.rotate;
                    g.changes += 1;
                    g.lines.push(crate::obj! {
                        "system_hook" => hook.url.clone(), "change" => "system-hook-update",
                        "hook" => id, "rotate" => rotate, "applied" => g.apply
                    });
                }
            }
        }
    }
    if g.apply && g.changes != before {
        let after: BTreeMap<String, SystemHook> =
            crate::plan::all_pages(|page| g.admin.system_hooks(page))?
                .into_iter()
                .map(|hook| (hook.config.url.clone(), hook))
                .collect();
        for hook in wanted_hooks {
            match after.get(&hook.url) {
                Some(stored) if !hook_differs(hook, stored) => {}
                stored => {
                    let events = stored.map_or_else(Vec::new, |h| sorted(&h.events));
                    return Err(Failure(format!(
                        "System hook did not converge (events stored: {}): {}",
                        python_list(&events),
                        hook.url
                    )));
                }
            }
        }
    }
    Ok(())
}

fn app_differs(app: &OAuthApp, current: &cidf::OAuth2Application) -> bool {
    sorted(&current.redirect_uris) != sorted(&app.redirect_uris)
        || current.confidential_client != app.confidential_client
}

/// The declared OAuth2 applications (`/user/applications/oauth2`). The client secret is never kept.
pub(crate) fn oauth2_applications(g: &mut Globals<'_>, wanted_apps: &[OAuthApp]) -> Result<()> {
    if wanted_apps.is_empty() {
        return Ok(());
    }
    let live: BTreeMap<String, cidf::OAuth2Application> =
        crate::plan::all_pages(|page| g.admin.oauth2_applications(page))?
            .into_iter()
            .map(|app| (app.name.clone(), app))
            .collect();
    let before = g.changes;
    for app in wanted_apps {
        let body = NewOAuth2Application {
            name: app.name.clone(),
            redirect_uris: app.redirect_uris.clone(),
            confidential_client: app.confidential_client,
        };
        match live.get(&app.name) {
            None => {
                let mut client_id: Option<String> = None;
                if g.apply {
                    if let Some(editor) = g.editor {
                        client_id = editor.create_oauth2_application(&body)?;
                    }
                }
                g.changes += 1;
                g.lines.push(crate::obj! {
                    "oauth2_application" => app.name.clone(), "change" => "oauth2-application-create",
                    "client_id" => client_id, "applied" => g.apply
                });
            }
            Some(current) => {
                if app_differs(app, current) {
                    if g.apply {
                        if let Some(editor) = g.editor {
                            editor.edit_oauth2_application(current.id, &body.edit())?;
                        }
                    }
                    let client_id = Some(current.client_id.clone());
                    g.changes += 1;
                    g.lines.push(crate::obj! {
                        "oauth2_application" => app.name.clone(), "change" => "oauth2-application-update",
                        "client_id" => client_id, "applied" => g.apply
                    });
                }
            }
        }
    }
    if g.apply && g.changes != before {
        let after: BTreeMap<String, cidf::OAuth2Application> =
            crate::plan::all_pages(|page| g.admin.oauth2_applications(page))?
                .into_iter()
                .map(|app| (app.name.clone(), app))
                .collect();
        for app in wanted_apps {
            match after.get(&app.name) {
                Some(stored) if !app_differs(app, stored) => {}
                _ => {
                    return Err(Failure(format!(
                        "OAuth2 application did not converge: {}",
                        app.name
                    )))
                }
            }
        }
    }
    Ok(())
}

/// The python list repr of a sorted string list: `['a', 'b']`.
fn python_list(values: &[String]) -> String {
    let inner: Vec<String> = values.iter().map(|v| format!("'{v}'")).collect();
    format!("[{}]", inner.join(", "))
}

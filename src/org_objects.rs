//! Organization teams and organization Actions secrets, after the derived protections and before the summary
//! line: the script's `teams` and `org_actions_secrets`, in its order. A declared team is never deleted; an
//! undeclared one is left alone; a team without `members` keeps its members. A secret that exists is written
//! again only with rotation (`Options.rotate`); its value is never reported.
use crate::declaration::Targets;
use crate::obj;
use crate::plan::{all_pages, Failure, Planner, Result};
use cidf::TeamEdit;
use std::collections::{BTreeMap, BTreeSet};

/// The units a declared team carries its permission over.
pub(crate) const TEAM_UNITS: [&str; 5] = [
    "repo.code",
    "repo.issues",
    "repo.pulls",
    "repo.releases",
    "repo.wiki",
];

fn team_repositories(planner: &Planner<'_>, team: u64) -> Result<BTreeSet<String>> {
    Ok(
        all_pages(|page| planner.admin.team_repositories(team, page))?
            .into_iter()
            .collect(),
    )
}

fn team_members(planner: &Planner<'_>, team: u64) -> Result<BTreeSet<String>> {
    Ok(all_pages(|page| planner.admin.team_members(team, page))?
        .into_iter()
        .collect())
}

/// Each declared team: limited to its repositories (never all), its permission over [`TEAM_UNITS`], exactly its
/// repositories and members (when `members` is declared). `live_orgs` are the organizations the forge lists,
/// by name.
pub fn teams(
    planner: &mut Planner<'_>,
    live_orgs: &BTreeMap<String, cidf::Organization>,
) -> Result<()> {
    let mut orgs: Vec<_> = planner.declaration.organizations.iter().collect();
    orgs.sort_by(|a, b| a.0.cmp(b.0));
    for (org, entry) in orgs {
        let declared_teams = match &entry.teams {
            Some(teams) if !teams.is_empty() => teams,
            _ => continue,
        };
        if !live_orgs.contains_key(org) {
            continue;
        }
        let live_teams = all_pages(|page| planner.admin.teams(org, page))?;
        let live_by_name: BTreeMap<&str, &cidf::Team> =
            live_teams.iter().map(|t| (t.name.as_str(), t)).collect();
        let mut wanted_teams: Vec<_> = declared_teams.iter().collect();
        wanted_teams.sort_by(|a, b| a.0.cmp(b.0));
        for (name, want) in wanted_teams {
            let perm = want.permission.as_str();
            let description = want.description.as_deref().unwrap_or("");
            let edit = TeamEdit::new(
                name.clone(),
                description.to_owned(),
                perm.to_owned(),
                TEAM_UNITS.iter().map(|u| (*u).to_owned()).collect(),
            );
            // In a plan there is no team yet to address: `None` is the id, and the adds below are reported
            // (against no request) exactly as the script reports them.
            let (team_id, have_repos, have_members) = match live_by_name.get(name.as_str()) {
                None => {
                    let created = if let Some(editor) = planner.editor {
                        Some(editor.create_team(org, &edit)?)
                    } else {
                        None
                    };
                    planner.change(obj! {
                        "organization" => org, "change" => "team-create", "team" => name,
                        "permission" => perm
                    });
                    let id = created.as_ref().map(|t| t.id);
                    (id, BTreeSet::new(), BTreeSet::new())
                }
                Some(live) => {
                    let differs = live.permission != perm
                        || live.includes_all_repositories
                        || live.description != description
                        || TEAM_UNITS
                            .iter()
                            .any(|u| live.units_map.get(*u).map(String::as_str) != Some(perm));
                    if differs {
                        if let Some(editor) = planner.editor {
                            editor.edit_team(live.id, &edit)?;
                        }
                        planner.change(obj! {
                            "organization" => org, "change" => "team-settings", "team" => name,
                            "permission" => perm
                        });
                    }
                    (
                        Some(live.id),
                        team_repositories(planner, live.id)?,
                        team_members(planner, live.id)?,
                    )
                }
            };
            let wanted_repos: BTreeSet<String> = want.repositories.iter().cloned().collect();
            for repo in wanted_repos.difference(&have_repos) {
                if let (Some(editor), Some(id)) = (planner.editor, team_id) {
                    editor.add_team_repository(id, org, repo)?;
                }
                planner.change(obj! {
                    "organization" => org, "change" => "team-repository-add", "team" => name,
                    "repository" => format!("{org}/{repo}")
                });
            }
            for repo in have_repos.difference(&wanted_repos) {
                if let (Some(editor), Some(id)) = (planner.editor, team_id) {
                    editor.remove_team_repository(id, org, repo)?;
                }
                planner.change(obj! {
                    "organization" => org, "change" => "team-repository-remove", "team" => name,
                    "repository" => format!("{org}/{repo}")
                });
            }
            let members: BTreeSet<String> = match &want.members {
                Some(members) => members.iter().cloned().collect(),
                None => have_members.clone(),
            };
            if want.members.is_some() {
                for user in members.difference(&have_members) {
                    if let (Some(editor), Some(id)) = (planner.editor, team_id) {
                        editor.add_team_member(id, user)?;
                    }
                    planner.change(obj! {
                        "organization" => org, "change" => "team-member-add", "team" => name,
                        "member" => user
                    });
                }
                for user in have_members.difference(&members) {
                    if let (Some(editor), Some(id)) = (planner.editor, team_id) {
                        editor.remove_team_member(id, user)?;
                    }
                    planner.change(obj! {
                        "organization" => org, "change" => "team-member-remove", "team" => name,
                        "member" => user
                    });
                }
            }
            if let (true, Some(team_id)) = (planner.apply, team_id) {
                let after = planner
                    .admin
                    .team(team_id)?
                    .ok_or_else(|| Failure::not_converged("Team", &format!("{org}/{name}")))?;
                let repos_after = team_repositories(planner, team_id)?;
                let members_ok =
                    want.members.is_none() || team_members(planner, team_id)? == members;
                if after.permission != perm
                    || after.includes_all_repositories
                    || repos_after != wanted_repos
                    || !members_ok
                {
                    return Err(Failure::not_converged("Team", &format!("{org}/{name}")));
                }
            }
        }
    }
    Ok(())
}

/// Organization-level Actions secrets: each declared secret exists in each target organization. Forgejo never
/// returns a value, so a secret is written when it is missing, and again only with rotation.
pub fn org_actions_secrets(
    planner: &mut Planner<'_>,
    live_orgs: &BTreeMap<String, cidf::Organization>,
) -> Result<()> {
    for entry in &planner.declaration.org_actions_secrets {
        let targets: Vec<String> = match &entry.organizations {
            Targets::Word(word) if word == "all" => {
                let mut orgs: Vec<String> =
                    planner.declaration.organizations.keys().cloned().collect();
                orgs.sort();
                orgs
            }
            Targets::List(list) => list.clone(),
            Targets::Word(_) => continue,
        };
        for org in targets {
            if !live_orgs.contains_key(&org) {
                continue;
            }
            let have: BTreeSet<String> =
                all_pages(|page| planner.admin.organization_secrets(&org, page))?
                    .into_iter()
                    .map(|name| name.to_uppercase())
                    .collect();
            let present = have.contains(&entry.name);
            if present && !planner.rotate {
                continue;
            }
            if let Some(editor) = planner.editor {
                let secrets = planner.secrets.as_ref().ok_or_else(|| {
                    Failure("no secrets were given for the organization Actions secrets".into())
                })?;
                let value = match &entry.field {
                    Some(field) => secrets.get_field(&entry.secret, field),
                    None => secrets.get(&entry.secret),
                }
                .map_err(Failure)?;
                editor.put_organization_secret(&org, &entry.name, &value)?;
            }
            planner.change(obj! {
                "organization" => org,
                "change" => if present { "actions-secret-rotate" } else { "actions-secret-create" },
                "name" => entry.name
            });
        }
    }
    Ok(())
}

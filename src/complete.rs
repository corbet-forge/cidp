//! An object cidp cannot read completely is never the reason for a write. The typed readers of `cidf` take an absent
//! field as empty or false, so a half answer would look like a difference (or an object nobody declared) and be
//! deleted, replaced or created a second time. This transport refuses such an answer instead: the read fails, and with
//! it the repository (or the global step) that asked.
use cidf::http::{Http, Method, Request, Response};
use cidf::Error;
use serde_json::Value;

/// What a field of an object must be. Forgejo writes every one of them in a normal answer (none is `omitempty` in its
/// API types, `modules/structs` of 17.0.1); an empty list or map of it may be `null`.
#[derive(Clone, Copy)]
pub(crate) enum Is {
    /// A text with something in it.
    Text,
    /// A text, empty or not.
    AnyText,
    Flag,
    Number,
    List,
    ListOrNull,
    MapOrNull,
}

impl Is {
    fn holds(self, value: &Value) -> bool {
        match self {
            Is::Text => value.as_str().is_some_and(|s| !s.is_empty()),
            Is::AnyText => value.is_string(),
            Is::Flag => value.is_boolean(),
            Is::Number => value.is_u64(),
            Is::List => value.is_array(),
            Is::ListOrNull => value.is_array() || value.is_null(),
            Is::MapOrNull => value.is_object() || value.is_null(),
        }
    }
}

pub(crate) type Fields = &'static [(&'static str, Is)];

const REPOSITORY: Fields = &[
    ("/id", Is::Number),
    ("/private", Is::Flag),
    ("/archived", Is::Flag),
    ("/fork", Is::Flag),
    ("/mirror", Is::Flag),
    ("/empty", Is::Flag),
    ("/default_branch", Is::AnyText),
    ("/updated_at", Is::Text),
    ("/description", Is::AnyText),
    ("/website", Is::AnyText),
    ("/has_wiki", Is::Flag),
    ("/has_issues", Is::Flag),
    ("/has_pull_requests", Is::Flag),
    ("/has_projects", Is::Flag),
    ("/has_releases", Is::Flag),
    ("/has_packages", Is::Flag),
    ("/has_actions", Is::Flag),
];
const HOOK: Fields = &[
    ("/id", Is::Number),
    ("/type", Is::Text),
    ("/active", Is::Flag),
    ("/events", Is::List),
    ("/branch_filter", Is::AnyText),
    ("/config/url", Is::Text),
    ("/config/content_type", Is::AnyText),
];
const DEPLOY_KEY: Fields = &[
    ("/id", Is::Number),
    ("/title", Is::AnyText),
    ("/key", Is::Text),
    ("/read_only", Is::Flag),
];
/// Every field a declared protection may state, and the three that say whether a rule is a gate.
const PROTECTION: Fields = &[
    ("/rule_name", Is::Text),
    ("/enable_push", Is::Flag),
    ("/apply_to_admins", Is::Flag),
    ("/enable_push_whitelist", Is::Flag),
    ("/push_whitelist_deploy_keys", Is::Flag),
    ("/push_whitelist_usernames", Is::ListOrNull),
    ("/push_whitelist_teams", Is::ListOrNull),
    ("/enable_merge_whitelist", Is::Flag),
    ("/merge_whitelist_usernames", Is::ListOrNull),
    ("/merge_whitelist_teams", Is::ListOrNull),
    ("/enable_status_check", Is::Flag),
    ("/status_check_contexts", Is::ListOrNull),
    ("/protected_file_patterns", Is::AnyText),
];
const APPLICATION: Fields = &[
    ("/id", Is::Number),
    ("/name", Is::Text),
    ("/client_id", Is::Text),
    ("/redirect_uris", Is::ListOrNull),
    ("/confidential_client", Is::Flag),
];
const TEAM: Fields = &[
    ("/id", Is::Number),
    ("/name", Is::Text),
    ("/description", Is::AnyText),
    ("/permission", Is::Text),
    ("/includes_all_repositories", Is::Flag),
    ("/units_map", Is::MapOrNull),
];

/// Read before the description of an organization is written: the other three are sent back as they were read.
const ORGANIZATION: Fields = &[
    ("/description", Is::AnyText),
    ("/full_name", Is::AnyText),
    ("/website", Is::AnyText),
    ("/location", Is::AnyText),
];

/// The answers whose objects are compared and then written: what each object must carry.
pub(crate) fn required(url: &str) -> Option<(&'static str, Fields)> {
    match segments(url)?[..] {
        ["repos", "search"] | ["repos", _, _] => Some(("a repository", REPOSITORY)),
        ["repos", _, _, "hooks"] => Some(("a hook", HOOK)),
        ["repos", _, _, "keys"] => Some(("a deploy key", DEPLOY_KEY)),
        ["repos", _, _, "branch_protections"] => Some(("a branch protection", PROTECTION)),
        ["admin", "hooks"] => Some(("a system hook", HOOK)),
        ["user", "applications", "oauth2"] => Some(("an OAuth2 application", APPLICATION)),
        ["orgs", _, "teams"] | ["teams", _] => Some(("a team", TEAM)),
        ["orgs", _] => Some(("an organization", ORGANIZATION)),
        _ => None,
    }
}

fn segments(url: &str) -> Option<Vec<&str>> {
    let path = url.split('?').next().unwrap_or_default();
    let below = path.rsplit_once("/api/v1/")?.1;
    Some(below.trim_matches('/').split('/').collect())
}

/// The objects of an answer: the list, the list a search wraps in `data`, or the one object.
pub(crate) fn objects(answer: &mut Value) -> Vec<&mut Value> {
    if answer.get("data").is_some_and(Value::is_array) {
        return answer["data"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .collect();
    }
    match answer {
        Value::Array(objects) => objects.iter_mut().collect(),
        object @ Value::Object(_) => vec![object],
        _ => Vec::new(), // no object: the reader refuses it itself
    }
}

/// The lists of one repository that Forgejo answers in pages (`X-Total-Count`, no `Link`; 30 entries when no page is
/// asked for) and `cidf` reads with one request: a declared entry beyond the page would look missing.
fn paged_list(url: &str) -> bool {
    !url.contains('?')
        && matches!(
            segments(url).as_deref(),
            Some(["repos", _, _, "hooks" | "keys"])
        )
}

/// Every page of such a list as one answer: until the forge's total is reached, or a page brings nothing new.
fn every_page<H: Http>(http: &H, request: &Request) -> cidf::Result<Response> {
    let mut all: Vec<Value> = Vec::new();
    for page in 1.. {
        let mut asked = request.clone();
        asked.url = format!("{}?limit=50&page={page}", request.url);
        let mut response = http.send(&asked)?;
        if !(200..300).contains(&response.status) {
            return Ok(response);
        }
        let Ok(Value::Array(objects)) = serde_json::from_slice(&response.body) else {
            return Ok(response); // no list: the reader refuses it itself
        };
        let had = all.len();
        for object in objects {
            if !all.contains(&object) {
                all.push(object);
            }
        }
        let total = response
            .header("x-total-count")
            .and_then(|t| t.parse::<usize>().ok());
        if all.len() == had || total.is_some_and(|t| all.len() >= t) {
            if total.is_some_and(|t| all.len() < t) {
                return Err(Error::Answer(format!(
                    "{} of the {} entries of {}",
                    all.len(),
                    total.unwrap_or_default(),
                    request.url
                )));
            }
            response.body = Value::Array(all).to_string().into_bytes();
            return Ok(response);
        }
    }
    Err(Error::Answer(format!(
        "a list without an end: {}",
        request.url
    )))
}

pub struct CompleteObjects<H>(pub H);

impl<H: Http> Http for CompleteObjects<H> {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let response = if request.method == Method::Get && paged_list(&request.url) {
            every_page(&self.0, request)?
        } else {
            self.0.send(request)?
        };
        if request.method != Method::Get || !(200..300).contains(&response.status) {
            return Ok(response);
        }
        let Some((what, fields)) = required(&request.url) else {
            return Ok(response);
        };
        let Ok(mut answer) = serde_json::from_slice::<Value>(&response.body) else {
            return Ok(response);
        };
        for object in objects(&mut answer) {
            for (field, is) in fields {
                if !object.pointer(field).is_some_and(|v| is.holds(v)) {
                    return Err(Error::Answer(format!(
                        "{what} without {}",
                        field[1..].replace('/', ".")
                    )));
                }
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Says(Value);

    impl Http for Says {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            Ok(Response {
                status: 200,
                headers: Vec::new(),
                body: self.0.to_string().into_bytes(),
                url: request.url.clone(),
            })
        }
    }

    fn whole(fields: Fields) -> Value {
        let mut object = json!({"config": {}});
        for (field, is) in fields {
            let value = match is {
                Is::Text | Is::AnyText => json!("x"),
                Is::Flag => json!(false),
                Is::Number => json!(1),
                Is::List => json!([]),
                Is::ListOrNull | Is::MapOrNull => Value::Null,
            };
            match field[1..].split_once('/') {
                Some((outer, inner)) => object[outer][inner] = value,
                None => object[&field[1..]] = value,
            }
        }
        object
    }

    #[test]
    fn every_required_field_is_missed() {
        for path in [
            "repos/search",
            "repos/o/r",
            "repos/o/r/hooks",
            "repos/o/r/keys",
            "repos/o/r/branch_protections",
            "admin/hooks",
            "user/applications/oauth2",
            "orgs/o",
            "orgs/o/teams",
            "teams/3",
        ] {
            let url = format!("https://forge.example/api/v1/{path}?page=1");
            let (_, fields) = required(&url).unwrap();
            let listed = !matches!(path, "repos/o/r" | "orgs/o" | "teams/3");
            let ask = |object: Value| {
                let answer = match (path, listed) {
                    ("repos/search", _) => json!({"ok": true, "data": [object]}),
                    (_, true) => json!([object]),
                    (_, false) => object,
                };
                CompleteObjects(Says(answer)).send(&Request::new(Method::Get, url.clone()))
            };
            ask(whole(fields)).unwrap();
            for (field, _) in fields {
                let mut half = whole(fields);
                let (parent, name) = field.rsplit_once('/').unwrap();
                half.pointer_mut(parent)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(name);
                let message = ask(half).err().map(|e| e.to_string()).unwrap_or_default();
                assert!(message.contains("without"), "{path} {field}: {message}");
            }
        }
    }
}

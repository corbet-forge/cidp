//! An object cidp cannot read completely is never the reason for a write. The typed readers of `cidf` take an absent
//! field as empty or false, so a half answer would look like a difference (or an object nobody declared) and be
//! deleted, replaced or created a second time. This transport refuses such an answer instead: the read fails, and with
//! it the repository (or the global step) that asked.
use cidf::http::{Http, Method, Request, Response};
use cidf::Error;
use serde_json::Value;

/// What a field of an object must be.
#[derive(Clone, Copy)]
enum Is {
    /// A text with something in it.
    Text,
    /// A text, empty or not.
    AnyText,
    Flag,
    Number,
    List,
}

impl Is {
    fn holds(self, value: &Value) -> bool {
        match self {
            Is::Text => value.as_str().is_some_and(|s| !s.is_empty()),
            Is::AnyText => value.is_string(),
            Is::Flag => value.is_boolean(),
            Is::Number => value.is_u64(),
            Is::List => value.is_array(),
        }
    }
}

type Fields = &'static [(&'static str, Is)];

const HOOK: Fields = &[
    ("/id", Is::Number),
    ("/type", Is::Text),
    ("/active", Is::Flag),
    ("/events", Is::List),
    ("/config/url", Is::Text),
];
const DEPLOY_KEY: Fields = &[
    ("/id", Is::Number),
    ("/title", Is::AnyText),
    ("/key", Is::Text),
    ("/read_only", Is::Flag),
];
const PROTECTION: Fields = &[("/rule_name", Is::Text), ("/enable_push", Is::Flag)];
const APPLICATION: Fields = &[("/id", Is::Number), ("/name", Is::Text)];

/// Read before the description of an organization is written: the other three are sent back as they were read.
const ORGANIZATION: Fields = &[
    ("/description", Is::AnyText),
    ("/full_name", Is::AnyText),
    ("/website", Is::AnyText),
    ("/location", Is::AnyText),
];

/// The answers whose objects are compared and then written: what each object must carry.
fn required(url: &str) -> Option<(&'static str, Fields)> {
    let path = url.split('?').next().unwrap_or_default();
    let below = path.rsplit_once("/api/v1/")?.1;
    match below.trim_matches('/').split('/').collect::<Vec<_>>()[..] {
        ["repos", _, _, "hooks"] => Some(("a hook", HOOK)),
        ["repos", _, _, "keys"] => Some(("a deploy key", DEPLOY_KEY)),
        ["repos", _, _, "branch_protections"] => Some(("a branch protection", PROTECTION)),
        ["admin", "hooks"] => Some(("a system hook", HOOK)),
        ["user", "applications", "oauth2"] => Some(("an OAuth2 application", APPLICATION)),
        ["orgs", _] => Some(("an organization", ORGANIZATION)),
        _ => None,
    }
}

pub struct CompleteObjects<H>(pub H);

impl<H: Http> Http for CompleteObjects<H> {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let response = self.0.send(request)?;
        if request.method != Method::Get || !(200..300).contains(&response.status) {
            return Ok(response);
        }
        let Some((what, fields)) = required(&request.url) else {
            return Ok(response);
        };
        let objects = match serde_json::from_slice(&response.body) {
            Ok(Value::Array(objects)) => objects,
            Ok(object @ Value::Object(_)) => vec![object],
            _ => return Ok(response), // no object: the reader refuses it itself
        };
        for object in &objects {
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

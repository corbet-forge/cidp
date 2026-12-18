//! A second guard under the typed bodies: no write may carry a visibility field, whatever code builds its body. What is
//! public or not is compared and reported here, never changed; only the creation of a repository states its initial
//! `private`. The guard wraps the transport of apply mode, so it holds for every body any slice adds.
use cidf::http::{Http, Method, Request, Response};
use cidf::Error;
use serde_json::Value;

/// The names a forge takes for what is public or not.
pub const VISIBILITY_FIELDS: [&str; 4] = ["private", "visibility", "internal", "is_private"];

/// Whether `request` creates a repository in an organization (`POST /orgs/{org}/repos`): the one write that states
/// `private`.
fn creates_a_repository(request: &Request) -> bool {
    let path = request.url.split('?').next().unwrap_or_default();
    let below = path.rsplit_once("/api/v1/").map_or("", |(_, rest)| rest);
    let segments: Vec<&str> = below.trim_matches('/').split('/').collect();
    request.method == Method::Post
        && matches!(segments.as_slice(), ["orgs", org, "repos"] if !org.is_empty())
}

pub struct NoVisibilityWrite<H>(pub H);

impl<H: Http> Http for NoVisibilityWrite<H> {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        if !matches!(request.method, Method::Get | Method::Head) && !creates_a_repository(request) {
            let body = request
                .body
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok());
            if let Some(Value::Object(fields)) = body {
                if let Some(name) = VISIBILITY_FIELDS.iter().find(|n| fields.contains_key(**n)) {
                    return Err(Error::Invalid(format!(
                        "visibility is never changed by this tool: refusing {} {} with `{name}`",
                        request.method.as_str(),
                        request.url
                    )));
                }
            }
        }
        self.0.send(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cidf::testing::FakeForgejo;
    use serde_json::json;

    fn url(path: &str) -> String {
        format!("{}/api/v1{path}", FakeForgejo::BASE)
    }

    fn send(
        guard: &NoVisibilityWrite<std::sync::Arc<FakeForgejo>>,
        method: Method,
        path: &str,
        body: Value,
    ) -> cidf::Result<Response> {
        guard.send(&Request::new(method, url(path)).json(&body))
    }

    #[test]
    fn a_write_with_a_visibility_field_is_refused_before_it_is_sent_and_the_rest_goes_through() {
        let fake = std::sync::Arc::new(FakeForgejo::new());
        fake.org("team", 7, "public");
        fake.repo(json!({"private": true, "full_name": "team/tool"}));
        let guard = NoVisibilityWrite(fake.clone());
        for name in VISIBILITY_FIELDS {
            for (method, path) in [
                (Method::Patch, "/repos/team/tool"),
                (Method::Put, "/repos/team/tool/topics"),
                (Method::Patch, "/orgs/team"),
                (Method::Post, "/repos/team/tool/hooks"),
                // only the organization's creation endpoint is exempt, not a repository's other children
                (Method::Post, "/orgs/team/repos/extra"),
                (Method::Patch, "/orgs/team/repos"),
            ] {
                let refused = send(&guard, method, path, json!({"has_wiki": true, name: false}));
                assert!(
                    matches!(refused, Err(Error::Invalid(m)) if m.contains(name)),
                    "{method:?} {path} {name}"
                );
            }
        }
        assert!(fake.requests().is_empty(), "nothing reached the forge");
        // a body without the names, a read, and a creation that states `private` all pass
        send(
            &guard,
            Method::Patch,
            "/repos/team/tool",
            json!({"has_wiki": false}),
        )
        .unwrap();
        send(
            &guard,
            Method::Patch,
            "/orgs/team",
            json!({"description": "d", "full_name": "", "website": "", "location": ""}),
        )
        .unwrap();
        send(
            &guard,
            Method::Post,
            "/orgs/team/repos",
            json!({"name": "new", "private": true}),
        )
        .unwrap();
        guard
            .send(&Request::new(Method::Get, url("/orgs")))
            .unwrap();
        assert_eq!(fake.requests().len(), 4);
        // a body that is not JSON is not a field set
        let raw = Request::new(Method::Put, url("/repos/team/tool/topics"))
            .bytes("application/octet-stream", b"private".to_vec());
        assert!(!matches!(guard.send(&raw), Err(Error::Invalid(_))));
    }
}

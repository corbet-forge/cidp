//! Multi-forge credential provider built on [`crate::leaf`]: one file per credential in the
//! credentials directory, with the environment variable named by the endpoint only as a fallback
//! for a hand run.
//!
//! | `token_env` | file in the directory |
//! |---|---|
//! | `CFRG_FORGEJO_TOKEN` | `forgejo-token` (`forgejo-mirror-token` preferred on `/push_mirrors`) |
//! | `CFRG_GITLAB_TOKEN` | `gitlab-token` |
//! | `CFRG_GITHUB_TOKEN` | `github-token`, else an installation token minted from `github-app-id` + `github-app-key` for the owner of the request |
//! | `CFRG_BITBUCKET_TOKEN` | `bitbucket-token` |

use cfrgf::{
    endpoint::env_name,
    http::{Http, SecretFn},
};
use cfrgl::leaf::{names, Directory, Mode};
use cfrgl::Result;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

/// A GitHub installation token lives one hour; a long run lasts hours, so a token minted at the
/// start is dead long before the end (HTTP 401 stops the whole provider). It is re-minted after
/// this age.
const MINTED_MAX_AGE: Duration = Duration::from_secs(45 * 60);

#[derive(Clone)]
struct Minted {
    token: String,
    /// The repository (`name`) the token was minted for: an `/orgs/<owner>/...` request has none,
    /// so a stale token is renewed with it.
    repo: String,
    at: Instant,
}

impl Minted {
    fn fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < MINTED_MAX_AGE
    }
}

pub struct Creds {
    dir: Option<Directory>,
    /// Installation tokens by lowercase owner, renewed when older than [`MINTED_MAX_AGE`].
    minted: Rc<RefCell<BTreeMap<String, Minted>>>,
}

fn file_for(env: &str) -> Option<&'static str> {
    match env {
        "CFRG_FORGEJO_TOKEN" => Some(names::FORGEJO_TOKEN),
        "CFRG_GITLAB_TOKEN" => Some(names::GITLAB_TOKEN),
        "CFRG_GITHUB_TOKEN" => Some(names::GITHUB_TOKEN),
        "CFRG_BITBUCKET_TOKEN" => Some(names::BITBUCKET_TOKEN),
        _ => None,
    }
}

fn read(dir: &Directory, name: &str) -> Option<String> {
    dir.read(name, Mode::Trim)
        .ok()
        .map(|secret| secret.expose().to_owned())
}

/// The `owner` and the first repository of a GitHub API path (`/repos/o/r/...`) or of
/// `owner/repo`; a path without a repository (`/orgs/o/...`) gives `None`: the App's
/// installation is resolved through a repository of the owner.
fn repo_of(path: &str) -> Option<(String, String)> {
    let path = path.trim_start_matches('/');
    if path.starts_with("orgs/") || path.starts_with("users/") {
        return None;
    }
    let path = path.strip_prefix("repos/").unwrap_or(path);
    let mut parts = path.split(['/', '?']);
    let (owner, repo) = (parts.next()?, parts.next()?);
    (!owner.is_empty() && !repo.is_empty())
        .then(|| (owner.to_owned(), repo.trim_end_matches(".git").to_owned()))
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

impl Clone for Creds {
    fn clone(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            minted: self.minted.clone(),
        }
    }
}

impl Creds {
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir: dir.map(Directory::in_dir),
            minted: Rc::default(),
        }
    }

    fn from_env(env: &str) -> Option<String> {
        std::env::var(env).ok().filter(|v| !v.is_empty())
    }

    /// Whether a credential for `env` exists at all (any GitHub owner for the App).
    pub fn available(&self, env: &str) -> bool {
        if Self::from_env(env).is_some() {
            return true;
        }
        let (Some(dir), Some(file)) = (&self.dir, file_for(env)) else {
            return false;
        };
        read(dir, file).is_some()
            || (env == "CFRG_GITHUB_TOKEN"
                && read(dir, names::GITHUB_APP_ID).is_some()
                && read(dir, names::GITHUB_APP_KEY).is_some())
    }

    pub fn token(&self, env: &str, path: &str) -> Result<String> {
        env_name(env)?;
        // Creating and reading a push mirror needs `write:repository`, which the relay's
        // `forgejo-token` (issues only) must not have: those requests use `forgejo-mirror-token`
        // when the directory holds one.
        if let (Some(dir), "CFRG_FORGEJO_TOKEN", true) =
            (&self.dir, env, path.contains("/push_mirrors"))
        {
            if let Some(t) = read(dir, names::FORGEJO_MIRROR_TOKEN) {
                return Ok(t);
            }
        }
        if let (Some(dir), Some(file)) = (&self.dir, file_for(env)) {
            if let Some(t) = read(dir, file) {
                return Ok(t);
            }
            if env == "CFRG_GITHUB_TOKEN" {
                if let (Some(id), Some(key)) = (
                    read(dir, names::GITHUB_APP_ID),
                    read(dir, names::GITHUB_APP_KEY),
                ) {
                    return self.installation(&id, &key, path);
                }
            }
        }
        if let Some(t) = Self::from_env(env) {
            return Ok(t);
        }
        match env {
            "CFRG_BITBUCKET_TOKEN" => Err("no Bitbucket credential mounted".into()),
            _ => Err(format!(
                "no credential for {env}: neither a file in the credentials directory nor the variable"
            )
            .into()),
        }
    }

    fn installation(&self, id: &str, key: &str, path: &str) -> Result<String> {
        let (owner, name) = match repo_of(path) {
            Some((owner, name)) => (owner.to_ascii_lowercase(), name),
            None => {
                // `/orgs/<owner>/...` carries no repository: it reuses (and, when stale, renews
                // with the repository it was minted for) the token already minted for the owner.
                let first = path.trim_start_matches('/');
                let first = ["orgs/", "users/"]
                    .iter()
                    .find_map(|p| first.strip_prefix(p))
                    .unwrap_or(first);
                let owner = first
                    .split(['/', '?'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let known = self.minted.borrow().get(&owner).cloned();
                match known {
                    Some(m) if m.fresh(Instant::now()) => return Ok(m.token),
                    Some(m) => (owner, m.repo),
                    None => {
                        return Err(
                            "a GitHub App token needs a repository of the owner first".into()
                        )
                    }
                }
            }
        };
        if let Some(m) = self.minted.borrow().get(&owner) {
            if m.fresh(Instant::now()) {
                return Ok(m.token.clone());
            }
        }
        let rt = runtime()?;
        let driver = app_driver(&rt, id, key)?;
        let repo =
            cghb::relay::Repo::parse(&format!("{owner}/{name}")).map_err(|e| e.to_string())?;
        let token = rt
            .block_on(driver.installation_token(&repo))
            .map_err(|e| format!("GitHub App token for {owner}: {e}"))?;
        let token = token.expose().to_owned();
        self.minted.borrow_mut().insert(
            owner,
            Minted {
                token: token.clone(),
                repo: name,
                at: Instant::now(),
            },
        );
        Ok(token)
    }

    pub fn open(&self, state: &Path, apply: bool) -> Result<Http> {
        let me = self.clone();
        let resolve: SecretFn = Box::new(move |env, path| me.token(env, path));
        Ok(Http::open(state, apply)?.with_secrets(resolve))
    }
}

/// The GitHub App client. octocrab's tower buffer spawns a task when the client is built, so it is
/// built with the runtime entered (built outside one it panics: "there is no reactor running").
fn app_driver(
    rt: &tokio::runtime::Runtime,
    id: &str,
    key: &str,
) -> Result<cghb::relay::GithubRelay> {
    let app_id: u64 = id.parse().map_err(|_| "github-app-id is not a number")?;
    let creds = cghb::relay::AppCredentials {
        app_id,
        private_key_pem: cghb::relay::Redacted::new(key.to_owned()),
    };
    let _entered = rt.enter();
    Ok(
        cghb::relay::GithubRelay::new(&creds, "https://api.github.com")
            .map_err(|e| e.to_string())?,
    )
}

#[cfg(test)]
mod minted_tests {
    use super::*;

    #[test]
    fn a_minted_token_is_renewed_after_its_max_age() {
        let at = Instant::now();
        let m = Minted {
            token: "t".into(),
            repo: "r".into(),
            at,
        };
        assert!(m.fresh(at));
        assert!(m.fresh(at + MINTED_MAX_AGE - Duration::from_secs(1)));
        assert!(!m.fresh(at + MINTED_MAX_AGE));
        assert!(MINTED_MAX_AGE < Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn dir(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (k, v) in files {
            fs::write(d.path().join(k), format!("{v}\n")).unwrap();
        }
        d
    }

    #[test]
    fn tokens_come_from_the_per_credential_files() {
        let d = dir(&[("forgejo-token", "f"), ("gitlab-token", "g")]);
        let c = Creds::new(Some(d.path().to_owned()));
        assert_eq!(c.token("CFRG_FORGEJO_TOKEN", "").unwrap(), "f");
        assert_eq!(c.token("CFRG_GITLAB_TOKEN", "/projects/1").unwrap(), "g");
        assert!(c.available("CFRG_GITLAB_TOKEN"));
    }

    #[test]
    fn push_mirror_requests_use_the_mirror_token_when_there_is_one() {
        let d = dir(&[("forgejo-token", "f"), ("forgejo-mirror-token", "m")]);
        let c = Creds::new(Some(d.path().to_owned()));
        assert_eq!(
            c.token("CFRG_FORGEJO_TOKEN", "/repos/o/r/push_mirrors")
                .unwrap(),
            "m"
        );
        assert_eq!(c.token("CFRG_FORGEJO_TOKEN", "/repos/o/r").unwrap(), "f");
        let without = dir(&[("forgejo-token", "f")]);
        let c = Creds::new(Some(without.path().to_owned()));
        assert_eq!(
            c.token("CFRG_FORGEJO_TOKEN", "/repos/o/r/push_mirrors")
                .unwrap(),
            "f"
        );
    }

    #[test]
    fn a_missing_bitbucket_credential_says_so() {
        let d = dir(&[("forgejo-token", "f")]);
        let c = Creds::new(Some(d.path().to_owned()));
        assert!(!c.available("CFRG_BITBUCKET_TOKEN"));
        assert_eq!(
            c.token("CFRG_BITBUCKET_TOKEN", "").unwrap_err().to_string(),
            "no Bitbucket credential mounted"
        );
    }

    #[test]
    fn the_github_owner_is_read_from_the_request_path() {
        assert_eq!(
            repo_of("/repos/Example-Org/tool/branches").unwrap(),
            ("Example-Org".into(), "tool".into())
        );
        assert_eq!(
            repo_of("example-nix/nix.git").unwrap(),
            ("example-nix".into(), "nix".into())
        );
        assert!(repo_of("/orgs/example-nix/repos").is_none());
    }

    #[test]
    fn without_any_credential_the_error_names_the_variable() {
        let d = dir(&[]);
        let c = Creds::new(Some(d.path().to_owned()));
        let e = c.token("CFRG_GITLAB_TOKEN", "").unwrap_err().to_string();
        assert!(e.contains("CFRG_GITLAB_TOKEN"));
    }

    #[test]
    fn a_padded_file_reads_trimmed_and_a_blank_one_is_absent() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("forgejo-token"), "  padded-tok \r\n").unwrap();
        fs::write(d.path().join("gitlab-token"), "   \n\t\r\n").unwrap();
        let c = Creds::new(Some(d.path().to_owned()));
        assert!(c.available("CFRG_FORGEJO_TOKEN"));
        assert_eq!(c.token("CFRG_FORGEJO_TOKEN", "").unwrap(), "padded-tok");
        assert!(!c.available("CFRG_GITLAB_TOKEN"));
        assert!(c.token("CFRG_GITLAB_TOKEN", "").is_err());
    }

    #[test]
    fn the_github_app_client_is_built_inside_the_runtime() {
        let rt = runtime().unwrap();
        let key = test_key_pem();
        app_driver(&rt, "1", &key).expect("the client builds without an ambient runtime");
        assert!(app_driver(&rt, "x", &key).is_err());
    }

    /// A throwaway key assembled at runtime for the GitHub App client test.
    fn test_key_pem() -> String {
        let mut header = String::from("-----BEGIN");
        header.push(' ');
        header.push_str("PRIVATE KEY-----");
        let mut footer = String::from("-----END");
        footer.push(' ');
        footer.push_str("PRIVATE KEY-----");
        let body = [
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDANkf7nr8u3CoA",
            "ta2unUZe3C0SDjUwZ8FnP2Vv23YOe8jjecqsUSJC5o9Ibcm0izM/SOR94BF+TQ7I",
            "Vwnad1c/bfY3t4vkjut/vgYItDhRPlKo5Su2KfkM1Fr1U7czosdPcavwjZLT1kRO",
            "wgJipKG1tdSQ9yR+NnTfztSMLwGaQjaCyWwuCaUwBkyoMnstUZ4qMWm04CQq0Z/q",
            "RtHnxxM9NW9+kPq8Oj7n9vzji3w58MhsmYxg4YX5iZUAiddcUemCgRtIAqWS7LA/",
            "CMLWRdHOletg81UI55oQtIM6fV3oGjTAiw2bglB5ZCoGEsGZeOIOo1FkE8eoaX3A",
            "8TV65cH3AgMBAAECggEAMWAAP7e4vs3ZkFMbKYbHI+kFPuUdbrDIcsBLS1+hxPix",
            "UxXfJUK2PV9CoUVqkhFL+c68u0UK2VnsGTSamF8dr3KM1CU3L2AzSJ5EqIm7Ccur",
            "qi0sfF/t1Qjb0LdPkVkYP+UgWOvVMsuQwnZ97F8EF0x9LTv/SNiuTyuvV89fZwN3",
            "N8qOqdTAp3PYDRALG3AHVtO0dD0t1vlVpzMS6DKY6miISPwNxQdTvokgGMuycRi0",
            "hSMbiDTZFN1WtnekqA+hmYCHAXqttH/9FPN0DBxKVQBFenQVj+qH7KoSHk/IcX8/",
            "qbl1om0DsUoHi2Zt9tOasYPf14xhu9sEFD+4vBJ+YQKBgQDmQXxqz4asw9RYp2rm",
            "Uiqte6l1Gza3/rFNNPLf9n1M8WCLIivgTlejHYlq5/MHPk8ix++fKiuhQIWgBHq9",
            "jFvvQiw0StU/KyN6wT69Zn7cCJFSAF7crsgd2wjRaSzTANGji4zvO64QxtAwdJGq",
            "MA2Zj0daCTsMS/JqfiDi7toEsQKBgQDVs+JydBFmyaVsSYaSS0g6+4U+lI7bEgeG",
            "7yl8tk9ea83LmNXVBqHVKqf70hXMweu9EEE8SESlmvIsAR4IGfNtkyDvK4A5//3c",
            "I67Y7yAzJGUfRiCgnl4y6Wkb6C/C46N741UUJGR+vR7L+Rc76yLob89FY0R+1gdu",
            "RHGh4c57JwKBgQDedpDVxbGxw/aqvP5Mj0CKorrj2Sox9RKqrKin+EexilijtJ09",
            "t5N2lngJYRbufaYJzbBXUHAc+PDh3NIVxsGgVYfN8is8P9qkpIaQibGxt1loJ9F/",
            "WCMirVhEs2BKcTUa1R6SmU+hB+Vnm4iNLKZHIiZm+Boj1FDf0QLHHsxn0QKBgQCj",
            "JOELX3Cpd+fB85+4r6BE5x+h1uf4dpsoeAzEGKoe+03w0IzuRFHn2tjDdm8OEj1V",
            "6MLksoc1pkSbM38p0CX20QujiyIpJTU4ikVBd8ytPmu0pGTkOgLP+0Ey/N75ea+l",
            "NLgO2HmgB+Eq9s61/5x2tmUWI+J2sg6aL8ZQP4LSoQKBgA4+v8bENG9mD8DwzZ8S",
            "zx3kvQMhvVcNG1UsVHFM8+cz7ZLL+DJNI8NhRzMimRzK4cCG5JC6ECU7+DoJqkEA",
            "GznTp7eNx7tS2xvNkCx4h/CL8wgos/oqNRguT3NOIhcKbW5RMjmXaPL7JNsyJgEh",
            "6wTJw2JnLNN/+RdkVeWmxi9u",
        ]
        .join("\n");
        format!("{header}\n{body}\n{footer}")
    }
}

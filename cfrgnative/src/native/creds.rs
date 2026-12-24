//! The placement-specific credential rule for `cfrg native`: the credential reader itself is
//! [`cidk::creds::Creds`]; here a placement loses the destinations whose credential is not
//! mounted (Bitbucket), naming each skipped provider once in the log.
use cfrgf::endpoint::Provider;
use cfrgl::Result;
use cfrgp::native::Placement;
use std::collections::BTreeMap;

pub use cidk::creds::Creds;

/// The placement without the destinations whose credential is not mounted, each provider named once in the log.
pub fn placement(creds: &Creds, document: &[u8]) -> Result<Placement> {
    let mut placement = Placement::from_document(document)?;
    credentialed(creds, &mut placement, 0);
    Ok(placement)
}

/// Drops the destinations whose credential is not mounted from the repositories at `from` and after (the derived
/// rows are appended behind the declared ones and pass through the same rule).
pub fn credentialed(creds: &Creds, placement: &mut Placement, from: usize) {
    let mut skipped = BTreeMap::new();
    for repo in placement.repositories.iter_mut().skip(from) {
        repo.destinations.retain(|d| {
            let ok = d.provider != Provider::Bitbucket || creds.available(&d.endpoint.token_env);
            if !ok {
                *skipped.entry("Bitbucket").or_insert(0u32) += 1;
            }
            ok
        });
    }
    for (name, n) in skipped {
        say(format!(
            "{name}: skipped ({n} destinations): no {name} credential mounted"
        ));
    }
}

#[cfg(not(test))]
fn say(line: String) {
    eprintln!("{line}");
}

// The unit tests keep the lines: printed by a run without capture, they read as tests that were skipped, and such a run
// is not kept.
#[cfg(test)]
thread_local!(static SAID: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) });

#[cfg(test)]
fn say(line: String) {
    SAID.with_borrow_mut(|said| said.push(line));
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
    fn a_missing_bitbucket_credential_says_so_and_drops_its_destinations() {
        let d = dir(&[("forgejo-token", "f")]);
        let c = Creds::new(Some(d.path().to_owned()));
        assert!(!c.available("CFRG_BITBUCKET_TOKEN"));
        assert_eq!(
            c.token("CFRG_BITBUCKET_TOKEN", "").unwrap_err().to_string(),
            "no Bitbucket credential mounted"
        );
        let doc = br#"{"schema":1,"source":{"origin":"https://f.example","token_env":"CFRG_FORGEJO_TOKEN"},"repositories":[
          {"path":"o/r","source_id":1,"private":false,"default_branch":"main","content":"native-git","destinations":[
           {"provider":"bitbucket","endpoint":{"origin":"https://api.bitbucket.org","token_env":"CFRG_BITBUCKET_TOKEN"},"namespace":"CORE","mirror_user":"u","password_env":"CFRG_BITBUCKET_TOKEN","interval_seconds":28800}]}]}"#;
        let p = placement(&c, doc).unwrap();
        assert!(p.repositories.iter().all(|r| r.destinations.is_empty()));
        assert_eq!(
            SAID.take(),
            ["Bitbucket: skipped (1 destinations): no Bitbucket credential mounted"]
        );
    }

    #[test]
    fn credentialed_keeps_the_rows_before_from() {
        let d = dir(&[("forgejo-token", "f")]);
        let c = Creds::new(Some(d.path().to_owned()));
        let bitbucket = r#"{"provider":"bitbucket","endpoint":{"origin":"https://api.bitbucket.org","token_env":"CFRG_BITBUCKET_TOKEN"},"namespace":"CORE","mirror_user":"u","password_env":"CFRG_BITBUCKET_TOKEN","interval_seconds":28800}"#;
        let doc = format!(
            r#"{{"schema":1,"source":{{"origin":"https://f.example","token_env":"CFRG_FORGEJO_TOKEN"}},"repositories":[
              {{"path":"o/first","source_id":1,"private":false,"default_branch":"main","content":"native-git","destinations":[{bitbucket}]}},
              {{"path":"o/second","source_id":2,"private":false,"default_branch":"main","content":"native-git","destinations":[{bitbucket}]}}]}}"#
        );
        let mut p = Placement::from_document(doc.as_bytes()).unwrap();
        credentialed(&c, &mut p, 1);
        assert_eq!(p.repositories.len(), 2);
        assert_eq!(p.repositories[0].destinations.len(), 1);
        assert!(p.repositories[1].destinations.is_empty());
    }
}

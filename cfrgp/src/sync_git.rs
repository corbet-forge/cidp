//! Git transport with isolated objects, exact refspecs and one bounded deadline.
use crate::{failure, process::Runner, Environment, Result};
use std::{collections::BTreeMap, path::Path, time::Duration};

pub(super) struct Git {
    pub runner: Runner,
}

impl Git {
    pub fn new(root: &Path, timeout: Duration) -> Result<Self> {
        let mut environment: Environment = std::env::vars_os().collect();
        environment.retain(|key, _| !key.to_string_lossy().starts_with("GIT_TRACE"));
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE",
            "GIT_SHALLOW_FILE",
            "GIT_REPLACE_REF_BASE",
            "GIT_CURL_VERBOSE",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG",
            "GIT_EXEC_PATH",
            "GIT_SSL_NO_VERIFY",
        ] {
            environment.remove(std::ffi::OsStr::new(key));
        }
        for (key, value) in [
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_LFS_SKIP_SMUDGE", "1"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            // Only explicit caller-supplied transport settings (GIT_CONFIG_COUNT,
            // askpass and SSH) are trusted, never ambient user/system Git config.
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_SYSTEM", "/dev/null"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_PROTOCOL_FROM_USER", "0"),
            ("LC_ALL", "C"),
        ] {
            environment.insert(key.into(), value.into());
        }
        Ok(Self {
            runner: Runner::new(root.into(), environment, timeout)?
                .with_stderr_events()
                .without_child_stderr(),
        })
    }

    pub fn argv(&self, args: &[String]) -> Vec<String> {
        let mut command: Vec<String> = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.ssh.allow=always",
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.sslVerify=true",
            "-c",
            "credential.helper=",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "gc.auto=0",
            "-c",
            "push.followTags=false",
            "-c",
            "push.recurseSubmodules=no",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        command.extend_from_slice(args);
        command
    }

    pub fn run(&self, args: &[&str]) -> Result<String> {
        self.run_owned(&args.iter().map(|s| (*s).into()).collect::<Vec<_>>())
    }

    pub fn run_owned(&self, args: &[String]) -> Result<String> {
        self.runner.run(&self.argv(args), true)
    }

    /// Like [`Git::run_owned`], and a failure says git's exit code and error line. The runner gives a child's stderr to
    /// nobody, so the shell writes it to a file of this run.
    fn run_telling(&self, args: &[String]) -> Result<String> {
        let log = self.runner.root.join("git-stderr");
        let mut command: Vec<String> = ["/bin/sh", "-c", r#"exec "$@" 2>"$0""#]
            .into_iter()
            .map(String::from)
            .collect();
        command.push(log.to_string_lossy().into_owned());
        command.extend(self.argv(args));
        self.runner.run(&command, true).map_err(|error| {
            let said = std::fs::read(&log).unwrap_or_default();
            let status = error.to_string();
            let status = status.strip_prefix("sh failed: ").unwrap_or(&status);
            match error_line(&String::from_utf8_lossy(&said)) {
                Some(line) => failure(format!("git: {status}: {line}")),
                None => failure(format!("git: {status}")),
            }
        })
    }

    pub fn inventory(
        &self,
        url: &str,
        refs: &[String],
        all: bool,
    ) -> Result<BTreeMap<String, String>> {
        let mut args = vec!["ls-remote".into(), "--refs".into(), "--".into(), url.into()];
        if all {
            args.extend(["refs/heads/*".into(), "refs/tags/*".into()]);
        } else {
            args.extend_from_slice(refs);
        }
        let text = self.run_telling(&args)?;
        let mut result = BTreeMap::new();
        for line in text.lines() {
            if result.len() >= 4096 || line.len() > 1100 {
                return Err(failure("Git ref inventory exceeds reconciliation limits"));
            }
            let (oid, name) = line
                .split_once('\t')
                .ok_or_else(|| failure("Malformed Git ref inventory"))?;
            if !valid_oid(oid) || !supported_ref(name) || (!all && !refs.iter().any(|r| r == name))
            {
                return Err(failure("Unexpected Git ref inventory entry"));
            }
            if result.insert(name.into(), oid.into()).is_some() {
                return Err(failure("Duplicate Git ref inventory entry"));
            }
        }
        Ok(result)
    }

    pub fn fetch(
        &self,
        url: &str,
        objects: &BTreeMap<String, String>,
        namespace: &str,
    ) -> Result<()> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut args = vec![
            "fetch".into(),
            "--quiet".into(),
            "--no-tags".into(),
            "--no-recurse-submodules".into(),
            "--no-write-fetch-head".into(),
            "--".into(),
            url.into(),
        ];
        for (index, oid) in objects.values().enumerate() {
            args.push(format!("{oid}:refs/ccid/{namespace}/{index}"));
        }
        self.run_owned(&args)?;
        for (index, oid) in objects.values().enumerate() {
            if self.run(&[
                "rev-parse",
                "--verify",
                &format!("refs/ccid/{namespace}/{index}"),
            ])? != *oid
            {
                return Err(failure(
                    "Fetched Git object does not match the observed source",
                ));
            }
        }
        if self.run(&["rev-parse", "--is-shallow-repository"])? != "false" {
            return Err(failure("Reconciliation requires complete Git ancestry"));
        }
        Ok(())
    }
}

/// The line git's failure is about (its last `fatal:`, else its last line), without credentials: an address loses its
/// user part and its query.
fn error_line(said: &str) -> Option<String> {
    let lines = || said.lines().map(str::trim).filter(|line| !line.is_empty());
    let line = lines()
        .rfind(|line| line.starts_with("fatal:"))
        .or_else(|| lines().next_back())?;
    Some(
        line.split(' ')
            .map(without_user)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// One word of an error line: `https://user:secret@host/x?t=1` and `git@host:x` without what names or admits a user.
fn without_user(word: &str) -> String {
    let mut word = word.to_string();
    if let Some(at) = word.rfind('@') {
        let start = match word.find("://") {
            Some(scheme) => scheme + 3,
            None => word
                .find(|c: char| !matches!(c, '\'' | '"' | '('))
                .unwrap_or(0),
        };
        word.replace_range(start.min(at)..=at, "");
    }
    if let Some(query) = word.find('?') {
        // The quote and what follows it are git's, not the address's.
        let end = word[query..]
            .find(['\'', '"'])
            .map_or(word.len(), |n| query + n);
        word.replace_range(query..end, "");
    }
    word
}

pub(super) fn supported_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name.starts_with("refs/tags/")
}

pub(super) fn valid_oid(oid: &str) -> bool {
    [40, 64].contains(&oid.len())
        && oid
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_read_says_gits_exit_code_and_its_error_line() {
        let root = tempfile::tempdir().unwrap();
        let git = Git::new(root.path(), Duration::from_secs(60)).unwrap();
        // The file transport is not allowed here: git ends without reaching anything.
        let error = git
            .inventory("file:///nowhere", &[], true)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "git: exit status: 128: fatal: transport 'file' not allowed"
        );
    }

    #[test]
    fn the_error_line_names_no_user_and_no_secret() {
        let said = "remote: denied\nfatal: unable to access 'https://bot:s3cret@host.example/a/b.git/?token=t': 403\n";
        assert_eq!(
            error_line(said).unwrap(),
            "fatal: unable to access 'https://host.example/a/b.git/': 403"
        );
        assert_eq!(
            error_line("git@host.example: Permission denied (publickey).\n").unwrap(),
            "host.example: Permission denied (publickey)."
        );
        assert_eq!(error_line("\n"), None);
    }
}

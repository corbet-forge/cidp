//! The forge token: one value, from a plain file of a secret volume (`--token-dir`) or from the brain's sops store.
//! It is held in a [`cidf::Token`] (never printed) and goes nowhere but the `Authorization` header.
use regex::Regex;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// The token of the forge named `forge` (`forgejo`): the file `<token_dir>/<forge>`, or `api_token` of
/// `<secrets>/<forge>.yml` decrypted by sops (one value only, never the whole file).
pub fn token(secrets: &Path, token_dir: Option<&Path>, forge: &str) -> Result<cidf::Token, String> {
    let value = match token_dir {
        Some(directory) => std::fs::read_to_string(directory.join(forge))
            .map_err(|e| format!("The {forge} token cannot be read: {e}"))?,
        None => {
            let output = Command::new("sops")
                .args(["--decrypt", "--extract", "[\"api_token\"]"])
                .arg(secrets.join(format!("{forge}.yml")))
                .stderr(Stdio::null())
                .output()
                .map_err(|e| format!("sops cannot run: {e}"))?;
            if !output.status.success() {
                return Err(format!("sops could not decrypt the {forge} token"));
            }
            String::from_utf8(output.stdout)
                .map_err(|_| format!("The {forge} token is not text"))?
        }
    };
    one_value(&value, forge)
}

/// The token in the one file `path` (named for a forge other than the public one).
pub fn token_file(path: &Path) -> Result<cidf::Token, String> {
    let value = std::fs::read_to_string(path)
        .map_err(|e| format!("The token of the named forge cannot be read: {e}"))?;
    one_value(&value, "named forge")
}

fn one_value(value: &str, forge: &str) -> Result<cidf::Token, String> {
    let value = value.trim();
    if value.is_empty() || value.contains('\n') || value.contains(": ") {
        return Err(format!("The {forge} token is not one value"));
    }
    Ok(cidf::Token::new(value))
}

/// The values of the hooks and of the organization Actions secrets of the declaration, one at a time and never printed:
/// `secrets/<name>.enc` of the infra tree, or `brain:<file>.yml:<key>` of the brain's sops files. With a directory (the
/// unit's runtime directory, where a privileged pre-step has put the decrypted values) the value is the file
/// `secrets__<name>.enc` (every `/` of the name is `__`) or `brain__<file>.yml__<key>`; without one it is decrypted by
/// sops. The values are held only here; there is no `Debug`.
// Read by the slices that port hooks, system hooks and organization secrets (the next ones).
#[allow(dead_code)]
pub struct Secrets {
    directory: Option<PathBuf>,
    root: PathBuf,
    brain: PathBuf,
    /// The command that decrypts, `sops`; a test puts a stand-in here.
    sops: Vec<OsString>,
    cache: Mutex<HashMap<String, String>>,
}

#[allow(dead_code)]
impl Secrets {
    /// `root`: the infra tree (`secrets/<name>.enc` is below it; the caller names it, `main` takes the current directory,
    /// as the declaration's own default path does); `brain`: the brain's secrets directory.
    pub fn new(directory: Option<&Path>, root: &Path, brain: &Path) -> Self {
        Self {
            directory: directory.map(Path::to_path_buf),
            root: root.to_path_buf(),
            brain: brain.to_path_buf(),
            sops: vec!["sops".into()],
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The name of a secret of the infra tree is `secrets/<name>.enc` with no directory part: the declaration is validated
    /// to that shape, and it is checked again here, so that no absolute or `..` name can ever reach `sops`.
    fn check_name(relative: &str) -> Result<(), String> {
        let shape = Regex::new(r"^secrets/[A-Za-z0-9_.-]+\.enc$").expect("a fixed pattern");
        if shape.is_match(relative) && !relative.contains("..") {
            Ok(())
        } else {
            Err(format!(
                "The secret name is not secrets/<name>.enc: {relative}"
            ))
        }
    }

    fn sops(&self, args: &[&str], file: &Path) -> Result<String, String> {
        let output = Command::new(&self.sops[0])
            .args(&self.sops[1..])
            .args(args)
            .arg(file)
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("sops cannot run: {e}"))?;
        if !output.status.success() {
            return Err(format!("sops could not decrypt {}", file.display()));
        }
        String::from_utf8(output.stdout).map_err(|_| "a secret is not text".to_owned())
    }

    /// One value: a `secrets/<name>.enc` or `brain:<file>.yml:<key>`. Not one line is an error.
    pub fn get(&self, relative: &str) -> Result<String, String> {
        if let Some(value) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(relative)
        {
            return Ok(value.clone());
        }
        let brain =
            Regex::new(r"^brain:([A-Za-z0-9_.-]+\.yml):([a-z_]+)$").expect("a fixed pattern");
        let raw = if let Some(found) = brain.captures(relative) {
            let (file, key) = (&found[1], &found[2]);
            match &self.directory {
                Some(directory) => {
                    std::fs::read_to_string(directory.join(format!("brain__{file}__{key}")))
                        .map_err(|e| format!("The hook secret cannot be read: {relative}: {e}"))?
                }
                None => self.sops(
                    &["--decrypt", "--extract", &format!("[\"{key}\"]")],
                    &self.brain.join(file),
                )?,
            }
        } else {
            Self::check_name(relative)?;
            match &self.directory {
                Some(directory) => {
                    std::fs::read_to_string(directory.join(relative.replace('/', "__")))
                        .map_err(|e| format!("The hook secret cannot be read: {relative}: {e}"))?
                }
                None => self.sops(
                    &[
                        "--decrypt",
                        "--input-type",
                        "binary",
                        "--output-type",
                        "binary",
                    ],
                    &self.root.join(relative),
                )?,
            }
        };
        let value = raw.trim().to_owned();
        if value.is_empty() || value.contains('\n') {
            return Err(format!("The hook secret is not one value: {relative}"));
        }
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(relative.to_owned(), value.clone());
        Ok(value)
    }

    /// One `field=value` line of a sops blob in the AWS credentials style (the blob is more than one value).
    pub fn get_field(&self, relative: &str, field: &str) -> Result<String, String> {
        Self::check_name(relative)?;
        let blob = match &self.directory {
            Some(directory) => std::fs::read_to_string(directory.join(relative.replace('/', "__")))
                .map_err(|e| format!("The secret cannot be read: {relative}: {e}"))?,
            None => self.sops(
                &[
                    "--decrypt",
                    "--input-type",
                    "binary",
                    "--output-type",
                    "binary",
                ],
                &self.root.join(relative),
            )?,
        };
        let values: Vec<String> = blob
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter(|(name, _)| name.trim() == field)
            .map(|(_, value)| value.trim().to_owned())
            .collect();
        match values.as_slice() {
            [one] if !one.is_empty() => Ok(one.clone()),
            _ => Err(format!("The field {field} is not one value in {relative}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_dir_gives_one_value_and_never_runs_sops() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("forgejo"), "value-from-file\n").unwrap();
        let got = token(Path::new("/nonexistent"), Some(dir.path()), "forgejo").unwrap();
        assert_eq!(got.expose(), "value-from-file");
        std::fs::write(dir.path().join("gitlab"), "two\nlines\n").unwrap();
        assert!(token(Path::new("/nonexistent"), Some(dir.path()), "gitlab").is_err());
        assert!(token(Path::new("/nonexistent"), Some(dir.path()), "bitbucket").is_err());
        assert_eq!(format!("{got:?}"), "Token(<hidden>)");
    }

    #[test]
    fn a_secret_dir_gives_one_value_by_the_names_the_script_uses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secrets__hook.enc"), "s3cret\n").unwrap();
        std::fs::write(
            dir.path().join("brain__forge.yml__hmac_key"),
            "from-brain\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("secrets__cache.enc"), "id=abc\nkey=def\n").unwrap();
        std::fs::write(dir.path().join("secrets__two.enc"), "a\nb\n").unwrap();
        let secrets = Secrets::new(
            Some(dir.path()),
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
        );
        assert_eq!(secrets.get("secrets/hook.enc").unwrap(), "s3cret");
        assert_eq!(
            secrets.get("brain:forge.yml:hmac_key").unwrap(),
            "from-brain"
        );
        assert_eq!(
            secrets.get_field("secrets/cache.enc", "key").unwrap(),
            "def"
        );
        assert!(secrets.get_field("secrets/cache.enc", "missing").is_err());
        assert!(secrets
            .get("secrets/two.enc")
            .unwrap_err()
            .contains("not one value"));
        assert!(secrets.get("secrets/absent.enc").is_err());
    }

    #[test]
    fn without_a_directory_one_value_is_extracted_by_sops() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("stand-in.sh");
        let asked = dir.path().join("asked");
        std::fs::write(
            &script,
            format!(
                "printf '%s\\n' \"$@\" > '{}'\necho from-sops\n",
                asked.display()
            ),
        )
        .unwrap();
        let mut secrets =
            Secrets::new(None, Path::new("/nonexistent"), Path::new("/brain/secrets"));
        secrets.sops = vec!["sh".into(), script.into()];
        assert_eq!(
            secrets.get("brain:forge.yml:webhook_secret").unwrap(),
            "from-sops"
        );
        assert_eq!(
            std::fs::read_to_string(&asked).unwrap(),
            "--decrypt\n--extract\n[\"webhook_secret\"]\n/brain/secrets/forge.yml\n"
        );
    }

    #[test]
    fn a_name_outside_secrets_enc_never_reaches_sops_or_the_directory() {
        let secrets = Secrets::new(None, Path::new("/nonexistent"), Path::new("/nonexistent"));
        for bad in [
            "/etc/shadow",
            "../x.enc",
            "secrets/../x.enc",
            "secrets/a/b.enc",
            "secrets/a",
            "other/a.enc",
            "secrets/..enc.x",
        ] {
            assert!(
                secrets
                    .get(bad)
                    .unwrap_err()
                    .contains("not secrets/<name>.enc"),
                "{bad}"
            );
            assert!(
                secrets
                    .get_field(bad, "k")
                    .unwrap_err()
                    .contains("not secrets/<name>.enc"),
                "{bad}"
            );
        }
    }
}

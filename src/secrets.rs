//! The forge token: one value, from a plain file of a secret volume (`--token-dir`) or from the brain's sops store.
//! It is held in a [`cidf::Token`] (never printed) and goes nowhere but the `Authorization` header.
use std::path::Path;
use std::process::{Command, Stdio};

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
    let value = value.trim();
    if value.is_empty() || value.contains('\n') || value.contains(": ") {
        return Err(format!("The {forge} token is not one value"));
    }
    Ok(cidf::Token::new(value))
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
}

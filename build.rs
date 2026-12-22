//! Hashes every `src/**/*.rs` and `contexts/src/**/*.rs` file (in path order) and `Cargo.lock` into
//! `CIDP_SOURCE`, so any change of this program's source selects every
//! repository once. No git: it works in a published or Nix build.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=contexts/src");
    println!("cargo:rerun-if-changed=Cargo.lock");
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let mut files = Vec::new();
    collect(&root.join("src"), &mut files);
    collect(&root.join("contexts/src"), &mut files);
    files.sort();
    let mut hasher = Sha256::new();
    for file in &files {
        hasher.update(
            file.strip_prefix(&root)
                .unwrap_or(file)
                .to_string_lossy()
                .as_bytes(),
        );
        hasher.update(b"\0");
        if let Ok(bytes) = std::fs::read(file) {
            hasher.update(&bytes);
        }
        hasher.update(b"\0");
    }
    let lock = root.join("Cargo.lock");
    hasher.update(b"Cargo.lock\0");
    if let Ok(bytes) = std::fs::read(&lock) {
        hasher.update(&bytes);
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("cargo:rustc-env=CIDP_SOURCE={hex}");
}

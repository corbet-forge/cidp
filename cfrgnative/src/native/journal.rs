//! The Bitbucket move journal (which repository a move created and where, and which moves are done) in a directory that
//! outlives the run: the lag directory. The state file holds the ids too, but the daily run's state directory goes with
//! its pod.

use cfrgf::http::State;
use cfrgl::Result;
use serde_json::{json, Map, Value};
use std::{fs::File, io::ErrorKind, io::Write, path::Path};

const FILE: &str = "bitbucket-moves.json";

/// The journal as written; `None` before the first move.
fn read(dir: &Path) -> Result<Option<Value>> {
    let file = dir.join(FILE);
    let broken = |why: String| {
        format!(
            "{} cannot be read as a move journal ({why}): remove it, an unfinished move is then known by the marker in its new repository's description",
            file.display()
        )
    };
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(broken(error.to_string()).into()),
    };
    let journal: Value = serde_json::from_slice(&bytes).map_err(|e| broken(e.to_string()))?;
    if !(journal["transfers"].is_object()
        && journal["done"].is_array()
        && journal["to"].is_object())
    {
        return Err(broken("parts are missing".into()).into());
    }
    Ok(Some(journal))
}

/// Add what the journal holds to the state. No directory or no file yet: nothing to add.
pub fn restore(dir: Option<&Path>, state: &mut State) -> Result<()> {
    let Some(journal) = dir.map(read).transpose()?.flatten() else {
        return Ok(());
    };
    for (old, new) in journal["transfers"].as_object().into_iter().flatten() {
        let new = new.as_str().ok_or("a move without a new repository id")?;
        state.bitbucket_transfers.insert(old.clone(), new.into());
    }
    let done = journal["done"].as_array().into_iter().flatten();
    state
        .bitbucket_transfers_done
        .extend(done.filter_map(Value::as_str).map(String::from));
    Ok(())
}

/// Write the state's moves, with `arrived` (a created repository's id and the path it was created at), as a new file that
/// is on the disk before it takes the journal's name.
pub fn save(dir: Option<&Path>, state: &State, arrived: Option<(&str, &str)>) -> Result<()> {
    let Some(dir) = dir else {
        return Ok(());
    };
    if state.bitbucket_transfers.is_empty() && state.bitbucket_transfers_done.is_empty() {
        return Ok(());
    }
    let mut to = read(dir)?
        .and_then(|journal| journal["to"].as_object().cloned())
        .unwrap_or_else(Map::new);
    if let Some((id, path)) = arrived {
        to.insert(id.into(), path.into());
    }
    let journal = json!({
        "transfers": state.bitbucket_transfers,
        "done": state.bitbucket_transfers_done,
        "to": to,
    });
    let new = dir.join(format!("{FILE}.new"));
    let mut file = File::create(&new)?;
    file.write_all(&serde_json::to_vec_pretty(&journal)?)?;
    file.sync_all()?;
    std::fs::rename(new, dir.join(FILE))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Whether the move that created repository `id` went somewhere else than `wanted`: then a transfer to `wanted` is a new
/// one. Without a record of where it went, no.
pub fn went_elsewhere(dir: Option<&Path>, id: &str, wanted: &str) -> bool {
    dir.and_then(|dir| read(dir).ok().flatten())
        .and_then(|journal| journal["to"][id].as_str().map(String::from))
        .is_some_and(|path| !path.eq_ignore_ascii_case(wanted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moved(state: &mut State, old: &str, new: &str) {
        state.bitbucket_transfers.insert(old.into(), new.into());
        state.bitbucket_transfers_done.insert(old.into());
    }

    #[test]
    fn a_fresh_state_learns_the_moves_of_the_run_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut before = State::default();
        moved(&mut before, "{a}", "{b}");
        save(Some(dir.path()), &before, Some(("{b}", "two/r"))).unwrap();
        let mut after = State::default();
        restore(Some(dir.path()), &mut after).unwrap();
        assert_eq!(after.bitbucket_transfers["{a}"], "{b}");
        assert!(after.bitbucket_transfers_done.contains("{a}"));
        restore(Some(&dir.path().join("absent")), &mut after).unwrap();
    }

    #[test]
    fn a_second_transfer_of_a_moved_repository_is_a_new_move() {
        let dir = tempfile::tempdir().unwrap();
        let dir = Some(dir.path());
        let mut state = State::default();
        moved(&mut state, "{a}", "{b}");
        save(dir, &state, Some(("{b}", "two/r"))).unwrap();
        // The placement names the new repository where the move put it: nothing left to move.
        assert!(!went_elsewhere(dir, "{b}", "Two/r"));
        // It is declared into a third workspace now.
        assert!(went_elsewhere(dir, "{b}", "three/r"));
        moved(&mut state, "{b}", "{c}");
        save(dir, &state, Some(("{c}", "three/r"))).unwrap();
        assert!(!went_elsewhere(dir, "{c}", "three/r"));
        // The first move's record stays.
        assert!(!went_elsewhere(dir, "{b}", "two/r"));
        assert!(!went_elsewhere(dir, "{x}", "two/r"));
    }

    #[test]
    fn a_broken_journal_names_the_file_and_the_way_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "{\"transfers\"").unwrap();
        let refusal = restore(Some(dir.path()), &mut State::default())
            .unwrap_err()
            .to_string();
        assert!(refusal.contains(FILE), "{refusal}");
        assert!(refusal.contains("remove it"), "{refusal}");
    }
}

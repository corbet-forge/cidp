//! The Bitbucket move journal (which repository a move created, and which moves are done) in a directory that outlives
//! the run: the lag directory. The state file holds it too, but the daily run's state directory goes with its pod.

use cfrgf::http::State;
use cfrgl::Result;
use serde_json::{json, Value};
use std::{io::ErrorKind, path::Path};

const FILE: &str = "bitbucket-moves.json";

/// Add what the journal holds to the state. No directory or no file yet: nothing to add.
pub fn restore(dir: Option<&Path>, state: &mut State) -> Result<()> {
    let Some(dir) = dir else {
        return Ok(());
    };
    let journal: Value = match std::fs::read(dir.join(FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let (Some(transfers), Some(done)) =
        (journal["transfers"].as_object(), journal["done"].as_array())
    else {
        return Err(format!("{FILE} is not a move journal").into());
    };
    for (old, new) in transfers {
        let new = new.as_str().ok_or("a move without a new repository id")?;
        state.bitbucket_transfers.insert(old.clone(), new.into());
    }
    state
        .bitbucket_transfers_done
        .extend(done.iter().filter_map(Value::as_str).map(String::from));
    Ok(())
}

/// Write the state's journal as a new file and rename it into place.
pub fn save(dir: Option<&Path>, state: &State) -> Result<()> {
    let Some(dir) = dir else {
        return Ok(());
    };
    if state.bitbucket_transfers.is_empty() && state.bitbucket_transfers_done.is_empty() {
        return Ok(());
    }
    let journal =
        json!({"transfers": state.bitbucket_transfers, "done": state.bitbucket_transfers_done});
    let new = dir.join(format!("{FILE}.new"));
    std::fs::write(&new, serde_json::to_vec_pretty(&journal)?)?;
    std::fs::rename(new, dir.join(FILE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_state_learns_the_moves_of_the_run_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut before = State::default();
        before
            .bitbucket_transfers
            .insert("{old}".into(), "{new}".into());
        save(Some(dir.path()), &before).unwrap();
        let mut after = State::default();
        restore(Some(dir.path()), &mut after).unwrap();
        assert_eq!(after.bitbucket_transfers["{old}"], "{new}");
        assert!(after.bitbucket_transfers_done.is_empty());
        restore(Some(&dir.path().join("absent")), &mut after).unwrap();
    }
}
